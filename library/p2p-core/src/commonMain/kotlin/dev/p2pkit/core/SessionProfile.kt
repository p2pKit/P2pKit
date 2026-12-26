package dev.p2pkit.core

import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlinx.coroutines.ExperimentalForInheritanceCoroutinesApi
import kotlinx.coroutines.flow.FlowCollector
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** Authenticated admission, never a substitute for proof of possession of the transport key. */
public enum class PeerAdmission {
    Trusted,
    EnrollmentOnly,
    Rejected,
}

/**
 * A live, non-blocking decision over an already authenticated identity. Implementations must use an
 * atomic snapshot: no storage, UI, network I/O or suspension in this callback. Exceptions fail closed.
 * EnrollmentOnly permits only the restricted binary channel, not general P2P/file-transfer use.
 * The application protocol must further restrict enrollment messages. Upgrades require a new session;
 * an enrolled session remains quarantined even after approval so it can deliver the approval notice.
 */
public fun interface PeerAdmissionController {
    public fun admission(identity: PeerIdentity): PeerAdmission
}

/**
 * Opt-in binary-only, authenticated session profile for bounded application protocols.
 * A null profile preserves ordinary P2P defaults, including inbound-only admission accounting.
 * This profile enforces both directions, strips file-transfer capabilities and shares [payloadBudget]
 * with its owning application protocol. It does not certify a device's connection capacity.
 */
public class P2pSessionProfile(
    public val admission: PeerAdmissionController,
    public val payloadBudget: PayloadBudget,
    public val maxTrustedSessions: Int,
    public val maxEnrollmentSessions: Int = 4,
    public val maxInboundHandshakes: Int = 16,
    public val maxApplicationBytes: Int = 1_048_576 + 4_096,
    public val maxQueuedMessagesPerSession: Int = 16,
    public val maxQueuedBytesPerSession: Long = 4L * 1_048_576,
    public val reconnect: BoundedReconnect = BoundedReconnect(),
) {
    init {
        require(maxTrustedSessions in 1..256)
        require(maxEnrollmentSessions in 0..4)
        require(maxInboundHandshakes in 1..16)
        require(maxApplicationBytes in 1..(1_048_576 + 4_096))
        require(maxQueuedMessagesPerSession in 1..64)
        require(maxQueuedBytesPerSession in 1..(8L * 1_048_576))
    }

    internal fun decide(identity: PeerIdentity): PeerAdmission = try {
        if (identity.fingerprint == null) PeerAdmission.Rejected else admission.admission(identity)
    } catch (_: Exception) {
        PeerAdmission.Rejected
    }

    override fun toString(): String =
        "P2pSessionProfile(" +
            "maxTrustedSessions=$maxTrustedSessions, " +
            "maxEnrollmentSessions=$maxEnrollmentSessions, " +
            "maxInboundHandshakes=$maxInboundHandshakes, " +
            "maxApplicationBytes=$maxApplicationBytes, " +
            "maxQueuedMessagesPerSession=$maxQueuedMessagesPerSession, " +
            "maxQueuedBytesPerSession=$maxQueuedBytesPerSession, " +
            "payloadBudget=$payloadBudget, " +
            "reconnect=$reconnect)"
}

/** Additional bounds for the existing reconnect owner, not another reconnect loop. */
public class BoundedReconnect(
    public val windowMillis: Long = 30_000,
    public val initialDelayMillis: Long = 100,
    public val maximumDelayMillis: Long = 2_000,
) {
    init {
        require(windowMillis in 1..30_000)
        require(initialDelayMillis in 1..maximumDelayMillis)
        require(maximumDelayMillis <= 2_000)
    }

    override fun equals(other: Any?): Boolean =
        this === other ||
            other is BoundedReconnect &&
            windowMillis == other.windowMillis &&
            initialDelayMillis == other.initialDelayMillis &&
            maximumDelayMillis == other.maximumDelayMillis

    override fun hashCode(): Int {
        var result = windowMillis.hashCode()
        result = 31 * result + initialDelayMillis.hashCode()
        result = 31 * result + maximumDelayMillis.hashCode()
        return result
    }

    override fun toString(): String =
        "BoundedReconnect(windowMillis=$windowMillis, initialDelayMillis=$initialDelayMillis, " +
            "maximumDelayMillis=$maximumDelayMillis)"
}

/**
 * Shared retained-payload accounting. Reserve BEFORE allocating/retaining a buffer and release its
 * lease only when the final owner is finished. CAS accounting is safe across Native/JVM callbacks.
 * This is a policy allowance, not a process RSS bound (OS buffers, thread stacks and application
 * object graphs are not measured). Failed reservations allocate no payload and never wait.
 */
@OptIn(ExperimentalAtomicApi::class, ExperimentalForInheritanceCoroutinesApi::class)
public class PayloadBudget(public val capacityBytes: Long) {
    init {
        require(capacityBytes > 0)
    }

    // Lock-free atomic counter for zero-contention reserve/release hot paths; only serialize
    // updates to subscriberFlow when active StateFlow collectors are actually subscribed.
    private val retainedAtomic = AtomicLong(0L)
    private val subscriberFlow = MutableStateFlow(0L)
    private val activeSubscribers = AtomicInt(0)
    private val pendingSync = AtomicInt(0)

    public val retainedBytes: StateFlow<Long> = object : StateFlow<Long> {
        override val value: Long get() = retainedAtomic.load()
        override val replayCache: List<Long> get() = listOf(retainedAtomic.load())
        override suspend fun collect(collector: FlowCollector<Long>): Nothing {
            activeSubscribers.fetchAndAdd(1)
            try {
                syncSubscriberFlow()
                subscriberFlow.collect(collector)
            } finally {
                activeSubscribers.fetchAndAdd(-1)
            }
        }
    }

    public fun tryReserve(bytes: Long): PayloadLease? {
        require(bytes >= 0)
        while (true) {
            val current = retainedAtomic.load()
            if (bytes > capacityBytes - current) return null
            if (retainedAtomic.compareAndSet(current, current + bytes)) {
                if (activeSubscribers.load() > 0) syncSubscriberFlow()
                return PayloadLease(bytes, this)
            }
        }
    }

    internal fun release(bytes: Long) {
        while (true) {
            val current = retainedAtomic.load()
            check(current >= bytes) { "Payload accounting underflow" }
            if (retainedAtomic.compareAndSet(current, current - bytes)) {
                if (activeSubscribers.load() > 0) syncSubscriberFlow()
                return
            }
        }
    }

    private fun syncSubscriberFlow() {
        // Single-drainer MPSC handoff guarantees out-of-order writers cannot overwrite a newer total.
        if (pendingSync.fetchAndAdd(1) != 0) return
        do {
            subscriberFlow.value = retainedAtomic.load()
        } while (pendingSync.addAndFetch(-1) > 0)
    }

    override fun toString(): String =
        "PayloadBudget(capacityBytes=$capacityBytes, retainedBytes=${retainedAtomic.load()})"
}

/** Idempotent release and downward-only ownership resizing; never holds the actual payload. */
@OptIn(ExperimentalAtomicApi::class)
public class PayloadLease internal constructor(
    bytes: Long,
    private val budget: PayloadBudget,
) {
    private val retained = AtomicLong(bytes)
    public val bytes: Long get() = retained.load().coerceAtLeast(0)

    /** Release unused encoding/scratch allowance after it becomes an actual retained payload. */
    public fun shrinkTo(bytes: Long): Boolean {
        require(bytes >= 0)
        while (true) {
            val current = retained.load()
            if (current < 0) return false
            require(bytes <= current) { "A payload lease cannot grow" }
            if (retained.compareAndSet(current, bytes)) {
                budget.release(current - bytes)
                return true
            }
        }
    }

    public fun release() {
        while (true) {
            val current = retained.load()
            if (current < 0) return
            if (retained.compareAndSet(current, -1)) {
                budget.release(current)
                return
            }
        }
    }
}

internal fun PayloadBudget.reserveOrThrow(bytes: Long): PayloadLease = tryReserve(bytes)
    ?: throw P2pError.ProtocolError("Shared retained-payload capacity exceeded")
