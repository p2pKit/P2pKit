package dev.p2pkit.transport.lan

import dev.p2pkit.core.PeerId
import dev.p2pkit.transport.lan.internal.jmdns.ServiceListener
import java.util.concurrent.atomic.AtomicLong

/** One callback generation installed in JmDNS by the lifecycle coordinator. */
internal class AndroidListenerLease(
    private val maxStagedInstances: Int = MAX_TRACKED_LAN_PEERS,
    private val onStagingOverflow: () -> Unit = {}
) {
    internal val generation: Long = nextAndroidListenerGeneration.incrementAndGet()

    private val gate = Any()

    private enum class State { STAGED, ACTIVE, INACTIVE }

    @Volatile
    private var state: State = State.STAGED

    private val stagedCallbacks = linkedMapOf<String, () -> Unit>()
    private var stagingOverflowed: Boolean = false

    init {
        require(maxStagedInstances > 0) { "maxStagedInstances must be > 0" }
    }

    lateinit var listener: ServiceListener

    /** Lock-free so a callback never nests two listener-generation locks. */
    fun isActive(): Boolean = state != State.INACTIVE

    fun activate() = synchronized(gate) {
        if (state != State.STAGED) return@synchronized
        val callbacks = stagedCallbacks.values.toList()
        stagedCallbacks.clear()
        val overflowed = stagingOverflowed
        stagingOverflowed = false
        state = State.ACTIVE
        if (overflowed) onStagingOverflow()
        callbacks.forEach { it() }
    }

    fun deactivate() = synchronized(gate) {
        state = State.INACTIVE
        stagedCallbacks.clear()
        stagingOverflowed = false
    }

    fun publishIfActive(instanceName: String, block: () -> Unit) = synchronized(gate) {
        when (state) {
            State.STAGED -> {
                stagedCallbacks.remove(instanceName)
                if (stagedCallbacks.size >= maxStagedInstances) {
                    stagedCallbacks.remove(stagedCallbacks.keys.first())
                    stagingOverflowed = true
                }
                stagedCallbacks[instanceName] = block
            }
            State.ACTIVE -> block()
            State.INACTIVE -> Unit
        }
    }

    internal fun stagedCountForTest(): Int = synchronized(gate) { stagedCallbacks.size }
}

private val nextAndroidListenerGeneration = AtomicLong(0L)

/** Testable ownership for removals whose JmDNS event has no TXT payload. */
internal class AndroidServiceAdmissions {
    private sealed interface Entry

    private data class Admission(
        val peerId: PeerId,
        val owner: AndroidListenerLease,
        val blockedPredecessors: Set<AndroidListenerLease>
    ) : Entry

    private data class Invalidated(
        val owner: AndroidListenerLease,
        val blockedPredecessors: Set<AndroidListenerLease>
    ) : Entry

    private val gate = Any()
    private val entries = mutableMapOf<String, Entry>()

    /** Retain only a bounded number of unauthenticated DNS-SD identities. */
    fun admit(instanceName: String, peerId: PeerId, owner: AndroidListenerLease): Boolean =
        admitAndPublish(instanceName, peerId, owner) { true }

    /** Keep registry ownership and relay publication one ordered transition. */
    fun admitAndPublish(
        instanceName: String,
        peerId: PeerId,
        owner: AndroidListenerLease,
        publish: () -> Boolean
    ): Boolean = synchronized(gate) {
        val existing = entries[instanceName]
        val knownOwners = existing.knownOwners()
        if (knownOwners.any { it !== owner && it.isActive() && it.generation > owner.generation }) {
            return@synchronized false
        }
        val liveCount = entries.values.count { it is Admission }
        if (existing !is Admission && liveCount >= MAX_TRACKED_LAN_PEERS) return@synchronized false
        val admission = Admission(
            peerId = peerId,
            owner = owner,
            blockedPredecessors = knownOwners
                .filterTo(linkedSetOf()) {
                    it !== owner && it.isActive() && it.generation < owner.generation
                }
        )
        entries[instanceName] = admission
        if (publish()) {
            true
        } else {
            if (entries[instanceName] === admission) entries.remove(instanceName)
            false
        }
    }

    fun remove(instanceName: String, callbackOwner: AndroidListenerLease): PeerId? =
        removeAndPublish(instanceName, callbackOwner) {}

    /** Keep registry withdrawal and relay removal one ordered transition. */
    fun removeAndPublish(
        instanceName: String,
        callbackOwner: AndroidListenerLease,
        publish: (PeerId) -> Unit
    ): PeerId? = synchronized(gate) {
        val admission = entries[instanceName] as? Admission ?: return null
        val knownOwners = admission.knownOwners()
        if (knownOwners.any {
                it !== callbackOwner && it.isActive() && it.generation > callbackOwner.generation
            }
        ) {
            return null
        }
        val activePredecessors = knownOwners.filterTo(linkedSetOf()) {
            it !== callbackOwner && it.isActive() && it.generation < callbackOwner.generation
        }
        if (activePredecessors.isNotEmpty()) {
            entries[instanceName] = Invalidated(callbackOwner, activePredecessors)
        } else {
            entries.remove(instanceName)
        }
        publish(admission.peerId)
        admission.peerId
    }

    fun listenerDeactivated(owner: AndroidListenerLease) = synchronized(gate) {
        entries.replaceAll { _, entry ->
            when (entry) {
                is Admission -> entry.copy(
                    blockedPredecessors = entry.blockedPredecessors.filterNotTo(linkedSetOf()) { it === owner }
                )
                is Invalidated -> entry.copy(
                    blockedPredecessors = entry.blockedPredecessors.filterNotTo(linkedSetOf()) { it === owner }
                )
            }
        }
        entries.entries.removeAll { (_, entry) ->
            entry is Invalidated &&
                (entry.owner === owner || entry.blockedPredecessors.isEmpty())
        }
    }

    fun drain(): Set<PeerId> = synchronized(gate) {
        val peers = entries.values.mapNotNullTo(mutableSetOf()) { (it as? Admission)?.peerId }
        entries.clear()
        return peers
    }

    internal fun sizeForTest(): Int = synchronized(gate) { entries.values.count { it is Admission } }

    private fun Entry?.knownOwners(): Set<AndroidListenerLease> = when (this) {
        null -> emptySet()
        is Admission -> blockedPredecessors + owner
        is Invalidated -> blockedPredecessors + owner
    }
}
