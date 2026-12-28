package dev.p2pkit.rpc.internal

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PayloadLease
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.core.SessionConnectionInfo
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import dev.p2pkit.rpc.RpcPhysicalSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/** Internal seam for deterministic tests, never an injectable public transport/security bypass. */
internal interface RpcLink {
    val identity: PeerIdentity
    val physicalSession: RpcPhysicalSession
    val admission: PeerAdmission
    val transportState: StateFlow<ConnectionState>
    val generation: StateFlow<SessionConnectionInfo>
    val failure: StateFlow<RpcFailureKind?>
    fun recordFailure(kind: RpcFailureKind)
    suspend fun offer(
        message: WireMessage,
        expiresAt: Long,
        notification: Boolean = false,
        onStart: () -> Unit = {},
        authorization: RpcSendAuthorization? = null,
        canStart: () -> Boolean = { true },
    ): SendTicket?
    suspend fun close()
}

/** A cancelled QUEUED ticket can never be sent later. Once started, outcome is conservatively ambiguous. */
@OptIn(ExperimentalAtomicApi::class)
internal class SendTicket(
    val message: WireMessage,
    val expiresAt: Long,
    val generation: Long,
    val notification: Boolean,
    private val allowance: PayloadLease? = null,
    private val onStart: () -> Unit = {},
    private val onRelease: () -> Unit = {},
    private val authorization: RpcSendAuthorization? = null,
    private val canStart: () -> Boolean = { true },
) {
    private val state = AtomicInt(0)
    val completion = CompletableDeferred<Boolean>()
    val started: Boolean get() = state.load() in 1..2
    val bytes: Long = (message.body?.size ?: 0).toLong() + message.name.length + RpcWire.HEADER_BYTES

    suspend fun beginAuthorized(transportReady: () -> Boolean): Boolean =
        authorization?.begin(this, transportReady) ?: (transportReady() && begin())

    fun begin(): Boolean {
        if (!canStart() || !state.compareAndSet(0, 1)) return false
        onStart()
        return true
    }

    fun cancelQueued(): Boolean {
        if (!state.compareAndSet(0, 3)) return false
        completion.complete(false)
        release()
        return true
    }

    fun finish(success: Boolean) {
        if (state.compareAndSet(1, 2)) {
            completion.complete(success)
            release()
        } else cancelQueued()
    }

    private fun release() {
        message.release()
        allowance?.release()
        onRelease()
    }
}

/** One reader and writer per existing P2P session; no alternate socket or reconnect implementation. */
internal class SessionRpcLink(
    private val session: P2pSession,
    parent: CoroutineScope,
    private val budget: PayloadBudget,
    private val notificationBudget: PayloadBudget,
    private val clock: RpcClock,
    private val onBudgetReleased: () -> Unit = {},
) : RpcLink {
    private val owner = SupervisorJob(parent.coroutineContext[Job])
    private val scope = CoroutineScope(parent.coroutineContext + owner)
    private val closed = MutableStateFlow(false)
    private val started = MutableStateFlow(false)
    private val lock = Mutex()
    private val priority = ArrayDeque<SendTicket>()
    private val notifications = ArrayDeque<SendTicket>()
    private var priorityBytes = 0L
    private var notificationBytes = 0L
    private val notificationEntries = Semaphore(16)
    private val peerNotificationBudget = PayloadBudget(128L * 1024)
    private val wake = Channel<Unit>(Channel.CONFLATED)
    private val failureState = MutableStateFlow<RpcFailureKind?>(null)
    override val failure: StateFlow<RpcFailureKind?> get() = failureState
    override fun recordFailure(kind: RpcFailureKind) {
        failureState.compareAndSet(null, kind)
    }
    override val identity: PeerIdentity get() = session.peerIdentity
    override val admission: PeerAdmission get() = session.admission
    override val transportState: StateFlow<ConnectionState> get() = session.state
    override val generation: StateFlow<SessionConnectionInfo> get() = session.connectionInfo

    override val physicalSession = RpcPhysicalSession(identity, generation.value.generation, transportState) {
        closeTransport()
    }

    fun start(onMessage: suspend (WireMessage) -> Unit, onClosed: suspend () -> Unit) {
        check(started.compareAndSet(false, true))
        // Start the terminal state watcher FIRST (UNDISPATCHED) so its finally { onClosed() }
        // is already registered if an immediate replayed incoming frame cancels scope during start().
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                session.state.collect { state ->
                    if (state == ConnectionState.Closed || state == ConnectionState.Failed) closeFromWorker()
                }
            } finally {
                withContext(NonCancellable) {
                    closeFromWorker()
                    try { onClosed() } catch (_: Exception) {
                        failureState.compareAndSet(null, RpcFailureKind.NotConnected)
                    }
                }
            }
        }
        // UNDISPATCHED makes subscription part of construction, before HELLO/readiness/publication.
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                session.incoming.collect { raw ->
                    if (raw !is P2pMessage.Binary || raw.metadata.isNotEmpty() ||
                        raw.sizeBytes > RpcWire.MAX_PACKET_BYTES
                    ) throw RpcFailure(RpcFailureKind.Protocol, RpcFailurePhase.Decoding)
                    val lease = budget.reserve(raw.sizeBytes.toLong() + 512)
                    try {
                        val message = RpcWire.decode(raw.bytes, budget)
                        try { onMessage(message) } finally { message.release() }
                    } finally {
                        lease.release()
                        onBudgetReleased()
                    }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                failureState.value = (failure as? RpcFailure)?.kind ?: RpcFailureKind.Protocol
            } finally {
                // A callback may throw CancellationException without cancelling this supervisor.
                // Never leave a connected but readerless link (or its queued payloads) behind.
                withContext(NonCancellable) { closeFromWorker() }
            }
        }
        scope.launch {
            try {
                for (ignored in wake) {
                    while (true) {
                        val item = lock.withLock {
                            when {
                                priority.isNotEmpty() -> priority.removeFirst().also { priorityBytes -= it.bytes }
                                notifications.isNotEmpty() -> notifications.removeFirst().also {
                                    notificationBytes -= it.bytes
                                }
                                else -> null
                            }
                        } ?: break
                        var success = false
                        try {
                            // Fresh policy may suspend. Recheck expiry/physical generation AFTER it,
                            // in the same short session gate that orders revocation and ticket start.
                            if (!item.beginAuthorized {
                                clock.now() < item.expiresAt && session.state.value == ConnectionState.Connected &&
                                    session.connectionInfo.value.generation == item.generation &&
                                    isActive && !closed.value
                            }) continue
                            val message = if (item.message.kind == WireKind.Invoke) item.message.copy(
                                budgetMillis = minOf(item.message.budgetMillis.toLong(), item.expiresAt - clock.now())
                                    .coerceAtLeast(1).toInt()
                            ) else item.message
                            val scratch = budget.reserve(2L * item.bytes + 1_024)
                            try {
                                val sendBudgetMillis = (item.expiresAt - clock.now()).coerceAtLeast(1L)
                                withTimeout(sendBudgetMillis) {
                                    session.sendAtGeneration(
                                        P2pMessage.Binary(RpcWire.encode(message)),
                                        item.generation,
                                    )
                                }
                                success = true
                            } finally { scratch.release() }
                        } catch (cancelled: TimeoutCancellationException) {
                            if (!currentCoroutineContext().isActive) throw cancelled
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (_: P2pError.AuthorizationRejected) {
                            recordFailure(RpcFailureKind.Unauthorized)
                            break
                        } catch (_: P2pError.AuthenticationFailed) {
                            recordFailure(RpcFailureKind.Authentication)
                            break
                        } catch (_: P2pError.AuthenticatedIdentityMismatch) {
                            recordFailure(RpcFailureKind.Authentication)
                            break
                        } catch (_: P2pError.ProtocolError) {
                            recordFailure(RpcFailureKind.Protocol)
                            break
                        } catch (_: Exception) {
                            // The existing session owns reconnection. RPC never launches another loop.
                        } finally {
                            // Also owns the dequeued-but-unstarted item when authorization denies,
                            // throws or is cancelled. A callback Error propagates with no lost lease.
                            item.finish(success)
                            onBudgetReleased()
                        }
                    }
                    if (failureState.value != null) break
                }
            } finally {
                withContext(NonCancellable) { closeFromWorker() }
            }
        }
        owner.invokeOnCompletion { wake.cancel() }
    }

    private suspend fun closeFromWorker() {
        try { close() } catch (_: Exception) {
            // Explicit close/kit.stop retains the cleanup result. No platform text escapes an owned worker.
            failureState.compareAndSet(null, RpcFailureKind.NotConnected)
        }
    }

    override suspend fun offer(
        message: WireMessage,
        expiresAt: Long,
        notification: Boolean,
        onStart: () -> Unit,
        authorization: RpcSendAuthorization?,
        canStart: () -> Boolean,
    ): SendTicket? = lock.withLock {
        if (closed.value || session.state.value != ConnectionState.Connected || expiresAt <= clock.now()) {
            return@withLock null
        }
        val bytes = (message.body?.size ?: 0).toLong() + message.name.length + RpcWire.HEADER_BYTES
        val queue = if (notification) notifications else priority
        val used = if (notification) notificationBytes else priorityBytes
        val maximum = if (notification) 128L * 1024 else 4L * 1_048_576
        if (queue.size >= (if (notification) 16 else 32) || bytes > maximum - used) return@withLock null
        var allowance: PayloadLease? = null
        var peerAllowance: PayloadLease? = null
        if (notification) {
            if (!notificationEntries.tryAcquire()) return@withLock null
            peerAllowance = peerNotificationBudget.tryReserve(bytes)
            allowance = notificationBudget.tryReserve(bytes)
            if (peerAllowance == null || allowance == null) {
                peerAllowance?.release()
                allowance?.release()
                notificationEntries.release()
                return@withLock null
            }
        }
        val authorizationAllowance = authorization?.let { budget.tryReserve(it.allowanceBytes) }
        if (authorization != null && authorizationAllowance == null) {
            peerAllowance?.release()
            allowance?.release()
            if (notification) notificationEntries.release()
            return@withLock null
        }
        val ticket = SendTicket(
            message.retained(), expiresAt, session.connectionInfo.value.generation, notification, allowance, onStart,
            authorization = authorization,
            canStart = canStart,
            onRelease = {
                authorizationAllowance?.release()
                peerAllowance?.release()
                if (notification) notificationEntries.release()
            },
        )
        queue.addLast(ticket)
        if (notification) notificationBytes += bytes else priorityBytes += bytes
        wake.trySend(Unit)
        ticket
    }

    override suspend fun close() = physicalSession.close()

    private suspend fun closeTransport() {
        closed.value = true
        // RpcPhysicalSession serializes callers and makes this owned cleanup non-cancellable.
        lock.withLock {
            priority.forEach { it.cancelQueued() }
            notifications.forEach { it.cancelQueued() }
            priority.clear()
            notifications.clear()
            priorityBytes = 0
            notificationBytes = 0
        }
        onBudgetReleased()
        // Repeated failures reobserve core's retained native cleanup and original deadline.
        try { session.close() } finally { scope.cancel() }
    }
}
