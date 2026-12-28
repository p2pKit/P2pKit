package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.rpc.RpcApplicationSession
import dev.p2pkit.rpc.RpcAuthorizationContext
import dev.p2pkit.rpc.RpcAuthorizationScope
import dev.p2pkit.rpc.RpcDiagnostics
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import dev.p2pkit.rpc.RpcHostRequests
import dev.p2pkit.rpc.RpcLimits
import dev.p2pkit.rpc.RpcNotification
import dev.p2pkit.rpc.RpcNotifyResult
import dev.p2pkit.rpc.RpcPhysicalSession
import dev.p2pkit.rpc.RpcTransportFailureCode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** In-memory execution/result ownership belongs to this host, never an individual connection. */
internal class RpcHostEngine(
    private val scope: CoroutineScope,
    procedures: Map<String, RegisteredProcedure>,
    limits: RpcLimits,
    val budget: PayloadBudget,
    clock: RpcClock,
    private val trusted: (PeerFingerprint) -> Boolean,
    val incarnation: String = newWireId(),
    requestHistoryCapacity: Int = 0,
) {
    // Host-wide notification admission stays separate from per-peer limits and inside the shared
    // body accounting. Keeping it with the existing engine avoids changing RpcHost's constructor ABI.
    val notificationBudget = PayloadBudget(if (limits.trustedClients > 128) 2L * 1_048_576 else 1L * 1_048_576)

    private val store: RpcHostEngineRecordStore =
        RpcHostEngineRecordStore(limits, budget, clock, incarnation, requestHistoryCapacity)
    val requests: StateFlow<RpcHostRequests> = store.requests
    val diagnostics: StateFlow<RpcDiagnostics> = store.diagnostics
    var onPairRequest: (suspend (RpcLink, WireMessage) -> Unit)? = null

    private val authorizer: RpcHostEngineAuthorizer = RpcHostEngineAuthorizer(trusted, incarnation)
    private val transport: RpcHostEngineTransport =
        RpcHostEngineTransport(store, authorizer, budget, clock, trusted, incarnation)
    private val executor: RpcHostEngineExecutor = RpcHostEngineExecutor(
        scope, store, authorizer, transport, budget, clock, trusted, incarnation,
    )
    private val invocation: RpcHostEngineInvocation = RpcHostEngineInvocation(
        procedures, budget, clock, trusted, store, authorizer, transport, executor,
    )

    private val sweeper = scope.launch {
        while (isActive) {
            val waitMs = store.nextSweepDelay() ?: break
            if (waitMs == Long.MAX_VALUE) {
                store.sweepWake.receiveCatching().getOrNull() ?: break
                continue
            }
            if (waitMs > 0L) {
                withTimeoutOrNull(waitMs) { store.sweepWake.receiveCatching() }
            }
            sweep()
        }
    }

    fun notificationDropped() {
        store.notificationDropped()
    }

    fun recordTransportFailure(code: RpcTransportFailureCode) {
        store.recordTransportFailure(code)
    }

    fun publishRetainedBytes() {
        store.publishRetainedBytes()
    }

    suspend fun attach(link: RpcLink) {
        val fingerprint = checkNotNull(link.identity.fingerprint)
        val (accepted, old) = store.attachLink(link, fingerprint)
        if (!accepted) {
            withContext(NonCancellable) { link.close() }
            throw RpcFailure(RpcFailureKind.Closed, RpcFailurePhase.Admission)
        }
        if (old != null && old !== link) {
            // Detach is already committed under lock; start closing the superseded
            // transport immediately without blocking admission if a native close suspends.
            scope.launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    old.close()
                } catch (_: Exception) {
                    /* Core retains incomplete cleanup. */
                }
            }
        }
    }

    suspend fun detach(link: RpcLink) {
        store.detachLink(link)
    }

    suspend fun onMessage(link: RpcLink, message: WireMessage) {
        val pin = checkNotNull(link.identity.fingerprint)
        if (message.kind == WireKind.Hello) {
            if (!store.acceptHello(pin, link, trusted)) {
                link.close()
                return
            }
            transport.send(
                link,
                WireMessage(
                    WireKind.Ready, message.id, incarnation,
                    code = if (link.admission == PeerAdmission.Trusted) 1 else 2,
                ),
            )
            return
        }
        if (!store.isLinkReady(pin, link)) transport.protocolFailure(link)
        if (message.incarnation != incarnation) {
            if (message.name.isNotEmpty()) {
                transport.refuse(link, message, WireFailure.HostRestarted)
            } else {
                link.close()
            }
            return
        }
        if (message.kind == WireKind.PairRequest || message.kind == WireKind.RequestApproval) {
            onPairRequest?.invoke(link, message) ?: transport.protocolFailure(link)
            return
        }
        if (link.admission != PeerAdmission.Trusted || !trusted(pin)) {
            link.close()
            return
        }
        when (message.kind) {
            WireKind.Invoke -> invocation.invoke(link, message, pin)
            WireKind.Status, WireKind.Cancel, WireKind.Receipt -> invocation.control(link, message, pin)
            else -> transport.protocolFailure(link)
        }
    }

    suspend fun revoke(pin: PeerFingerprint) {
        val affected = store.markPeerActiveRecordsCancelled(pin)
        for (record in affected) {
            executor.completeQueued(record, WireFailure.CancelledBeforeStart)
            record.job.value?.cancel()
        }
        store.linkFor(pin)?.close()
    }

    suspend fun <T> tryNotifyScoped(
        authorizationScope: RpcAuthorizationScope,
        notification: RpcNotification<T>,
        value: T,
        authorize: suspend (RpcAuthorizationContext) -> Boolean,
    ): RpcNotifyResult = transport.tryNotifyScoped(authorizationScope, notification, value, authorize)

    suspend fun <T> tryNotifyScopedFrom(
        originalPhysicalSession: RpcPhysicalSession?,
        authorizationScope: RpcAuthorizationScope,
        notification: RpcNotification<T>,
        value: T,
        authorize: suspend (RpcAuthorizationContext) -> Boolean,
    ): RpcNotifyResult = transport.tryNotifyScopedFrom(
        originalPhysicalSession, authorizationScope, notification, value, authorize,
    )

    suspend fun revokeApplicationSession(session: RpcApplicationSession) = withContext(NonCancellable) {
        session.revoke() // Fence every future admission/handler/output commit before collecting owned work.
        val affected = store.markSessionActiveRecordsCancelled(session)
        affected.forEach { it.job.value?.cancel() }
        for (record in affected) executor.completeQueued(record, WireFailure.CancelledBeforeStart)
    }

    suspend fun trustedLink(pin: PeerFingerprint): RpcLink? = store.trustedLink(pin, trusted)

    suspend fun sweep() {
        val expired = store.sweepExpired()
        expired.forEach { executor.completeQueued(it, WireFailure.DeadlineBeforeStart) }
    }

    suspend fun close() = withContext(NonCancellable) {
        sweeper.cancel()
        store.sweepWake.close()
        val snapshot = store.beginCloseAndSnapshot()
        var cleanupFailed = false
        // Always seal/cancel work even when one transport reports an incomplete native teardown.
        for (record in snapshot.second) {
            try {
                executor.completeQueued(record, WireFailure.CancelledBeforeStart)
                record.job.value?.cancel()
            } catch (_: Exception) {
                cleanupFailed = true
            }
        }
        for (batch in snapshot.first.chunked(16)) {
            val released = coroutineScope {
                batch.map { link ->
                    async {
                        try {
                            link.close()
                            true
                        } catch (_: Exception) {
                            false
                        }
                    }
                }.awaitAll()
            }
            if (released.any { !it }) cleanupFailed = true
        }
        store.clearCompletedAndLinksOnClose()
        if (cleanupFailed) throw RpcFailure(RpcFailureKind.Closed, RpcFailurePhase.Admission)
    }
}
