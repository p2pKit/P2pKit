package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.rpc.RpcAuthorizationContext
import dev.p2pkit.rpc.RpcAuthorizationOperation
import dev.p2pkit.rpc.RpcAuthorizationScope
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import dev.p2pkit.rpc.RpcNotification
import dev.p2pkit.rpc.RpcNotifyResult
import dev.p2pkit.rpc.RpcPhysicalSession
import dev.p2pkit.rpc.RpcRequestId
import kotlinx.coroutines.CancellationException

/** Outbound wire responses, refusals, protocol failures, and scoped notifications for [RpcHostEngine]. */
internal class RpcHostEngineTransport(
    private val store: RpcHostEngineRecordStore,
    private val authorizer: RpcHostEngineAuthorizer,
    private val budget: PayloadBudget,
    private val clock: RpcClock,
    private val trusted: (PeerFingerprint) -> Boolean,
    private val incarnation: String,
) {
    internal suspend fun <T> tryNotifyScoped(
        authorizationScope: RpcAuthorizationScope,
        notification: RpcNotification<T>,
        value: T,
        authorize: suspend (RpcAuthorizationContext) -> Boolean,
    ): RpcNotifyResult = tryNotifyScopedFrom(null, authorizationScope, notification, value, authorize)

    internal suspend fun <T> tryNotifyScopedFrom(
        originalPhysicalSession: RpcPhysicalSession?,
        authorizationScope: RpcAuthorizationScope,
        notification: RpcNotification<T>,
        value: T,
        authorize: suspend (RpcAuthorizationContext) -> Boolean,
    ): RpcNotifyResult {
        val session = authorizationScope.session
        require(originalPhysicalSession == null || originalPhysicalSession.peer.fingerprint == session.peer) {
            "Notification origin must belong to the application's authenticated peer"
        }
        if (!session.isActive || !trusted(session.peer)) return RpcNotifyResult.NotAuthorized
        val link = store.trustedLink(session.peer, trusted) ?: return RpcNotifyResult.NotConnected
        val id = newWireId()
        val context = RpcAuthorizationContext(
            link.identity, RpcRequestId(id), notification.name, notification.version, incarnation,
            authorizationScope, RpcAuthorizationOperation.Notification, originalPhysicalSession, link.physicalSession,
        )
        if (!authorizer.authorizeNotification(authorizationScope, context, authorize)) {
            return RpcNotifyResult.NotAuthorized
        }
        val body = try {
            RpcBodyCodec.encode(notification.payload, value, notification.limitBytes, budget)
        } catch (failure: RpcFailure) {
            if (failure.kind == RpcFailureKind.Overloaded) {
                store.notificationDropped()
                return RpcNotifyResult.DroppedAtCapacity
            }
            throw failure
        }
        val message = WireMessage(
            WireKind.Notify, id, incarnation, notification.name, notification.version, body = body,
        )
        val authorization = RpcSendAuthorization(session, stillAllowed = { trusted(session.peer) }) {
            authorizer.authorizeNotification(authorizationScope, context, authorize)
        }
        return try {
            if (link.offer(message, clock.now() + 1_000, notification = true, authorization = authorization) == null) {
                store.notificationDropped()
                RpcNotifyResult.DroppedAtCapacity
            } else {
                RpcNotifyResult.Enqueued
            }
        } finally {
            message.release()
            store.publishRetainedBytes()
        }
    }

    internal suspend fun refuse(
        link: RpcLink,
        message: WireMessage,
        reason: WireFailure,
        procedure: RegisteredProcedure? = null,
        authorizationScope: RpcAuthorizationScope? = null,
        physicalSession: RpcPhysicalSession? = null,
    ) {
        store.recordRefused()
        if (message.kind == WireKind.Invoke) {
            store.recordRefusedInvoke(message, checkNotNull(link.identity.fingerprint), reason)
        }
        send(link, store.failure(message, reason), procedure, authorizationScope, physicalSession)
    }

    internal suspend fun send(
        link: RpcLink,
        message: WireMessage,
        procedure: RegisteredProcedure? = null,
        authorizationScope: RpcAuthorizationScope? = null,
        physicalSession: RpcPhysicalSession? = null,
    ) {
        try {
            val authorization = authorizationScope?.let { captured ->
                RpcSendAuthorization(captured.session, stillAllowed = { trusted(captured.session.peer) }) {
                    authorizer.allowedScope(
                        checkNotNull(procedure), link.identity, message.id, captured,
                        authorizer.disclosureOperation(message.kind), physicalSession, link.physicalSession,
                    )
                }
            }
            if (link.offer(message, clock.now() + 10_000, authorization = authorization) != null) return
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Result retention survives a failed connection; never launch an unowned retry.
        }
        store.recordConnectionFailure()
        try {
            link.close()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Explicit host/kit close reobserves retained transport cleanup. Do not kill the sweeper.
        }
    }

    internal suspend fun sendOwned(
        link: RpcLink,
        message: WireMessage,
        procedure: RegisteredProcedure? = null,
        authorizationScope: RpcAuthorizationScope? = null,
        physicalSession: RpcPhysicalSession? = null,
    ) {
        try {
            send(link, message, procedure, authorizationScope, physicalSession)
        } finally {
            message.release()
            store.publishRetainedBytes()
        }
    }

    internal suspend fun protocolFailure(link: RpcLink): Nothing {
        store.recordProtocolFailure()
        link.recordFailure(RpcFailureKind.Protocol)
        link.close()
        throw RpcFailure(RpcFailureKind.Protocol, RpcFailurePhase.Decoding)
    }
}
