package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.rpc.RpcAuthenticationContext
import dev.p2pkit.rpc.RpcAuthorizationContext
import dev.p2pkit.rpc.RpcAuthorizationOperation
import dev.p2pkit.rpc.RpcAuthorizationScope
import dev.p2pkit.rpc.RpcPhysicalSession
import dev.p2pkit.rpc.RpcRequestId
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull

/** Timeout-bounded legacy, scoped, and notification authorization checks for [RpcHostEngine]. */
internal class RpcHostEngineAuthorizer(
    private val trusted: (PeerFingerprint) -> Boolean,
    private val incarnation: String,
) {
    internal suspend fun allowed(
        procedure: RegisteredProcedure,
        link: RpcLink,
        remainingMillis: Long = AUTHORIZATION_TIMEOUT_MILLIS,
    ): Boolean {
        val pin = link.identity.fingerprint ?: return false
        if (!trusted(pin) || remainingMillis <= 0) return false
        return try {
            // Also applies during NonCancellable result finalization: an otherwise cooperative
            // authorizer must not hold execution slots/leases forever after the handler exits.
            withTimeoutOrNull(minOf(remainingMillis, AUTHORIZATION_TIMEOUT_MILLIS)) {
                procedure.authorize(link.identity) && trusted(pin)
            } == true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            false
        }
    }

    internal suspend fun authenticate(
        procedure: RegisteredProcedure,
        link: RpcLink,
        pin: PeerFingerprint,
        physicalSession: RpcPhysicalSession,
        body: OwnedBytes,
        budget: PayloadBudget,
        remainingMillis: Long,
    ): RpcAuthorizationScope? = try {
        if (!trusted(pin) || remainingMillis <= 0) {
            null
        } else {
            withTimeoutOrNull(minOf(remainingMillis, AUTHORIZATION_TIMEOUT_MILLIS)) {
                procedure.authenticate(RpcAuthenticationContext(link.identity, physicalSession), body, budget)
            }
        }
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        null
    }

    internal suspend fun allowedScope(
        procedure: RegisteredProcedure,
        identity: PeerIdentity,
        requestId: String,
        authorizationScope: RpcAuthorizationScope,
        operation: RpcAuthorizationOperation,
        originalPhysicalSession: RpcPhysicalSession?,
        physicalSession: RpcPhysicalSession,
        remainingMillis: Long = AUTHORIZATION_TIMEOUT_MILLIS,
    ): Boolean {
        val pin = identity.fingerprint ?: return false
        if (!procedure.scoped || authorizationScope.session.peer != pin || !trusted(pin) ||
            !authorizationScope.session.isActive || remainingMillis <= 0
        ) return false
        return try {
            withTimeoutOrNull(minOf(remainingMillis, AUTHORIZATION_TIMEOUT_MILLIS)) {
                procedure.authorize(
                    RpcAuthorizationContext(
                        identity, RpcRequestId(requestId), procedure.name, procedure.version, incarnation,
                        authorizationScope, operation, originalPhysicalSession, physicalSession,
                    ),
                ) && trusted(pin) && authorizationScope.session.isActive
            } == true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            false
        }
    }

    internal suspend fun allowedRecord(
        record: RpcHostEngineRecord,
        physicalSession: RpcPhysicalSession,
        operation: RpcAuthorizationOperation,
        remainingMillis: Long = AUTHORIZATION_TIMEOUT_MILLIS,
    ): Boolean = record.authorizationScope?.let {
        allowedScope(
            record.procedure, physicalSession.peer, record.key.id, it, operation,
            record.physicalSession, physicalSession, remainingMillis,
        )
    } ?: error("Scoped authorization requires original facts")

    internal suspend fun authorizeNotification(
        authorizationScope: RpcAuthorizationScope,
        context: RpcAuthorizationContext,
        authorize: suspend (RpcAuthorizationContext) -> Boolean,
    ): Boolean {
        val session = authorizationScope.session
        if (!session.isActive || !trusted(session.peer)) return false
        return try {
            withTimeoutOrNull(AUTHORIZATION_TIMEOUT_MILLIS) {
                authorize(context) && session.isActive && trusted(session.peer)
            } == true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            false
        }
    }

    internal fun disclosureOperation(kind: WireKind): RpcAuthorizationOperation = when (kind) {
        WireKind.Success -> RpcAuthorizationOperation.Success
        WireKind.ApplicationError -> RpcAuthorizationOperation.ApplicationError
        WireKind.Running -> RpcAuthorizationOperation.Running
        WireKind.Notify -> RpcAuthorizationOperation.Notification
        else -> RpcAuthorizationOperation.Failure
    }

    private companion object {
        const val AUTHORIZATION_TIMEOUT_MILLIS: Long = 5_000
    }
}
