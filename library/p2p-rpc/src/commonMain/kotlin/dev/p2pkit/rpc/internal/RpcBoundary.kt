package dev.p2pkit.rpc.internal

import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import dev.p2pkit.rpc.RpcTransportFailureCode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException

internal expect fun classifyPlatformTransportFailure(failure: Throwable): RpcTransportFailureCode?

internal fun safeRpcLogger(logger: P2pLogger): P2pLogger =
    if (logger === P2pLogger.NoOp || logger is SafeRpcLogger) logger else SafeRpcLogger(logger)

private class SafeRpcLogger(private val delegate: P2pLogger) : P2pLogger {
    override fun debug(message: String) {
        runCatching { delegate.debug(message) }
    }

    override fun info(message: String) {
        runCatching { delegate.info(message) }
    }

    override fun warn(message: String, throwable: Throwable?) {
        runCatching { delegate.warn(message, null) }
    }

    override fun error(message: String, throwable: Throwable?) {
        runCatching { delegate.error(message, null) }
    }
}

/**
 * Closed-vocabulary classification of an underlying transport/selection/security failure.
 * Walks at most 8 causes with cycle detection; never exposes raw exception text, endpoints,
 * peer pins, or payloads.
 */
internal fun classifyRpcTransportFailure(
    failure: Throwable,
    discoveryContext: Boolean = false,
): RpcTransportFailureCode {
    val visited = mutableListOf<Throwable>()
    var current: Throwable? = failure
    var fallback: RpcTransportFailureCode? = null
    while (current != null && visited.size < 8 && visited.none { it === current }) {
        visited += current
        classifySelectionToken(current.message)?.let { return it }
        when (current) {
            is P2pError.AuthenticatedIdentityMismatch -> return RpcTransportFailureCode.IdentityMismatch
            is P2pError.AuthenticationFailed -> return RpcTransportFailureCode.AuthenticationFailed
            is P2pError.SecurityConfigurationInvalid -> return RpcTransportFailureCode.SecurityConfigurationInvalid
            is P2pError.AuthorizationRejected -> return RpcTransportFailureCode.AuthorizationRejected
            is P2pError.PermissionMissing -> return RpcTransportFailureCode.PermissionMissing
            is P2pError.ProtocolError, is P2pError.HandshakeRejected -> return RpcTransportFailureCode.ProtocolViolation
            is P2pError.VersionMismatch -> return RpcTransportFailureCode.VersionMismatch
            is TimeoutCancellationException -> return RpcTransportFailureCode.ConnectTimeout
            is P2pError.TransportStartFailed -> {
                if (fallback == null) {
                    fallback = if (discoveryContext) {
                        RpcTransportFailureCode.DiscoveryStartFailed
                    } else {
                        RpcTransportFailureCode.TransportStartFailed
                    }
                }
            }
            is P2pError.TransportInitializationFailed -> {
                if (fallback == null) fallback = RpcTransportFailureCode.TransportStartFailed
            }
            is P2pError.ConnectionFailed -> {
                val specific = classifyConnectionFailedToken(current.message)
                if (specific != null) return specific
                if (fallback == null) fallback = RpcTransportFailureCode.NetworkIoFailed
            }
            else -> {
                val platform = classifyPlatformTransportFailure(current)
                if (platform != null) {
                    if (platform != RpcTransportFailureCode.NetworkIoFailed) return platform
                    if (fallback == null) fallback = platform
                }
            }
        }
        current = current.cause
    }
    return fallback ?: if (discoveryContext) {
        RpcTransportFailureCode.DiscoveryStartFailed
    } else {
        RpcTransportFailureCode.Other
    }
}

private fun classifyConnectionFailedToken(message: String?): RpcTransportFailureCode? {
    if (message.isNullOrEmpty()) return null
    return when {
        "timed out after " in message -> RpcTransportFailureCode.ConnectTimeout
        "refused (" in message -> RpcTransportFailureCode.ConnectRefused
        "unreachable (" in message -> RpcTransportFailureCode.NoRouteToHost
        else -> null
    }
}

private fun classifySelectionToken(message: String?): RpcTransportFailureCode? {
    if (message.isNullOrEmpty()) return null
    return when {
        "CompetingActiveInterfaces" in message -> RpcTransportFailureCode.CompetingActiveInterfaces
        "SnapshotUnavailable" in message -> RpcTransportFailureCode.InterfaceSnapshotUnavailable
        "SelectedInterfaceNotUnique" in message -> RpcTransportFailureCode.SelectedInterfaceNotUnique
        "SelectedInterfaceUnsafeOrDown" in message -> RpcTransportFailureCode.SelectedInterfaceUnsafeOrDown
        "SelectedAddressUnavailable" in message -> RpcTransportFailureCode.SelectedAddressUnavailable
        "Scoped TCP native" in message -> RpcTransportFailureCode.NativeAdapterUnavailable
        "Organization LAN path validation failed" in message ||
            "Organization LAN endpoint rejected" in message ||
            "Scoped TCP destination rejected" in message -> RpcTransportFailureCode.PathPolicyRejected
        "Selected organization LAN" in message ||
            "Scoped Bonjour selected LAN unavailable" in message ||
            "iOS LAN TCP parameters unavailable" in message ->
            RpcTransportFailureCode.SelectedInterfaceUnsafeOrDown
        else -> null
    }
}

internal suspend inline fun <T> rpcBoundary(
    operation: String = "",
    logger: P2pLogger = P2pLogger.NoOp,
    discoveryContext: Boolean = false,
    onFailure: (RpcTransportFailureCode) -> Unit = {},
    action: () -> T,
): T = try {
    action()
} catch (cancelled: CancellationException) {
    throw cancelled
} catch (failure: RpcFailure) {
    if (failure.diagnosticCode != RpcTransportFailureCode.None) {
        onFailure(failure.diagnosticCode)
    }
    throw failure
} catch (failure: Exception) {
    val kind = when (failure) {
        is P2pError.AuthenticationFailed, is P2pError.AuthenticatedIdentityMismatch,
        is P2pError.SecurityConfigurationInvalid -> RpcFailureKind.Authentication
        is P2pError.AuthorizationRejected -> RpcFailureKind.Unauthorized
        is P2pError.PermissionMissing -> RpcFailureKind.PermissionMissing
        is P2pError.ProtocolError, is P2pError.HandshakeRejected -> RpcFailureKind.Protocol
        is P2pError.VersionMismatch -> RpcFailureKind.IncompatibleVersion
        else -> RpcFailureKind.NotConnected
    }
    val code = classifyRpcTransportFailure(failure, discoveryContext = discoveryContext)
    onFailure(code)
    if (logger !== P2pLogger.NoOp) {
        val opLabel = if (operation.isNotEmpty()) "op=$operation " else ""
        runCatching {
            logger.warn("[rpc] ${opLabel}kind=${kind.name} phase=Negotiation code=${code.name}")
        }
    }
    throw RpcFailure(kind, RpcFailurePhase.Negotiation, diagnosticCode = code)
}
