@file:OptIn(ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.OutboundRoute
import dev.p2pkit.core.transport.OutboundRouteUnavailable
import dev.p2pkit.core.transport.PeerOrigin
import dev.p2pkit.core.transport.RawConnection
import dev.p2pkit.transport.lan.interop.p2pkit_nw_required_lan_interface_index
import kotlin.concurrent.Volatile
import kotlin.time.TimeSource
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import platform.Network.nw_connection_create
import platform.Network.nw_connection_t
import platform.Network.nw_endpoint_create_host
import platform.Network.nw_endpoint_t
import platform.Network.nw_parameters_t

/**
 * Owns Apple outbound TCP dialing, exact [OutboundRoute] replay, pending dial cancellation,
 * and retained route-dial cleanup tracking.
 *
 * Lock ordering: `startMutex` -> [dialMutex], never reversed.
 */
internal class IosLanOutboundDialer(
    private val ownerTransport: DataTransport,
    private val endpointRegistry: IosEndpointRegistry,
    private val policy: OrganizationLan?,
    private val isClosed: () -> Boolean,
    private val selectedParameters: suspend () -> nw_parameters_t,
    private val wrapConnection: (nw_connection_t) -> IosConnectionHandle,
    private val rejectNativeConnection: (nw_connection_t, String) -> Unit,
    private val beforeDialOwnershipHandoffForTest: (() -> Unit)?,
    private val outboundEndpointProvider: (nw_connection_t) -> LanTcpEndpoint?,
    private val outboundInterfaceIndexForTest: ((nw_parameters_t) -> Int?)?,
) {
    private val dialMutex = Mutex()
    private val pendingDials = mutableSetOf<IosConnectionHandle>()
    private val retainedRouteDialCleanups = mutableSetOf<IosConnectionHandle>()
    @Volatile private var dialGeneration: Long = 0

    suspend fun hasRetainedRouteCleanups(): Boolean = dialMutex.withLock {
        retainedRouteDialCleanups.isNotEmpty()
    }

    fun canConnect(peer: InternalPeer): Boolean {
        if (policy != null) return peer.lanEndpoints().any { policy.allows(it.host) }
        if (endpointRegistry.get(peer.publicPeer.id) != null) return true
        // Manual-IP fallback: peers registered via ManualPeerRegistrar
        // carry a TransportHint(LAN, host, port) that we can dial directly,
        // mirroring how JvmLanDataTransport handles them.
        return peer.transportHints.any {
            it.type == TransportKind.LAN && !it.host.isNullOrBlank() && (it.port ?: 0) > 0
        }
    }

    suspend fun connect(peer: InternalPeer): RawConnection {
        val expectedGeneration = dialMutex.withLock {
            if (isClosed()) throw stoppedDialFailure()
            dialGeneration
        }
        val pid8 = peer.publicPeer.id.value.take(8)
        // PeerRegistry puts the locally registered manual contribution first.
        // A Bonjour result with the same claimed identity must not shadow that
        // endpoint. A discovered hint/fingerprint alone grants no preference.
        val hasManualLanEndpoint = peer.origin == PeerOrigin.Manual &&
            peer.transportHints.firstOrNull()?.let { hint ->
                hint.type == TransportKind.LAN && !hint.host.isNullOrBlank() &&
                    (hint.port ?: 0) in 1..65_535
            } == true
        val cachedLease = if (policy == null && !hasManualLanEndpoint) {
            endpointRegistry.lease(peer.publicPeer.id)
        } else {
            null
        }
        IosLanDebug.log(
            "connect",
            "begin peer=$pid8 name=${peer.publicPeer.name} " +
                "cachedEndpoint=${cachedLease != null} " +
                "browserGeneration=${cachedLease?.browserGeneration ?: -1}"
        )
        val endpoint: nw_endpoint_t = cachedLease?.endpoint
            ?: peer.transportHints.firstOrNull {
                it.type == TransportKind.LAN && !it.host.isNullOrBlank() && (it.port ?: 0) in 1..65_535 &&
                    (policy == null || policy.allows(it.host!!))
            }?.let { hint ->
                IosLanDebug.log(
                    "connect",
                    "manual-IP fallback peer=$pid8 host=${hint.host} port=${hint.port}"
                )
                nw_endpoint_create_host(hint.host!!, hint.port!!.toString())
            }
            ?: run {
                IosLanDebug.log(
                    "connect",
                    "ABORT peer=$pid8 — no transport available (no cached endpoint, no manual-IP hint)"
                )
                throw P2pError.NoTransportAvailable(peer.publicPeer)
            }
        return connectEndpoint(endpoint, expectedGeneration, IosLanDataTransport.CONNECT_TIMEOUT_MILLIS) { reason ->
            invalidateFailedEndpoint(peer, cachedLease, reason)
        }
    }

    private inner class ConnectedRoute(
        val generation: Long,
        val endpoint: LanTcpEndpoint,
        val requiredInterfaceIndex: Int?
    ) : OutboundRoute {
        override val transport: DataTransport = ownerTransport
        override val isCurrent: Boolean get() = isDialGenerationActive(generation)
        override suspend fun connect(timeoutMillis: Long): RawConnection {
            require(timeoutMillis > 0) { "Route connect timeout must be positive" }
            currentCoroutineContext().ensureActive()
            if (!isCurrent) throw OutboundRouteUnavailable("iOS LAN outbound route generation retired")
            return connectEndpoint(
                null, generation, minOf(timeoutMillis, IosLanDataTransport.CONNECT_TIMEOUT_MILLIS), this
            )
        }
    }

    /** One ownership transaction for ordinary dialing and exact replay of an ORIGINAL generation. */
    private suspend fun connectEndpoint(
        endpoint: nw_endpoint_t,
        expectedGeneration: Long,
        timeoutMillis: Long,
        replayRoute: ConnectedRoute? = null,
        failedEndpoint: (String) -> Unit = {}
    ): RawConnection {
        val started = TimeSource.Monotonic.markNow()
        fun remainingMillis(): Long = if (replayRoute == null) timeoutMillis else {
            (timeoutMillis - started.elapsedNow().inWholeMilliseconds).also {
                if (it <= 0) throw LanRouteRejected("iOS LAN outbound route probe deadline expired")
            }
        }
        fun connectionFailure(message: String): Exception =
            if (replayRoute == null) P2pError.ConnectionFailed(message) else LanRouteRejected(message)
        if (!isDialGenerationActive(expectedGeneration)) {
            if (replayRoute != null) throw OutboundRouteUnavailable("iOS LAN outbound route generation retired")
            throw stoppedDialFailure()
        }
        val params = if (replayRoute == null) selectedParameters() else {
            withTimeoutOrNull(timeoutMillis) { selectedParameters() }
        }
        // Parameter/path-monitor failure does not attest native retirement, so cannot permit fallback.
        if (params == null) throw P2pError.ConnectionFailed("iOS LAN TCP parameters unavailable")
        currentCoroutineContext().ensureActive()
        if (!isDialGenerationActive(expectedGeneration)) {
            if (replayRoute != null) throw OutboundRouteUnavailable("iOS LAN outbound route generation retired")
            throw stoppedDialFailure()
        }
        fun requiredInterfaceMatches(): Boolean = replayRoute == null ||
            replayRoute.requiredInterfaceIndex == optionalRouteObservation { requiredInterfaceIndex(params) }
        if (!requiredInterfaceMatches()) {
            throw OutboundRouteUnavailable("iOS LAN outbound route required interface changed")
        }
        remainingMillis()
        val conn = (if (replayRoute == null) nw_connection_create(endpoint, params)
        else replayRoute.endpoint.appleConnection(params)) ?: run {
            failedEndpoint("nw_connection_create returned null")
            throw P2pError.ConnectionFailed("nw_connection_create returned null")
        }
        val raw = try {
            wrapConnection(conn)
        } catch (error: Throwable) {
            // A cancel request alone cannot justify a fallback after an opaque wrapper failure.
            rejectNativeConnection(conn, "outbound connection wrapper failure")
            throw error
        }
        var handedOff = false
        try {
            // Own the raw before the first suspendable pending-admission lock; cancellation here must retire it too.
            val registered = dialMutex.withLock {
                if (isDialGenerationActive(expectedGeneration) && requiredInterfaceMatches()) {
                    pendingDials.add(raw)
                } else false
            }
            if (!registered) throw connectionFailure("iOS LAN transport stopped before outbound ownership commit")
            val terminal = withTimeoutOrNull(remainingMillis()) {
                raw.state.first { it != ConnectionState.Connecting }
            } ?: run {
                failedEndpoint("connect timeout")
                throw connectionFailure("iOS LAN connect timed out after ${timeoutMillis}ms")
            }
            if (!isDialGenerationActive(expectedGeneration)) {
                throw connectionFailure("iOS LAN transport stopped during outbound connect")
            }
            if (terminal != ConnectionState.Connected) {
                failedEndpoint("terminal state=$terminal")
                throw connectionFailure("iOS LAN connect failed (state=$terminal)")
            }
            val observedEndpoint = optionalRouteObservation { outboundEndpointProvider(conn) }
            if (replayRoute != null && (observedEndpoint != replayRoute.endpoint || !requiredInterfaceMatches() ||
                policy?.allowsAppleConnection(conn) == false)
            ) throw LanRouteRejected("iOS LAN outbound route numeric destination or path changed")
            val route = replayRoute ?: run {
                val observedIndex = optionalRouteObservation { requiredInterfaceIndex(params) }
                val requiresInterface = policy != null || outboundInterfaceIndexForTest != null
                observedEndpoint?.takeIf { !requiresInterface || observedIndex != null }?.let {
                    ConnectedRoute(expectedGeneration, it, observedIndex)
                }
            }
            val result = if (route == null) raw else LanOutboundRouteConnection(raw, route)
            remainingMillis()
            currentCoroutineContext().ensureActive()
            beforeDialOwnershipHandoffForTest?.invoke()
            currentCoroutineContext().ensureActive()
            remainingMillis()
            if (replayRoute != null && policy?.allowsAppleConnection(conn) == false) {
                throw LanRouteRejected("iOS LAN outbound route path changed before handoff")
            }
            handedOff = dialMutex.withLock {
                if (isDialGenerationActive(expectedGeneration) && requiredInterfaceMatches()) {
                    pendingDials.remove(raw)
                } else false
            }
            if (!handedOff) throw connectionFailure("iOS LAN transport stopped before outbound ownership handoff")
            return result
        } catch (error: Throwable) {
            val cleanupFailure = if (replayRoute == null) {
                runCatching { raw.cancelNow("uncommitted outbound connection") }.exceptionOrNull()
            } else {
                retireRouteDial(raw)
            }
            if (replayRoute != null) rethrowRouteCancellation(error, cleanupFailure)
            if (error is LanRouteRejected && cleanupFailure == null && error.suppressedExceptions.isEmpty()) {
                throw OutboundRouteUnavailable("iOS LAN outbound route unavailable after observed native retirement")
            }
            cleanupFailure?.let(error::addSuppressed)
            throw error
        } finally {
            // No suspension after a successful ownership handoff (including prompt-result cancellation).
            if (!handedOff) withContext(NonCancellable) {
                dialMutex.withLock { pendingDials.remove(raw) }
            }
        }
    }

    suspend fun stopPendingDials(reason: String) {
        val pending = dialMutex.withLock {
            dialGeneration += 1
            pendingDials.toList().also { pendingDials.clear() }
        }
        pending.forEach { it.cancelNow(reason) }
    }

    suspend fun releaseRetainedRouteDials() {
        val pending = dialMutex.withLock { retainedRouteDialCleanups.toList() }
        val failures = pending.mapNotNull { retireRouteDial(it) }
        if (failures.isNotEmpty()) throw IllegalStateException(
            "iOS LAN outbound route ownership remains after cleanup", failures.first()
        ).also { failure -> failures.drop(1).forEach(failure::addSuppressed) }
    }

    private fun requiredInterfaceIndex(parameters: nw_parameters_t): Int? {
        outboundInterfaceIndexForTest?.let { return it(parameters)?.takeIf { index -> index > 0 } }
        val selected = policy ?: return null
        return p2pkit_nw_required_lan_interface_index(
            parameters, selected.interfaceName, selected.localAddress
        ).toInt().takeIf { it > 0 }
    }

    private inline fun <T> optionalRouteObservation(read: () -> T): T? = try {
        read()
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        null
    }

    private fun isDialGenerationActive(expected: Long): Boolean = !isClosed() && dialGeneration == expected

    /** Unconfirmed cleanup remains transport-owned and is retried by stop/close, never hidden by fallback. */
    private suspend fun retireRouteDial(raw: IosConnectionHandle): Throwable? = withContext(NonCancellable) {
        dialMutex.withLock {
            pendingDials.remove(raw)
            retainedRouteDialCleanups.add(raw)
        }
        try {
            raw.cancelNow("outbound route retirement")
            val retired = withTimeoutOrNull(IosLanDataTransport.LISTENER_CANCEL_TIMEOUT_MILLIS) {
                raw.awaitNativeRetirement()
            } == true
            if (retired) {
                dialMutex.withLock { retainedRouteDialCleanups.remove(raw) }
                null
            } else {
                IllegalStateException("iOS LAN outbound route native retirement is unconfirmed")
            }
        } catch (error: Throwable) {
            error
        }
    }

    private fun invalidateFailedEndpoint(
        peer: InternalPeer,
        cachedLease: IosEndpointRegistry.Lease?,
        reason: String
    ) {
        if (cachedLease == null) return
        val removed = endpointRegistry.removeIfCurrent(peer.publicPeer.id, cachedLease)
        IosLanDebug.log(
            "connect",
            "cached endpoint invalidation peer=${peer.publicPeer.id.value.take(8)} " +
                "generation=${cachedLease.browserGeneration} removed=$removed reason=$reason"
        )
    }

    private fun stoppedDialFailure(): P2pError.ConnectionFailed =
        P2pError.ConnectionFailed("iOS LAN data transport stopped during connect")
}
