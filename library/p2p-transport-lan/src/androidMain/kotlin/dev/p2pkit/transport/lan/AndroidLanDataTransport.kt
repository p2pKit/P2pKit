package dev.p2pkit.transport.lan

import android.net.Network
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.HasLocalTcpEndpoint
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.OutboundRoute
import dev.p2pkit.core.transport.RawConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import dev.p2pkit.transport.lan.AndroidLanDiag as Log

/**
 * Android TCP data transport backed by the shared [SocketLanDataTransport] engine.
 */
internal class AndroidLanDataTransport(
    private val registration: LanServiceRegistration,
    private val networkState: AndroidLanNetworkState? = null,
    private val socketFactory: (Network?) -> Socket = { SocketChannel.open().socket() },
    private val serverSocketFactory: () -> ServerSocket = { ServerSocketChannel.open().socket() },
    private val beforeListenerResourceCheckForTest: (() -> Unit)? = null,
    private val beforeDialOwnershipHandoffForTest: (() -> Unit)? = null,
    private val afterListenerDetachForTest: (() -> Unit)? = null,
    private val policy: OrganizationLan? = null,
    private val role: LanRole = LanRole.Host,
    private val logger: P2pLogger = P2pLogger.NoOp,
) : DataTransport, HasLocalTcpEndpoint {

    private val io = AndroidLanIo(policy != null)
    private val lastSlowDiagNanos = AtomicLong(Long.MIN_VALUE)
    private val pathWatchdogScope = policy?.let { CoroutineScope(SupervisorJob() + io.watchdog) }
    private val pathWatchdog = pathWatchdogScope?.let { scope ->
        SocketPathWatchdog(
            scope = scope,
            readSnapshot = { readAndroidSocketPathSnapshot(networkState) },
            onSlowSnapshot = { elapsedMillis ->
                emitSlowPathDiagnostic("slow path-watchdog snapshot elapsed=${elapsedMillis}ms")
            },
        )
    }

    private data class RouteContext(
        val network: Network?,
        val localAddress: LanNumericAddress,
        val fingerprint: String,
        val revision: Long
    )

    private val delegate = SocketLanDataTransport(
        owner = this,
        registration = registration,
        policy = policy,
        role = role,
        setupDispatcher = io.setup,
        acceptDispatcher = io.accept,
        beforeListenerResourceCheckForTest = beforeListenerResourceCheckForTest,
        beforeDialOwnershipHandoffForTest = beforeDialOwnershipHandoffForTest,
        afterListenerDetachForTest = afterListenerDetachForTest,
        hooks = AndroidPlatformHooks(),
    )

    override val type: TransportKind = TransportKind.LAN
    override val priority: Int = 100

    override val tcpPort: StateFlow<Int?> = delegate.tcpPort

    override suspend fun start(): Result<Unit> = delegate.start()

    override fun canConnect(peer: InternalPeer): Boolean = delegate.canConnect(peer)

    override suspend fun connect(peer: InternalPeer): RawConnection = delegate.connect(peer)

    override fun incomingConnections(): Flow<RawConnection> = delegate.incomingConnections()

    override suspend fun stop(): Unit = delegate.stop()

    override suspend fun close(): Unit = delegate.close()

    private fun AndroidLanDialRoute.routeContext(): RouteContext? = localAddress.lanNumericAddress()?.let {
        RouteContext(network, it, fingerprint, revision)
    }

    private inner class AndroidPlatformHooks :
        SocketLanPlatformHooks<AndroidLanDialRoute?, AndroidLanDialRoute?, Unit, RouteContext, Network?> {

        override val routeErrorPrefix: String = "Android LAN"

        override fun log(category: String, message: String) {
            Log.d(TAG, message)
            if (logger !== P2pLogger.NoOp) {
                val safeCategory = sanitizeLanDiagnostic(category)
                val safeMessage = sanitizeLanDiagnostic(message)
                runCatching { logger.debug("[lan/$safeCategory] $safeMessage") }
            }
        }

        override fun formatStopListenerLog(closed: Boolean, localSocketAddress: SocketAddress?): String =
            "${if (closed) "close" else "stop"}: shutting down server socket $localSocketAddress"

        override fun validateBeforeStart(): Throwable? {
            if (policy != null && networkState?.selectedRoute()?.network == null) {
                val message = "organization LAN start rejected: SelectedInterfaceUnsafeOrDown"
                runCatching { Log.w(TAG, message) }
                if (logger !== P2pLogger.NoOp) {
                    runCatching { logger.warn("[lan/org-lan] $message") }
                }
                return P2pError.ConnectionFailed(
                    "Selected organization LAN network is unavailable (SelectedInterfaceUnsafeOrDown)"
                )
            }
            return null
        }

        override fun prepareListenerBind(): AndroidLanDialRoute? {
            if (policy == null) return null
            val selected = networkState?.selectedRoute()
            if (selected?.network == null) {
                val message = "organization LAN listen rejected: SelectedInterfaceUnsafeOrDown"
                runCatching { Log.w(TAG, message) }
                if (logger !== P2pLogger.NoOp) {
                    runCatching { logger.warn("[lan/org-lan] $message") }
                }
                throw P2pError.ConnectionFailed(
                    "Selected organization LAN network is unavailable (SelectedInterfaceUnsafeOrDown)"
                )
            }
            return selected
        }

        override fun createListenerSocket(bindContext: AndroidLanDialRoute?): ServerSocket =
            if (policy == null) serverSocketFactory()
            else AndroidNetworkServerSocket(checkNotNull(bindContext?.network))

        override fun configureAndBindListenerSocket(
            socket: ServerSocket,
            port: Int,
            bindContext: AndroidLanDialRoute?
        ) {
            socket.reuseAddress = true
            if (socket.channel != null) {
                runCatching {
                    if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                        socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                    }
                }
            }
            val address = if (policy == null) InetSocketAddress(port) else {
                InetSocketAddress(checkNotNull(bindContext).localAddress, port)
            }
            socket.bind(address)
            if (policy != null) {
                val current = networkState?.selectedRoute()
                if (current?.network != bindContext?.network || current?.localAddress != bindContext?.localAddress ||
                    !policy.isLocal(socket.inetAddress?.hostAddress.orEmpty())
                ) throw P2pError.ConnectionFailed("Organization LAN changed during listener bind")
            }
        }

        override suspend fun prepareDialSession(): AndroidLanDialRoute? {
            val selectedRoute = try {
                withContext(io.setup) { networkState?.selectedRoute() }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Throwable) {
                if (error !is Exception) throw error
                throw P2pError.ConnectionFailed(
                    "Android LAN route selection failed (${error::class.simpleName}: " +
                        error.message.orEmpty() + ")"
                ).also { failure -> failure.addSuppressed(error) }
            }
            if (networkState != null && selectedRoute == null) {
                throw P2pError.ConnectionFailed(
                    "No Android LAN route is available; start LAN discovery/advertising and retry"
                )
            }
            return selectedRoute
        }

        override fun formatDialAttemptLog(
            pid8: String,
            endpoint: LanEndpoint,
            timeoutMillis: Int,
            session: AndroidLanDialRoute?
        ): String =
            "connect peer=$pid8 -> ${endpoint.host}:${endpoint.port} " +
                "network=${session?.network} local=${session?.localAddress?.hostAddress} " +
                "route=${session?.fingerprint} " +
                "(timeout=${timeoutMillis}ms)"

        override fun openDialSocket(
            session: AndroidLanDialRoute?,
            endpoint: LanEndpoint,
            closeOnFailure: (Socket) -> Throwable?
        ): DialSocketOpenResult<Unit> {
            var createdSocket: Socket? = null
            return try {
                val socket = socketFactory(session?.network).also { candidate ->
                    createdSocket = candidate
                    // Public Network.bindSocket(Socket) binds this original unconnected channel.
                    // Retain it above first, so a binding failure stays under existing cleanup ownership.
                    if (candidate.channel != null) session?.network?.bindSocket(candidate)
                    // Hotspot/AP host mode is often absent from
                    // ConnectivityManager, so the discovery selector exposes
                    // an explicit Java-interface address with network=null.
                    // Binding that local address before connect is the only
                    // safe way to prevent the kernel from choosing cellular.
                    if (session != null && (session.network == null || policy != null)) {
                        candidate.bind(InetSocketAddress(session.localAddress, 0))
                    }
                }
                DialSocketOpenResult.Opened(socket, Unit)
            } catch (error: Throwable) {
                val cleanupFailure = createdSocket?.let(closeOnFailure)
                if (error is CancellationException || error !is Exception) {
                    cleanupFailure?.let(error::addSuppressed)
                    throw error
                }
                val routeReason =
                    "route setup failed (${error::class.simpleName}: ${error.message.orEmpty()})"
                if (cleanupFailure != null) {
                    throw P2pError.ConnectionFailed(
                        "TCP route setup cleanup failed: ${endpoint.host}:${endpoint.port} $routeReason"
                    ).also { failure ->
                        failure.addSuppressed(error)
                        failure.addSuppressed(cleanupFailure)
                    }
                }
                DialSocketOpenResult.SetupFailed(routeReason)
            }
        }

        override fun prepareDialConnection(
            socket: Socket,
            endpoint: LanEndpoint,
            session: AndroidLanDialRoute?,
            candidateContext: Unit
        ): InetSocketAddress {
            val destination = if (policy == null) InetSocketAddress(endpoint.host, endpoint.port)
            else InetSocketAddress(policy.androidNumeric(endpoint.host), endpoint.port)
            if (socket.channel != null) {
                runCatching {
                    if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                        socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                    }
                }
            }
            return destination
        }

        override fun validateDialedSocket(socket: Socket, session: AndroidLanDialRoute?) {
            if (policy == null) return
            val startNanos = System.nanoTime()
            val allowed = policy.allowsAndroidSocket(socket, networkState?.selectedRoute(), session?.network)
            maybeLogSlowTransportStep("validate-dial", startNanos)
            if (!allowed) {
                throw P2pError.ConnectionFailed("Organization LAN path validation failed")
            }
        }

        override suspend fun captureDialRoute(
            socket: Socket,
            session: AndroidLanDialRoute?,
            candidateContext: Unit,
            createRoute: (LanTcpEndpoint, RouteContext?) -> OutboundRoute
        ): OutboundRoute? = withContext(io.setup) {
            observeOptionalLanRoute {
                val endpoint = socket.connectedLanEndpoint() ?: return@observeOptionalLanRoute null
                val context = session?.routeContext()
                if (networkState != null && (context == null || networkState.routeRevision != context.revision)) {
                    return@observeOptionalLanRoute null
                }
                createRoute(endpoint, context)
            }
        }

        override fun wrapDialedSocket(
            socket: Socket,
            session: AndroidLanDialRoute?,
            candidateContext: Unit,
            route: OutboundRoute?
        ): RawConnection = wrapSocket(socket, session?.network, route, admittedRevision = session?.revision)

        override fun isRouteContextCurrent(context: RouteContext?): Boolean =
            context == null || networkState?.routeRevision == context.revision

        override fun isRouteContextAllowed(endpoint: LanTcpEndpoint, context: RouteContext?): Boolean =
            (networkState == null || networkState.selectedRoute()?.routeContext() == context) &&
                (policy == null || policy.allows(endpoint.address.inetAddress().hostAddress.orEmpty()))

        // Keep the exact original Network, including an explicitly bound hotspot fallback.
        override fun createRouteSocket(context: RouteContext?): Socket = socketFactory(context?.network)

        override fun configureRouteSocketBeforeConnect(socket: Socket, context: RouteContext?) {
            context?.let { routeCtx ->
                if (socket.channel != null) routeCtx.network?.bindSocket(socket)
                if (routeCtx.network == null || policy != null) {
                    socket.bind(InetSocketAddress(routeCtx.localAddress.inetAddress(), 0))
                }
            }
            if (socket.channel != null) {
                runCatching {
                    if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                        socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                    }
                }
            }
        }

        override fun validateReplayedSocket(socket: Socket, context: RouteContext?): Boolean =
            policy == null || policy.allowsAndroidSocket(socket, networkState?.selectedRoute(), context?.network)

        override fun wrapReplayedSocket(
            socket: Socket,
            context: RouteContext?,
            route: OutboundRoute
        ): RawConnection = wrapSocket(socket, context?.network, route, admittedRevision = context?.revision)

        override fun captureAcceptContext(serverSocket: ServerSocket): Network? =
            (serverSocket as? AndroidNetworkServerSocket)?.boundNetwork

        override fun isAcceptedSocketAllowed(socket: Socket, acceptContext: Network?): Boolean {
            val startNanos = System.nanoTime()
            val allowed = if (policy != null) {
                policy.allowsAndroidSocket(socket, networkState?.selectedRoute(), acceptContext)
            } else {
                isSelectedLanAddress(socket.localAddress, socket.inetAddress, acceptContext)
            }
            maybeLogSlowTransportStep("accept-check", startNanos)
            return allowed
        }

        override fun wrapAcceptedSocket(socket: Socket, acceptContext: Network?): RawConnection? {
            if (policy == null) return wrapSocket(socket, acceptContext)
            val startNanos = System.nanoTime()
            val route = networkState?.selectedRoute()
            val allowed = policy.allowsAndroidSocket(socket, route, acceptContext)
            maybeLogSlowTransportStep("accept-claim-check", startNanos)
            if (!allowed) return null
            return wrapSocket(socket, acceptContext, admittedRevision = route?.revision)
        }

        override fun afterCloseFinally() {
            pathWatchdogScope?.cancel()
            networkState?.clear()
        }
    }

    private fun isSelectedLanAddress(
        actual: InetAddress,
        remote: InetAddress,
        boundNetwork: Network? = null,
    ): Boolean {
        if (policy != null) {
            val route = networkState?.selectedRoute()
            return route?.network != null && (if (boundNetwork == null) policy.androidInboundRouteIsVerifiable()
                else route.network == boundNetwork) &&
                policy.isLocal(route.localAddress.hostAddress.orEmpty()) &&
                policy.isLocal(actual.hostAddress.orEmpty()) && policy.allows(remote.hostAddress.orEmpty())
        }
        // Same-host manual provisioning is safe on loopback: packets from a
        // remote machine cannot be routed to a loopback destination.
        if (actual.isLoopbackAddress && remote.isLoopbackAddress) return true
        val state = networkState ?: return true
        val route = runCatching { state.selectedRoute() }.getOrNull() ?: return false
        if (route.localAddress.hostAddress == actual.hostAddress) return true
        if (actual.isLoopbackAddress || actual.isAnyLocalAddress || actual.isMulticastAddress) return false
        // Allow dual-stack sibling addresses (e.g. IPv6 on the same selected LAN
        // network whose primary JmDNS bind address is IPv4).
        val actualKey = actual.lanNumericAddress()
        return route.localAddresses.any { it.address.lanNumericAddress() == actualKey }
    }

    private fun maybeLogSlowTransportStep(stage: String, startNanos: Long) {
        val now = System.nanoTime()
        val elapsedMillis = (now - startNanos) / NANOS_PER_MILLISECOND
        if (elapsedMillis < SLOW_PATH_THRESHOLD_MILLIS) return
        val previous = lastSlowDiagNanos.get()
        if (previous == Long.MIN_VALUE || (now - previous) >= SLOW_LOG_THROTTLE_NANOS) {
            if (lastSlowDiagNanos.compareAndSet(previous, now)) {
                emitSlowPathDiagnostic("slow $stage elapsed=${elapsedMillis}ms")
            }
        }
    }

    private fun emitSlowPathDiagnostic(message: String) {
        val safeMessage = sanitizeLanDiagnostic(message)
        runCatching { Log.w(TAG, safeMessage) }
        if (logger !== P2pLogger.NoOp) {
            runCatching { logger.warn("[lan/slow-path] $safeMessage") }
        }
    }

    private fun wrapSocket(
        socket: Socket,
        boundNetwork: Network? = null,
        route: OutboundRoute? = null,
        admittedRevision: Long? = networkState?.routeRevision,
    ): AndroidRawConnection {
        if (socket.channel != null) {
            runCatching { socket.keepAlive = true }
            runCatching {
                if (socket.sendBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                    socket.sendBufferSize = TARGET_SOCKET_BUFFER_BYTES
                }
                if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                    socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                }
            }
        }
        // Admission just validated this socket against networkState. Hot-path read()/write()
        // checks combine SocketPathWatchdog's O(1) atomic liveness + staleness guard with an
        // O(1) route-revision and bound-network check instead of enumerating NetworkInterfaces.
        val expectedRevision = admittedRevision
        val hotPathPredicate: (() -> Boolean)? = if (policy != null && networkState != null) {
            {
                val observed = networkState.observedRoute
                expectedRevision != null &&
                    networkState.routeRevision == expectedRevision &&
                    observed?.network != null &&
                    (boundNetwork == null || observed.network == boundNetwork)
            }
        } else {
            null
        }
        return AndroidRawConnection(
            socket,
            io = io,
            pathAllowed = hotPathPredicate,
            outboundRoute = route,
            watchPath = pathWatchdog?.let { monitor -> { rejected ->
                monitor.register({ snapshot ->
                    checkNotNull(policy).allowsAndroidSocket(socket, snapshot.route, boundNetwork) { remote ->
                        snapshot.completeLocalAddresses?.contains(remote) ?:
                            (NetworkInterface.getByInetAddress(remote) != null)
                    }
                }, rejected)
            } },
            logSlowPath = ::emitSlowPathDiagnostic,
        )
    }

    internal fun isInboundAddressAllowedForTest(
        actual: InetAddress,
        remote: InetAddress
    ): Boolean = isSelectedLanAddress(actual, remote)

    private companion object {
        const val TAG = "P2pKitLanData"
        const val NANOS_PER_MILLISECOND = 1_000_000L
        const val SLOW_PATH_THRESHOLD_MILLIS = 100L
        const val SLOW_LOG_THROTTLE_NANOS = 5_000L * NANOS_PER_MILLISECOND
    }
}
