package dev.p2pkit.transport.lan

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
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow

internal class JvmLanDataTransport(
    private val registration: LanServiceRegistration,
    private val socketFactory: () -> Socket = { SocketChannel.open().socket() },
    private val serverSocketFactory: () -> ServerSocket = { ServerSocketChannel.open().socket() },
    private val selectedLanAddress: (() -> InetAddress?)? = null,
    private val beforeListenerResourceCheckForTest: (() -> Unit)? = null,
    private val beforeDialOwnershipHandoffForTest: (() -> Unit)? = null,
    private val afterListenerDetachForTest: (() -> Unit)? = null,
    private val policy: OrganizationLan? = null,
    private val role: LanRole = LanRole.Host,
    private val macBinding: MacLanBinding? = null,
    private val logger: P2pLogger = P2pLogger.NoOp,
) : DataTransport, HasLocalTcpEndpoint {

    // Retained directly on JvmLanDataTransport because JvmLanAcceptLoopResilienceTest reflects it.
    private val serverSocket = AtomicReference<ServerSocket?>(null)
    private val io = JvmLanIo(policy != null)
    private val lastSlowDiagNanos = AtomicLong(Long.MIN_VALUE)
    private val pathWatchdogScope = policy?.let { CoroutineScope(SupervisorJob() + io.watchdog) }
    private val pathWatchdog = pathWatchdogScope?.let { scope ->
        SocketPathWatchdog(
            scope = scope,
            readSnapshot = {
                if (macBinding == null) readJvmLanSocketSnapshot() else macBinding.pathSnapshot()
            },
            onSlowSnapshot = { elapsedMillis ->
                emitSlowPathDiagnostic("slow path-watchdog snapshot elapsed=${elapsedMillis}ms")
            },
        )
    }

    private data class RouteContext(
        val localAddress: LanNumericAddress,
        val interfaceName: String,
        val fingerprint: String
    )

    private class DialCandidateContext(
        var readPause: JvmLanReadPause? = null,
        var boundTarget: JvmLanBindTarget? = null,
    )

    private val delegate = SocketLanDataTransport(
        owner = this,
        registration = registration,
        policy = policy,
        role = role,
        setupDispatcher = io.setup,
        acceptDispatcher = io.accept,
        serverSocket = serverSocket,
        beforeListenerResourceCheckForTest = beforeListenerResourceCheckForTest,
        beforeDialOwnershipHandoffForTest = beforeDialOwnershipHandoffForTest,
        afterListenerDetachForTest = afterListenerDetachForTest,
        hooks = JvmPlatformHooks(),
    )

    override val type: TransportKind = TransportKind.LAN

    /** LAN is the only v0.1 transport; priority just needs to be positive. */
    override val priority: Int = 100

    override val tcpPort: StateFlow<Int?> = delegate.tcpPort

    override suspend fun start(): Result<Unit> = delegate.start()

    override fun canConnect(peer: InternalPeer): Boolean = delegate.canConnect(peer)

    override suspend fun connect(peer: InternalPeer): RawConnection = delegate.connect(peer)

    override fun incomingConnections(): Flow<RawConnection> = delegate.incomingConnections()

    override suspend fun stop(): Unit = delegate.stop()

    override suspend fun close(): Unit = delegate.close()

    private fun JvmLanBindTarget.routeContext(): RouteContext? = address.lanNumericAddress()?.let {
        RouteContext(it, interfaceName, fingerprint)
    }

    private inner class JvmPlatformHooks :
        SocketLanPlatformHooks<Unit, Unit, DialCandidateContext, RouteContext, Unit> {

        override val routeErrorPrefix: String = "LAN"

        override fun log(category: String, message: String) {
            JvmLanDiag.log(category, message)
            if (logger !== P2pLogger.NoOp) {
                val safeCategory = sanitizeLanDiagnostic(category)
                val safeMessage = sanitizeLanDiagnostic(message)
                runCatching { logger.debug("[lan/$safeCategory] $safeMessage") }
            }
        }

        override fun formatStopListenerLog(closed: Boolean, localSocketAddress: SocketAddress?): String =
            "${if (closed) "closing" else "stopping"} server socket $localSocketAddress"

        override fun validateBeforeStart(): Throwable? {
            runCatching { macBinding?.activate() }.exceptionOrNull()?.let { return it }
            if (policy != null) {
                val (target, failureCode) = selectTargetWithDiagnostics(policy, "start")
                if (target == null) {
                    return P2pError.ConnectionFailed(
                        "Selected organization LAN interface is unavailable ($failureCode)"
                    )
                }
            }
            return null
        }

        override fun onStartFailed() {
            macBinding?.seal()
        }

        override fun prepareListenerBind() = Unit

        override fun createListenerSocket(bindContext: Unit): ServerSocket =
            if (macBinding == null) serverSocketFactory() else macBinding.listener()

        override fun configureAndBindListenerSocket(socket: ServerSocket, port: Int, bindContext: Unit) {
            socket.reuseAddress = true
            if (macBinding == null && socket.channel != null) {
                runCatching {
                    if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                        socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                    }
                }
            }
            val address = if (policy == null) InetSocketAddress(port) else {
                val (target, failureCode) = selectTargetWithDiagnostics(policy, "listen")
                if (target == null) {
                    throw P2pError.ConnectionFailed(
                        "Selected organization LAN interface is unavailable ($failureCode)"
                    )
                }
                InetSocketAddress(target.address, port)
            }
            socket.bind(address)
        }

        override suspend fun prepareDialSession() = Unit

        override fun formatDialAttemptLog(
            pid8: String,
            endpoint: LanEndpoint,
            timeoutMillis: Int,
            session: Unit
        ): String = "connect peer=$pid8 -> ${endpoint.host}:${endpoint.port} (timeout=${timeoutMillis}ms)"

        override fun openDialSocket(
            session: Unit,
            endpoint: LanEndpoint,
            closeOnFailure: (Socket) -> Throwable?
        ): DialSocketOpenResult<DialCandidateContext> {
            val socket = if (macBinding == null) socketFactory() else macBinding.socket()
            return DialSocketOpenResult.Opened(socket, DialCandidateContext())
        }

        override fun afterDialSocketAdmitted(
            session: Unit,
            candidateContext: DialCandidateContext
        ): DialCandidateContext {
            candidateContext.readPause =
                if (policy != null && role == LanRole.DialOnly) JvmLanReadPause.take() else null
            return candidateContext
        }

        override fun prepareDialConnection(
            socket: Socket,
            endpoint: LanEndpoint,
            session: Unit,
            candidateContext: DialCandidateContext
        ): InetSocketAddress {
            val destination = if (policy == null) InetSocketAddress(endpoint.host, endpoint.port) else {
                val (target, failureCode) = selectTargetWithDiagnostics(policy, "dial")
                if (target == null) {
                    throw P2pError.ConnectionFailed(
                        "Selected organization LAN route is unavailable ($failureCode)"
                    )
                }
                candidateContext.boundTarget = target
                socket.bind(InetSocketAddress(target.address, 0))
                InetSocketAddress(policy.jvmNumeric(endpoint.host), endpoint.port)
            }
            val readPause = candidateContext.readPause
            if (readPause != null) {
                val native = socket as MacLanSocket
                native.constrainLabReceiveWindow()
                readPause.attach(native::labReceiveWindowConstrained)
            } else if (macBinding == null && socket.channel != null) {
                runCatching {
                    if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                        socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                    }
                }
            }
            return destination
        }

        override fun validateDialedSocket(socket: Socket, session: Unit) {
            if (policy == null) return
            val startNanos = System.nanoTime()
            val allowed = allowsSocket(policy, socket)
            maybeLogSlowTransportStep("validate-dial", startNanos)
            if (!allowed) {
                throw P2pError.ConnectionFailed("Organization LAN path validation failed")
            }
        }

        override suspend fun captureDialRoute(
            socket: Socket,
            session: Unit,
            candidateContext: DialCandidateContext,
            createRoute: (LanTcpEndpoint, RouteContext?) -> OutboundRoute
        ): OutboundRoute? = observeOptionalLanRoute {
            val endpoint = socket.connectedLanEndpoint() ?: return@observeOptionalLanRoute null
            val context = candidateContext.boundTarget?.routeContext()
            if (policy != null && context == null) {
                return@observeOptionalLanRoute null
            }
            createRoute(endpoint, context)
        }

        override fun wrapDialedSocket(
            socket: Socket,
            session: Unit,
            candidateContext: DialCandidateContext,
            route: OutboundRoute?
        ): RawConnection = wrapSocket(socket, route, candidateContext.readPause)

        override fun isRouteContextCurrent(context: RouteContext?): Boolean = true

        override fun isRouteContextAllowed(endpoint: LanTcpEndpoint, context: RouteContext?): Boolean =
            policy == null ||
                (selectedTarget(policy)?.routeContext() == context &&
                    policy.allows(endpoint.address.inetAddress().hostAddress.orEmpty()))

        override fun createRouteSocket(context: RouteContext?): Socket =
            if (macBinding == null) socketFactory() else macBinding.socket()

        override fun configureRouteSocketBeforeConnect(socket: Socket, context: RouteContext?) {
            context?.let { socket.bind(InetSocketAddress(it.localAddress.inetAddress(), 0)) }
            if (macBinding == null && socket.channel != null) {
                runCatching {
                    if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                        socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                    }
                }
            }
        }

        override fun validateReplayedSocket(socket: Socket, context: RouteContext?): Boolean =
            policy == null || allowsSocket(policy, socket)

        override fun wrapReplayedSocket(
            socket: Socket,
            context: RouteContext?,
            route: OutboundRoute
        ): RawConnection = wrapSocket(socket, route)

        override fun captureAcceptContext(serverSocket: ServerSocket) = Unit

        override fun isAcceptedSocketAllowed(socket: Socket, acceptContext: Unit): Boolean {
            val startNanos = System.nanoTime()
            val allowed = if (policy != null) {
                allowsSocket(policy, socket)
            } else {
                isSelectedLanAddress(socket.localAddress, socket.inetAddress)
            }
            maybeLogSlowTransportStep("accept-check", startNanos)
            return allowed
        }

        override fun wrapAcceptedSocket(socket: Socket, acceptContext: Unit): RawConnection? {
            if (policy != null) {
                val startNanos = System.nanoTime()
                val allowed = allowsSocket(policy, socket)
                maybeLogSlowTransportStep("accept-claim-check", startNanos)
                if (!allowed) return null
            }
            return wrapSocket(socket)
        }

        override fun beforeStopCleanup() {
            macBinding?.seal() // Before any snapshot/close: no new native candidates may enter this epoch.
        }

        override fun afterStopCleanup(): Throwable? =
            runCatching { macBinding?.retire() }.exceptionOrNull()

        override fun afterCloseFinally() {
            pathWatchdogScope?.cancel()
        }
    }

    private fun isSelectedLanAddress(actual: InetAddress, remote: InetAddress): Boolean {
        if (policy != null) {
            return selectedTarget(policy) != null && policy.isLocal(actual.hostAddress.orEmpty()) &&
                policy.allows(remote.hostAddress.orEmpty())
        }
        // Same-host manual provisioning and integration use loopback. A
        // remote host cannot route traffic to a loopback destination, so this
        // exception does not reopen the excluded-interface exposure.
        if (actual.isLoopbackAddress && remote.isLoopbackAddress) return true
        val provider = selectedLanAddress ?: return true
        val selected = runCatching(provider).getOrNull() ?: return false
        if (selected.hostAddress == actual.hostAddress) return true
        if (actual.isLoopbackAddress || actual.isAnyLocalAddress || actual.isMulticastAddress) return false
        // Allow dual-stack sibling addresses (e.g. IPv6 on the same selected LAN
        // interface whose primary JmDNS bind address is IPv4) without admitting
        // connections arriving on excluded interfaces.
        return sameSelectedLocalInterface(selected, actual)
    }

    private fun sameSelectedLocalInterface(selected: InetAddress, actual: InetAddress): Boolean =
        runCatching {
            val selectedIf = NetworkInterface.getByInetAddress(selected) ?: return@runCatching false
            val actualIf = NetworkInterface.getByInetAddress(actual) ?: return@runCatching false
            selectedIf == actualIf
        }.getOrDefault(false)

    private fun selectedTarget(selected: OrganizationLan): JvmLanBindTarget? =
        if (macBinding == null) organizationJvmTarget(selected) else macBinding.target()

    private fun selectTargetWithDiagnostics(
        selected: OrganizationLan,
        stage: String,
    ): Pair<JvmLanBindTarget?, String?> {
        if (macBinding != null) {
            val target = macBinding.target()
            if (target != null) return target to null
            val code = JvmOrganizationLanProblem.SelectedInterfaceUnsafeOrDown.name
            val message = "organization LAN $stage rejected (mac-native): $code"
            JvmLanDiag.log("org-lan", message)
            if (logger !== P2pLogger.NoOp) {
                runCatching { logger.warn("[lan/org-lan] $message") }
            }
            return null to code
        }
        val selection = organizationJvmSelection(selected)
        if (selection.target != null) return selection.target to null
        val summary = selection.diagnosticSummary()
        val message = "organization LAN $stage rejected: $summary"
        JvmLanDiag.log("org-lan", message)
        if (logger !== P2pLogger.NoOp) {
            runCatching { logger.warn("[lan/org-lan] $message") }
        }
        return null to selection.failureCode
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
        JvmLanDiag.log("slow-path", safeMessage)
        if (logger !== P2pLogger.NoOp) {
            runCatching { logger.warn("[lan/slow-path] $safeMessage") }
        }
    }

    private fun allowsSocket(selected: OrganizationLan, socket: Socket): Boolean =
        if (macBinding == null) selected.allowsJvmSocket(socket) else macBinding.allows(socket)

    private fun wrapSocket(
        socket: Socket, route: OutboundRoute? = null, readPause: JvmLanReadPause? = null,
    ): JvmRawConnection {
        if (readPause == null && socket.channel != null) {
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
        // Admission just validated this socket against a fresh OS snapshot. Per-frame hot-path
        // I/O checks use the shared SocketPathWatchdog's O(1) atomic liveness + staleness guard
        // (and MacLanBinding's O(1) active check when present) instead of enumerating OS adapters.
        val hotPathPredicate: (() -> Boolean)? = if (policy != null && macBinding != null) {
            { macBinding.isActiveAndHealthy() }
        } else {
            null
        }
        return JvmRawConnection(
            socket,
            io = io,
            pathAllowed = hotPathPredicate,
            outboundRoute = route,
            readPause = readPause,
            watchPath = pathWatchdog?.let { monitor -> { rejected ->
                monitor.register({ snapshot ->
                    if (macBinding == null) checkNotNull(policy).allowsJvmSocket(socket, snapshot)
                    else macBinding.allows(socket, snapshot)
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
        const val NANOS_PER_MILLISECOND = 1_000_000L
        const val SLOW_PATH_THRESHOLD_MILLIS = 100L
        const val SLOW_LOG_THROTTLE_NANOS = 5_000L * NANOS_PER_MILLISECOND
    }
}
