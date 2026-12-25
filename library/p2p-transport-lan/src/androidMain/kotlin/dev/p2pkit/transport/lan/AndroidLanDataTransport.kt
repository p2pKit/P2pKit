package dev.p2pkit.transport.lan

import android.net.Network
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.HasLocalTcpEndpoint
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.OutboundRoute
import dev.p2pkit.core.transport.OutboundRouteUnavailable
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.FlowCollector
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import dev.p2pkit.transport.lan.AndroidLanDiag as Log

/**
 * Android TCP data transport. Identical shape to `JvmLanDataTransport`;
 * duplicated for the same reason as [AndroidRawConnection].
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
    private val role: LanRole = LanRole.Host
) : DataTransport, HasLocalTcpEndpoint {

    override val type: TransportKind = TransportKind.LAN
    override val priority: Int = 100

    private val _tcpPort = MutableStateFlow<Int?>(null)
    override val tcpPort: StateFlow<Int?> = _tcpPort.asStateFlow()

    // Nullable StateFlow (not a one-shot deferred) so a FAILED first bind does
    // not permanently poison the eagerly-collected incoming flow: a later
    // successful start() retry still serves the accept loop
    // (AUDIT-2026-06 fix). Keep in sync with JvmLanDataTransport.
    private val serverSocketFlow = MutableStateFlow<ServerSocket?>(null)
    private val startMutex = Mutex()
    private val listenerStateLock = Any()
    private val dialStateLock = Any()
    private val serverSocket = AtomicReference<ServerSocket?>(null)
    private val retainedServerSocketCleanup = mutableSetOf<ServerSocket>()
    private val lifecycleGeneration = AtomicLong()
    private val pendingDialSockets = mutableSetOf<Socket>()
    // Failed dial cleanup and accepted-option rollback share the existing stop/retry owner.
    private val retainedSocketCleanup = mutableSetOf<Socket>()
    private val inboundAdmission = PerSourceAdmissionLimiter()
    private val io = AndroidLanIo(policy != null)
    private val pathWatchdogScope = policy?.let { CoroutineScope(SupervisorJob() + io.setup) }
    private val pathWatchdog = pathWatchdogScope?.let { scope ->
        SocketPathWatchdog(scope) {
            readAndroidSocketPathSnapshot(networkState)
        }
    }
    @Volatile private var restartPort: Int = policy?.listenPort ?: 0
    @Volatile private var hasStarted: Boolean = false

    @Volatile
    private var closed: Boolean = false

    override suspend fun start(): Result<Unit> = startMutex.withLock {
        if (closed) {
            // start() after close() previously reported success on a closed
            // socket (AUDIT-2026-06 fix).
            return Result.failure(IllegalStateException("LAN data transport is closed"))
        }
        if (policy != null && networkState?.selectedRoute()?.network == null) {
            return Result.failure(P2pError.ConnectionFailed("Selected organization LAN network is unavailable"))
        }
        if (role == LanRole.DialOnly) {
            hasStarted = true
            return Result.success(Unit)
        }
        beforeListenerResourceCheckForTest?.invoke()
        val hasUnreleasedResources = synchronized(listenerStateLock) {
            retainedServerSocketCleanup.isNotEmpty()
        } || synchronized(dialStateLock) {
            retainedSocketCleanup.isNotEmpty()
        }
        if (hasUnreleasedResources) {
            return Result.failure(
                IllegalStateException("LAN data transport has unreleased resources; retry stop()")
            )
        }
        if (serverSocket.get() != null) return Result.success(Unit)
        val callerJob = currentCoroutineContext()[Job]
        var boundCandidate: ServerSocket? = null
        var bindFailure: Throwable? = null
        try {
            withContext(io.setup + NonCancellable) {
                try {
                    boundCandidate = bindServerSocket(restartPort)
                } catch (error: Throwable) {
                    bindFailure = error
                }
            }
        } catch (cancelled: CancellationException) {
            boundCandidate
                ?.let(::closeServerSocketRetainingFailure)
                ?.let(cancelled::addSuppressed)
            bindFailure?.let(cancelled::addSuppressed)
            throw cancelled
        }
        bindFailure?.let { error ->
            currentCoroutineContext().ensureActive()
            if (error !is Exception) throw error
            return Result.failure(error)
        }
        val sock = checkNotNull(boundCandidate) {
            "listener bind completed without a socket or failure"
        }
        try {
            currentCoroutineContext().ensureActive()
        } catch (cancelled: CancellationException) {
            closeServerSocketRetainingFailure(sock)?.let(cancelled::addSuppressed)
            throw cancelled
        }
        val publicationFailure = synchronized(listenerStateLock) {
            when {
                callerJob?.isActive == false -> CancellationException(
                    "LAN data transport start was cancelled before listener publication"
                )
                closed -> IllegalStateException("LAN data transport is closed")
                retainedServerSocketCleanup.isNotEmpty() -> IllegalStateException(
                    "LAN data transport has unreleased listener resources; retry stop()"
                )
                serverSocket.get() != null -> IllegalStateException(
                    "LAN data transport listener was concurrently published"
                )
                else -> {
                    serverSocket.set(sock)
                    restartPort = sock.localPort
                    hasStarted = true
                    registration.tcpPort = sock.localPort
                    _tcpPort.value = sock.localPort
                    serverSocketFlow.value = sock
                    null
                }
            }
        }
        if (publicationFailure != null) {
            closeServerSocketRetainingFailure(sock)?.let(publicationFailure::addSuppressed)
            if (publicationFailure is CancellationException) throw publicationFailure
            return Result.failure(publicationFailure)
        }
        Log.d(
            TAG,
            "server bound: ${sock.localSocketAddress} (policy-filtered wildcard, port=${sock.localPort})"
        )
        Result.success(Unit)
    }

    override fun canConnect(peer: InternalPeer): Boolean =
        peer.lanEndpoints().isNotEmpty()

    override suspend fun connect(peer: InternalPeer): RawConnection {
        val dialGeneration = lifecycleGeneration.get()
        ensureDialGeneration(dialGeneration)
        val endpoints = peer.lanEndpoints().filter { policy == null || policy.allows(it.host) }
        if (endpoints.isEmpty()) throw P2pError.NoTransportAvailable(peer.publicPeer)
        val pid8 = peer.publicPeer.id.value.take(8)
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
        val failures = mutableListOf<String>()
        val deadlineNanos = System.nanoTime() +
            LanConstants.TCP_CONNECT_TIMEOUT_MS * NANOS_PER_MILLISECOND
        endpoints.forEach { endpoint ->
            ensureDialGeneration(dialGeneration)
            val timeout = if (endpoints.size == 1) {
                LanConstants.TCP_CONNECT_TIMEOUT_MS
            } else {
                remainingCandidateTimeoutMillis(deadlineNanos)
            }
            if (timeout <= 0) return@forEach
            Log.d(
                TAG,
                "connect peer=$pid8 -> ${endpoint.host}:${endpoint.port} " +
                    "network=${selectedRoute?.network} local=${selectedRoute?.localAddress?.hostAddress} " +
                    "route=${selectedRoute?.fingerprint} " +
                    "(timeout=${timeout}ms)"
            )
            var createdSocket: Socket? = null
            val socket = try {
                socketFactory(selectedRoute?.network).also { candidate ->
                    createdSocket = candidate
                    // Public Network.bindSocket(Socket) binds this original unconnected channel.
                    // Retain it above first, so a binding failure stays under existing cleanup ownership.
                    if (candidate.channel != null) selectedRoute?.network?.bindSocket(candidate)
                    // Hotspot/AP host mode is often absent from
                    // ConnectivityManager, so the discovery selector exposes
                    // an explicit Java-interface address with network=null.
                    // Binding that local address before connect is the only
                    // safe way to prevent the kernel from choosing cellular.
                    if (selectedRoute != null && (selectedRoute.network == null || policy != null)) {
                        candidate.bind(InetSocketAddress(selectedRoute.localAddress, 0))
                    }
                }
            } catch (error: Throwable) {
                val cleanupFailure = createdSocket?.let(::closeSocketRetainingFailure)
                if (error !is Exception) {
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
                failures += "${endpoint.host}:${endpoint.port} $routeReason"
                Log.d(TAG, "connect FAILED peer=$pid8 ${endpoint.host}:${endpoint.port} $routeReason")
                return@forEach
            }
            val admitted = synchronized(dialStateLock) {
                if (isDialGenerationActive(dialGeneration)) {
                    pendingDialSockets += socket
                    true
                } else {
                    false
                }
            }
            if (!admitted) {
                throw stoppedDialFailure().also { failure ->
                    closeSocketRetainingFailure(socket)?.let(failure::addSuppressed)
                }
            }
            try {
                ensureDialGeneration(dialGeneration)
                withContext(io.setup) {
                    val destination = if (policy == null) InetSocketAddress(endpoint.host, endpoint.port)
                    else InetSocketAddress(policy.androidNumeric(endpoint.host), endpoint.port)
                    if (socket.channel != null) {
                        runCatching {
                            if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                                socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                            }
                        }
                    }
                    socket.connect(destination, timeout)
                    socket.tcpNoDelay = true
                    if (policy != null &&
                        !policy.allowsAndroidSocket(socket, networkState?.selectedRoute(), selectedRoute?.network)
                    ) {
                        throw P2pError.ConnectionFailed("Organization LAN path validation failed")
                    }
                }
                currentCoroutineContext().ensureActive()
                ensureDialGeneration(dialGeneration)
                Log.d(
                    TAG,
                    "connect OK peer=$pid8 local=${socket.localSocketAddress} " +
                        "remote=${observeOptionalLanRoute { socket.remoteSocketAddress }}"
                )
                val route = withContext(io.setup) { captureOutboundRoute(socket, dialGeneration, selectedRoute) }
                beforeDialOwnershipHandoffForTest?.invoke()
                val handedOff = synchronized(dialStateLock) {
                    if (isDialGenerationActive(dialGeneration)) {
                        pendingDialSockets.remove(socket)
                    } else {
                        false
                    }
                }
                if (!handedOff) throw stoppedDialFailure()
                return wrapSocket(socket, selectedRoute?.network, route)
            } catch (cancelled: CancellationException) {
                closeSocketRetainingFailure(socket)?.let(cancelled::addSuppressed)
                Log.d(TAG, "connect CANCELLED peer=$pid8 ${endpoint.host}:${endpoint.port} — socket closed")
                throw cancelled
            } catch (error: Throwable) {
                val cleanupFailure = closeSocketRetainingFailure(socket)
                if (!isDialGenerationActive(dialGeneration)) {
                    throw stoppedDialFailure().also { stopped ->
                        stopped.addSuppressed(error)
                        cleanupFailure?.let(stopped::addSuppressed)
                    }
                }
                if (error !is Exception) {
                    cleanupFailure?.let(error::addSuppressed)
                    throw error
                }
                val reason = error.dialFailureReason(timeout)
                if (cleanupFailure != null) {
                    throw P2pError.ConnectionFailed(
                        "TCP connect candidate cleanup failed: ${endpoint.host}:${endpoint.port} $reason"
                    ).also { failure ->
                        failure.addSuppressed(error)
                        failure.addSuppressed(cleanupFailure)
                    }
                }
                failures += "${endpoint.host}:${endpoint.port} $reason"
                Log.d(TAG, "connect FAILED peer=$pid8 ${endpoint.host}:${endpoint.port} $reason")
            } finally {
                synchronized(dialStateLock) { pendingDialSockets -= socket }
            }
        }
        throw P2pError.ConnectionFailed("TCP connect candidates failed: ${failures.joinToString("; ")}")
    }

    private data class RouteContext(
        val network: Network?,
        val localAddress: LanNumericAddress,
        val fingerprint: String,
        val revision: Long
    )

    private class ConnectedRoute(
        override val transport: AndroidLanDataTransport,
        val generation: Long,
        val endpoint: LanTcpEndpoint,
        val context: RouteContext?
    ) : OutboundRoute {
        override val isCurrent: Boolean get() = transport.isDialGenerationActive(generation) &&
            (context == null || transport.networkState?.routeRevision == context.revision)
        override suspend fun connect(timeoutMillis: Long): RawConnection = transport.connectRoute(this, timeoutMillis)
    }

    private fun AndroidLanDialRoute.routeContext(): RouteContext? = localAddress.lanNumericAddress()?.let {
        RouteContext(network, it, fingerprint, revision)
    }

    private fun captureOutboundRoute(
        socket: Socket,
        generation: Long,
        selectedRoute: AndroidLanDialRoute?
    ): OutboundRoute? = observeOptionalLanRoute {
        val endpoint = socket.connectedLanEndpoint() ?: return@observeOptionalLanRoute null
        val context = selectedRoute?.routeContext()
        if (networkState != null && (context == null || networkState.routeRevision != context.revision)) {
            return@observeOptionalLanRoute null
        }
        ConnectedRoute(this, generation, endpoint, context)
    }

    /** Replays the original network and numeric destination; never queries discovery or DNS. */
    private suspend fun connectRoute(route: ConnectedRoute, timeoutMillis: Long): RawConnection {
        require(timeoutMillis > 0) { "Route connect timeout must be positive" }
        currentCoroutineContext().ensureActive()
        if (!route.isCurrent) throw OutboundRouteUnavailable("Android LAN outbound route generation retired")
        val budget = minOf(timeoutMillis, LanConstants.TCP_CONNECT_TIMEOUT_MS.toLong())
        val deadline = System.nanoTime() + budget * NANOS_PER_MILLISECOND
        fun contextAllowed(): Boolean =
            (networkState == null || networkState.selectedRoute()?.routeContext() == route.context) &&
                (policy == null || policy.allows(route.endpoint.address.inetAddress().hostAddress.orEmpty()))
        if (!withContext(io.setup) { contextAllowed() }) {
            throw OutboundRouteUnavailable("Android LAN outbound route context changed")
        }
        if (!route.isCurrent) throw OutboundRouteUnavailable("Android LAN outbound route generation retired")
        // Keep the exact original Network, including an explicitly bound hotspot fallback.
        val socket = socketFactory(route.context?.network)
        try {
            val admitted = synchronized(dialStateLock) {
                if (route.isCurrent) pendingDialSockets.add(socket) else false
            }
            if (!admitted) throw LanRouteRejected("Android LAN outbound route generation retired")
            withContext(io.setup) {
                if (!route.isCurrent || !contextAllowed()) {
                    throw LanRouteRejected("Android LAN outbound route context changed")
                }
                route.context?.let { context ->
                    if (socket.channel != null) context.network?.bindSocket(socket)
                    if (context.network == null || policy != null) {
                        socket.bind(InetSocketAddress(context.localAddress.inetAddress(), 0))
                    }
                }
                if (socket.channel != null) {
                    runCatching {
                        if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                            socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                        }
                    }
                }
                socket.connect(route.endpoint.socketAddress(), routeTimeoutMillis(deadline))
                socket.tcpNoDelay = true
                if (policy != null &&
                    !policy.allowsAndroidSocket(socket, networkState?.selectedRoute(), route.context?.network)
                ) throw LanRouteRejected("Organization LAN path validation failed")
                if (!contextAllowed() || !route.isCurrent || socket.connectedLanEndpoint() != route.endpoint) {
                    throw LanRouteRejected("Android LAN outbound route numeric destination or context changed")
                }
            }
            currentCoroutineContext().ensureActive()
            routeTimeoutMillis(deadline)
            beforeDialOwnershipHandoffForTest?.invoke()
            if (!withContext(io.setup) { contextAllowed() }) {
                throw LanRouteRejected("Android LAN outbound route context changed before handoff")
            }
            currentCoroutineContext().ensureActive()
            routeTimeoutMillis(deadline)
            val handedOff = synchronized(dialStateLock) {
                if (route.isCurrent) pendingDialSockets.remove(socket) else false
            }
            if (!handedOff) throw LanRouteRejected("Android LAN outbound route generation retired")
            return wrapSocket(socket, route.context?.network, route)
        } catch (cancelled: CancellationException) {
            closeSocketRetainingFailure(socket, requireObserved = true)?.let(cancelled::addSuppressed)
            throw cancelled
        } catch (error: Throwable) {
            val cleanupFailure = closeSocketRetainingFailure(socket, requireObserved = true)
            rethrowRouteCancellation(error, cleanupFailure)
            if (cleanupFailure == null && error.suppressed.isEmpty() &&
                (error is IOException || error is LanRouteRejected)
            ) throw OutboundRouteUnavailable("Android LAN outbound route unavailable after confirmed socket retirement")
            cleanupFailure?.let(error::addSuppressed)
            throw error
        } finally {
            synchronized(dialStateLock) { pendingDialSockets -= socket }
        }
    }

    private fun routeTimeoutMillis(deadlineNanos: Long): Int {
        val remaining = deadlineNanos - System.nanoTime()
        if (remaining <= 0) throw LanRouteRejected("Android LAN outbound route probe deadline expired")
        return ((remaining + NANOS_PER_MILLISECOND - 1) / NANOS_PER_MILLISECOND).toInt()
    }

    private fun Exception.dialFailureReason(timeoutMillis: Int): String = when (this) {
        is SocketTimeoutException -> "timed out after ${timeoutMillis}ms"
        is ConnectException -> "refused (${message ?: "ECONNREFUSED"})"
        is NoRouteToHostException -> "unreachable (${message ?: "EHOSTUNREACH"})"
        else -> "failed (${this::class.simpleName}: ${message ?: ""})"
    }

    private fun remainingCandidateTimeoutMillis(deadlineNanos: Long): Int {
        val remainingNanos = deadlineNanos - System.nanoTime()
        if (remainingNanos <= 0) return 0
        val roundedMillis = (remainingNanos + NANOS_PER_MILLISECOND - 1) / NANOS_PER_MILLISECOND
        return minOf(roundedMillis.toInt(), LanConstants.TCP_CANDIDATE_CONNECT_TIMEOUT_MS)
    }

    // The explicit channel owns undelivered sockets, including prompt receive cancellation.
    // trySend still rejects the newest connection immediately at the existing depth.
    override fun incomingConnections(): Flow<RawConnection> = if (role == LanRole.DialOnly) {
        flow { awaitCancellation() }
    } else object : Flow<RawConnection> {
        override suspend fun collect(collector: FlowCollector<RawConnection>) = coroutineScope {
            if (hasStarted && serverSocket.get() == null && !closed) {
                start().getOrThrow()
            }
            // Park until start() binds a server socket; a later successful retry
            // after a failed first bind still serves this collector (see
            // serverSocketFlow KDoc).
            val sock = serverSocketFlow.filterNotNull().first()
            val boundNetwork = (sock as? AndroidNetworkServerSocket)?.boundNetwork
            val incoming = Channel<PendingInboundConnection>(
                capacity = LanConstants.MAX_BUFFERED_INBOUND_CONNECTIONS,
                onUndeliveredElement = PendingInboundConnection::discard
            )
            val channel = sock.channel
            val accepterJob: Job = launch(if (channel != null) SocketIoWorkers.read else io.accept) {
                var acceptIo: SuspendingAcceptIo? = null
                try {
                    acceptIo = channel?.let(NioAcceptIo::open)
                    while (!closed) {
                        currentCoroutineContext().ensureActive()
                        val socket = try {
                            acceptIo?.accept() ?: sock.accept()
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Throwable) {
                            // Collector cleanup cancels this job before closing the listener to unblock accept().
                            // That expected socket exception is cancellation, not a live listener failure.
                            currentCoroutineContext().ensureActive()
                            if (!closed) {
                                releaseServerSocket(sock, preservePort = true)
                                // Caller cancellation takes priority over an accept failure.
                                currentCoroutineContext().ensureActive()
                                incoming.close(e)
                            }
                            break
                        }
                        // Close the socket when the channel refuses it (buffer full
                        // under an accept burst / stalled collector): silently
                        // dropping leaked the fd while the remote believed it had
                        // connected (AUDIT-2026-06 fix).
                        Log.d(TAG, "inbound from ${socket.remoteSocketAddress} -> local ${socket.localSocketAddress}")
                        if (!isSelectedLanAddress(socket.localAddress, socket.inetAddress, boundNetwork)) {
                            Log.d(
                                TAG,
                                "REJECTED ${socket.remoteSocketAddress} on excluded local " +
                                    socket.localAddress.hostAddress
                            )
                            runCatching { socket.close() }
                            continue
                        }
                        // Configure while the accepter still owns the fd and before taking a source slot.
                        try {
                            socket.tcpNoDelay = true
                        } catch (error: Throwable) {
                            val cleanupFailure = closeSocketRetainingFailure(socket)
                            cleanupFailure?.let(error::addSuppressed)
                            if (error !is IOException || cleanupFailure != null) {
                                // An uncertain release stays in the stop/retry ledger; never keep accepting.
                                // Close the flow as well, including when the accepter exits by cancellation.
                                incoming.close(error)
                                throw error
                            }
                            Log.d(TAG, "REJECTED inbound socket: TCP_NODELAY configuration failed")
                            continue
                        }
                        val source = runCatching { socket.inetAddress.hostAddress }
                            .getOrNull()
                            ?.takeIf(String::isNotBlank)
                            ?: UNKNOWN_INBOUND_SOURCE
                        val admissionLease = inboundAdmission.tryAcquire(source)
                        if (admissionLease == null) {
                            Log.d(
                                TAG,
                                "REJECTED ${socket.remoteSocketAddress}: per-source pre-handshake " +
                                    "capacity ($MAX_PRE_HANDSHAKE_CONNECTIONS_PER_SOURCE)"
                            )
                            runCatching { socket.close() }
                            continue
                        }
                        // No raw-connection scope exists until a consumer actually receives this socket.
                        val pending = PendingInboundConnection(
                            lease = admissionLease,
                            create = { wrapSocket(socket, boundNetwork) },
                            closeSocket = { closeSocketRetainingFailure(socket) }
                        )
                        val offered = incoming.trySend(pending)
                        if (offered.isFailure) {
                            Log.d(TAG, "DROPPED ${socket.remoteSocketAddress} (channel full) — closing")
                            pending.discard()
                        }
                    }
                    incoming.close()
                } catch (e: CancellationException) {
                    // Normal shutdown.
                } finally {
                    // stop/close may end accept while a delivered consumer is still suspended.
                    // Retire queued sockets now rather than waiting for that consumer to resume.
                    runCatching { acceptIo?.close() }
                    incoming.cancel()
                }
            }
            try {
                for (pending in incoming) {
                    val raw = pending.claim() ?: continue
                    // Direct, non-buffered handoff: no cancellable Flow-builder emission check
                    // between the channel's prompt-cancellation guarantee and the consumer call.
                    // Once called, the consumer owns raw (including first()/take() short-circuit).
                    collector.emit(raw)
                }
            } finally {
                accepterJob.cancel()
                releaseServerSocket(sock, preservePort = !closed)
                incoming.cancel()
            }
        }
    }

    override suspend fun stop(): Unit = startMutex.withLock {
        if (closed) return@withLock
        stopLocked(preserveRestartPort = true)
    }

    override suspend fun close(): Unit = startMutex.withLock {
        if (!closed) closed = true
        try {
            stopLocked(preserveRestartPort = false)
        } finally {
            pathWatchdogScope?.cancel()
            networkState?.clear()
        }
    }

    private fun stopLocked(preserveRestartPort: Boolean) {
        val dialCleanup = synchronized(dialStateLock) {
            lifecycleGeneration.incrementAndGet()
            pendingDialSockets.toList() + retainedSocketCleanup.toList()
        }.distinct()
        val listenerCleanup = synchronized(listenerStateLock) {
            hasStarted = false
            val sock = serverSocket.getAndSet(null)
            if (preserveRestartPort && sock != null) restartPort = sock.localPort
            if (!preserveRestartPort) restartPort = 0
            serverSocketFlow.value = null
            registration.tcpPort = 0
            _tcpPort.value = null
            listOfNotNull(sock) + retainedServerSocketCleanup.toList()
        }.distinct()
        val failures = mutableListOf<Throwable>()
        dialCleanup.forEach { socket -> closeSocketRetainingFailure(socket)?.let(failures::add) }
        listenerCleanup.firstOrNull()?.let {
            Log.d(
                TAG,
                "${if (closed) "close" else "stop"}: shutting down server socket ${it.localSocketAddress}"
            )
        }
        listenerCleanup.forEach { listener ->
            closeServerSocketRetainingFailure(listener)?.let(failures::add)
        }
        if (failures.isNotEmpty()) {
            throw IllegalStateException(
                "LAN data transport failed to release ${failures.size} resource(s)",
                failures.first()
            ).also { aggregate ->
                failures.drop(1).forEach(aggregate::addSuppressed)
            }
        }
    }

    private fun ensureDialGeneration(expected: Long) {
        if (!isDialGenerationActive(expected)) throw stoppedDialFailure()
    }

    private fun isDialGenerationActive(expected: Long): Boolean =
        !closed && lifecycleGeneration.get() == expected

    private fun stoppedDialFailure(): P2pError.ConnectionFailed =
        P2pError.ConnectionFailed("LAN data transport stopped during connect")

    private fun closeSocketRetainingFailure(socket: Socket, requireObserved: Boolean = false): Throwable? =
        synchronized(dialStateLock) {
            pendingDialSockets -= socket
            retainedSocketCleanup += socket
            runCatching {
                socket.close()
                if (requireObserved && !socket.isClosed) throw IOException("TCP socket retirement is unconfirmed")
            }.exceptionOrNull().also { failure ->
                if (failure == null) retainedSocketCleanup -= socket
            }
        }

    private fun releaseServerSocket(expected: ServerSocket, preservePort: Boolean) {
        synchronized(listenerStateLock) {
            retainedServerSocketCleanup += expected
            if (serverSocket.compareAndSet(expected, null)) {
                afterListenerDetachForTest?.invoke()
                if (preservePort) restartPort = expected.localPort
                serverSocketFlow.compareAndSet(expected, null)
                registration.tcpPort = 0
                _tcpPort.value = null
            }
            if (runCatching { expected.close() }.isSuccess) {
                retainedServerSocketCleanup -= expected
            }
            NioAcceptIo.closeIfRegistered(expected.channel)
        }
    }

    private fun closeServerSocketRetainingFailure(socket: ServerSocket): Throwable? =
        synchronized(listenerStateLock) {
            retainedServerSocketCleanup += socket
            runCatching { socket.close() }.exceptionOrNull().also { failure ->
                if (failure == null) retainedServerSocketCleanup -= socket
            }.also {
                NioAcceptIo.closeIfRegistered(socket.channel)
            }
        }

    private fun bindServerSocket(port: Int): ServerSocket {
        val selected = if (policy == null) null else {
            networkState?.selectedRoute()
                ?: throw P2pError.ConnectionFailed("Selected organization LAN network is unavailable")
        }
        val socket = if (policy == null) serverSocketFactory() else {
            val network = selected?.network
                ?: throw P2pError.ConnectionFailed("Selected organization LAN network is unavailable")
            AndroidNetworkServerSocket(network)
        }
        return try {
            socket.reuseAddress = true
            if (socket.channel != null) {
                runCatching {
                    if (socket.receiveBufferSize < TARGET_SOCKET_BUFFER_BYTES) {
                        socket.receiveBufferSize = TARGET_SOCKET_BUFFER_BYTES
                    }
                }
            }
            val address = if (policy == null) InetSocketAddress(port) else {
                InetSocketAddress(checkNotNull(selected).localAddress, port)
            }
            socket.bind(address)
            if (policy != null) {
                val current = networkState?.selectedRoute()
                if (current?.network != selected?.network || current?.localAddress != selected?.localAddress ||
                    !policy.isLocal(socket.inetAddress?.hostAddress.orEmpty())
                ) throw P2pError.ConnectionFailed("Organization LAN changed during listener bind")
            }
            socket
        } catch (error: Throwable) {
            closeServerSocketRetainingFailure(socket)?.let(error::addSuppressed)
            throw error
        }
    }

    private fun isSelectedLanAddress(
        actual: java.net.InetAddress,
        remote: java.net.InetAddress,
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

    private fun wrapSocket(
        socket: Socket,
        boundNetwork: Network? = null,
        route: OutboundRoute? = null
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
        return AndroidRawConnection(
            socket, io = io, pathAllowed = policy?.let { selected ->
                { selected.allowsAndroidSocket(socket, networkState?.selectedRoute(), boundNetwork) }
            }, outboundRoute = route,
            watchPath = pathWatchdog?.let { monitor -> { rejected ->
                monitor.register({ snapshot ->
                    checkNotNull(policy).allowsAndroidSocket(socket, snapshot.route, boundNetwork) { remote ->
                        snapshot.completeLocalAddresses?.contains(remote) ?:
                            (NetworkInterface.getByInetAddress(remote) != null)
                    }
                }, rejected)
            } },
        )
    }

    internal fun isInboundAddressAllowedForTest(
        actual: java.net.InetAddress,
        remote: java.net.InetAddress
    ): Boolean = isSelectedLanAddress(actual, remote)

    private companion object {
        const val TAG = "P2pKitLanData"
        const val NANOS_PER_MILLISECOND: Long = 1_000_000
        const val UNKNOWN_INBOUND_SOURCE: String = "unknown"
    }
}
