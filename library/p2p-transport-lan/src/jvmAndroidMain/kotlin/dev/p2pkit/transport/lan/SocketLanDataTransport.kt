package dev.p2pkit.transport.lan

import dev.p2pkit.core.P2pError
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.HasLocalTcpEndpoint
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.OutboundRoute
import dev.p2pkit.core.transport.OutboundRouteUnavailable
import dev.p2pkit.core.transport.RawConnection
import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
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

internal sealed interface DialSocketOpenResult<out DialCandidateCtx> {
    data class Opened<DialCandidateCtx>(
        val socket: Socket,
        val candidateContext: DialCandidateCtx
    ) : DialSocketOpenResult<DialCandidateCtx>

    data class SetupFailed(val reason: String) : DialSocketOpenResult<Nothing>
}

internal interface SocketLanPlatformHooks<BindCtx, DialSession, DialCandidateCtx, RouteCtx : Any, AcceptCtx> {
    val routeErrorPrefix: String
    fun log(category: String, message: String)
    fun formatStopListenerLog(closed: Boolean, localSocketAddress: SocketAddress?): String

    // Start & listener bind
    fun validateBeforeStart(): Throwable?
    fun onStartFailed() = Unit
    fun prepareListenerBind(): BindCtx
    fun createListenerSocket(bindContext: BindCtx): ServerSocket
    fun configureAndBindListenerSocket(socket: ServerSocket, port: Int, bindContext: BindCtx)

    // Ordinary dial
    suspend fun prepareDialSession(): DialSession
    fun formatDialAttemptLog(pid8: String, endpoint: LanEndpoint, timeoutMillis: Int, session: DialSession): String
    fun openDialSocket(
        session: DialSession,
        endpoint: LanEndpoint,
        closeOnFailure: (Socket) -> Throwable?
    ): DialSocketOpenResult<DialCandidateCtx>
    fun afterDialSocketAdmitted(session: DialSession, candidateContext: DialCandidateCtx): DialCandidateCtx =
        candidateContext
    fun prepareDialConnection(
        socket: Socket,
        endpoint: LanEndpoint,
        session: DialSession,
        candidateContext: DialCandidateCtx
    ): InetSocketAddress
    fun validateDialedSocket(socket: Socket, session: DialSession)
    suspend fun captureDialRoute(
        socket: Socket,
        session: DialSession,
        candidateContext: DialCandidateCtx,
        createRoute: (LanTcpEndpoint, RouteCtx?) -> OutboundRoute
    ): OutboundRoute?
    fun wrapDialedSocket(
        socket: Socket,
        session: DialSession,
        candidateContext: DialCandidateCtx,
        route: OutboundRoute?
    ): RawConnection

    // Exact outbound route replay
    fun isRouteContextCurrent(context: RouteCtx?): Boolean
    fun isRouteContextAllowed(endpoint: LanTcpEndpoint, context: RouteCtx?): Boolean
    fun createRouteSocket(context: RouteCtx?): Socket
    fun configureRouteSocketBeforeConnect(socket: Socket, context: RouteCtx?)
    fun validateReplayedSocket(socket: Socket, context: RouteCtx?): Boolean
    fun wrapReplayedSocket(socket: Socket, context: RouteCtx?, route: OutboundRoute): RawConnection

    // Inbound accept
    fun captureAcceptContext(serverSocket: ServerSocket): AcceptCtx
    fun isAcceptedSocketAllowed(socket: Socket, acceptContext: AcceptCtx): Boolean
    fun wrapAcceptedSocket(socket: Socket, acceptContext: AcceptCtx): RawConnection?

    // Teardown
    fun beforeStopCleanup() = Unit
    fun afterStopCleanup(): Throwable? = null
    fun afterCloseFinally()
}

/**
 * Shared JVM/Android TCP data-transport engine over `java.net.Socket`/`ServerSocket`.
 *
 * Platform-specific path binding, socket wrapping, route context validation, and diagnostics are
 * supplied through [hooks]. Owned via delegation by `JvmLanDataTransport` and
 * `AndroidLanDataTransport`.
 */
internal class SocketLanDataTransport<BindCtx, DialSession, DialCandidateCtx, RouteCtx : Any, AcceptCtx>(
    private val owner: DataTransport,
    private val registration: LanServiceRegistration,
    private val policy: OrganizationLan?,
    private val role: LanRole,
    private val setupDispatcher: CoroutineDispatcher,
    private val acceptDispatcher: CoroutineDispatcher,
    private val serverSocket: AtomicReference<ServerSocket?> = AtomicReference(null),
    private val beforeListenerResourceCheckForTest: (() -> Unit)? = null,
    private val beforeDialOwnershipHandoffForTest: (() -> Unit)? = null,
    private val afterListenerDetachForTest: (() -> Unit)? = null,
    private val hooks: SocketLanPlatformHooks<BindCtx, DialSession, DialCandidateCtx, RouteCtx, AcceptCtx>,
) : DataTransport, HasLocalTcpEndpoint {

    override val type: TransportKind = TransportKind.LAN

    /** LAN is the only v0.1 transport; priority just needs to be positive. */
    override val priority: Int = 100

    private val _tcpPort = MutableStateFlow<Int?>(null)
    override val tcpPort: StateFlow<Int?> = _tcpPort.asStateFlow()

    /**
     * Set by [start] with the bound server socket. [incomingConnections]
     * parks on this nullable StateFlow until `start()` succeeds. A nullable
     * StateFlow (not a one-shot deferred) so a FAILED first bind does not
     * permanently poison the eagerly-collected incoming flow: a later
     * successful `start()` retry still serves the accept loop
     * (AUDIT-2026-06 fix). Bind failures surface through start()'s Result
     * (-> P2pError.TransportStartFailed), not through this flow.
     */
    private val serverSocketFlow = MutableStateFlow<ServerSocket?>(null)

    private val startMutex = Mutex()
    private val listenerStateLock = Any()
    private val dialStateLock = Any()
    private val retainedServerSocketCleanup = mutableSetOf<ServerSocket>()
    private val lifecycleGeneration = AtomicLong()
    private val pendingDialSockets = mutableSetOf<Socket>()
    // Failed dial cleanup and accepted-option rollback share the existing stop/retry owner.
    private val retainedSocketCleanup = mutableSetOf<Socket>()
    private val inboundAdmission = PerSourceAdmissionLimiter()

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
        val alreadyStarted = hasStarted && (role == LanRole.DialOnly || serverSocket.get() != null)
        var startSucceeded = false
        try {
            val result = startLocked()
            startSucceeded = result.isSuccess
            result
        } finally {
            if (!startSucceeded && !alreadyStarted) {
                hooks.onStartFailed()
            }
        }
    }

    private suspend fun startLocked(): Result<Unit> {
        hooks.validateBeforeStart()?.let { return Result.failure(it) }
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
            // ServerSocket.bind is blocking and cannot cooperate with
            // coroutine cancellation. Suppress withContext's prompt-result
            // cancellation while recording the candidate before the return
            // hop. If prompt cancellation wins that hop, the catch below can
            // still close the recorded socket instead of losing ownership.
            withContext(setupDispatcher + NonCancellable) {
                try {
                    boundCandidate = bindServerSocket(restartPort)
                } catch (error: Throwable) {
                    // Return the failure as data so coroutine stacktrace
                    // recovery cannot copy the exception and discard the
                    // suppressed cleanup failure attached by bindServerSocket.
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
        hooks.log(
            "data",
            "server bound: ${sock.localSocketAddress} (policy-filtered wildcard, port=${sock.localPort})"
        )
        return Result.success(Unit)
    }

    override fun canConnect(peer: InternalPeer): Boolean =
        peer.lanEndpoints().isNotEmpty()

    override suspend fun connect(peer: InternalPeer): RawConnection {
        val dialGeneration = lifecycleGeneration.get()
        ensureDialGeneration(dialGeneration)
        val endpoints = peer.lanEndpoints().filter { policy == null || policy.allows(it.host) }
        if (endpoints.isEmpty()) throw P2pError.NoTransportAvailable(peer.publicPeer)
        val pid8 = peer.publicPeer.id.value.take(8)
        val dialSession = hooks.prepareDialSession()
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
            hooks.log("dial", hooks.formatDialAttemptLog(pid8, endpoint, timeout, dialSession))
            val opened = hooks.openDialSocket(dialSession, endpoint) { candidate ->
                closeSocketRetainingFailure(candidate)
            }
            val socket: Socket
            var candidateContext: DialCandidateCtx
            when (opened) {
                is DialSocketOpenResult.SetupFailed -> {
                    failures += "${endpoint.host}:${endpoint.port} ${opened.reason}"
                    hooks.log("dial", "connect FAILED peer=$pid8 ${endpoint.host}:${endpoint.port} ${opened.reason}")
                    return@forEach
                }
                is DialSocketOpenResult.Opened -> {
                    socket = opened.socket
                    candidateContext = opened.candidateContext
                }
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
                candidateContext = hooks.afterDialSocketAdmitted(dialSession, candidateContext)
                withContext(setupDispatcher) {
                    val destination = hooks.prepareDialConnection(socket, endpoint, dialSession, candidateContext)
                    socket.connect(destination, timeout)
                    socket.tcpNoDelay = true
                    hooks.validateDialedSocket(socket, dialSession)
                }
                currentCoroutineContext().ensureActive()
                ensureDialGeneration(dialGeneration)
                hooks.log(
                    "dial",
                    "connect OK peer=$pid8 local=${socket.localSocketAddress} " +
                        "remote=${observeOptionalLanRoute { socket.remoteSocketAddress }}"
                )
                val route = hooks.captureDialRoute(socket, dialSession, candidateContext) { connected, context ->
                    ConnectedRoute(dialGeneration, connected, context)
                }
                beforeDialOwnershipHandoffForTest?.invoke()
                val handedOff = synchronized(dialStateLock) {
                    if (isDialGenerationActive(dialGeneration)) {
                        pendingDialSockets.remove(socket)
                    } else {
                        false
                    }
                }
                if (!handedOff) throw stoppedDialFailure()
                return hooks.wrapDialedSocket(socket, dialSession, candidateContext, route)
            } catch (cancelled: CancellationException) {
                closeSocketRetainingFailure(socket)?.let(cancelled::addSuppressed)
                hooks.log("dial", "connect CANCELLED peer=$pid8 ${endpoint.host}:${endpoint.port} — socket closed")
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
                hooks.log("dial", "connect FAILED peer=$pid8 ${endpoint.host}:${endpoint.port} $reason")
            } finally {
                synchronized(dialStateLock) { pendingDialSockets -= socket }
            }
        }
        throw P2pError.ConnectionFailed("TCP connect candidates failed: ${failures.joinToString("; ")}")
    }

    private inner class ConnectedRoute(
        val generation: Long,
        val endpoint: LanTcpEndpoint,
        val context: RouteCtx?
    ) : OutboundRoute {
        override val transport: DataTransport = owner
        override val isCurrent: Boolean
            get() = isDialGenerationActive(generation) && hooks.isRouteContextCurrent(context)
        override suspend fun connect(timeoutMillis: Long): RawConnection = connectRoute(this, timeoutMillis)
    }

    /** This path never obtains a peer, hostname or discovery lease, and never captures a new generation. */
    private suspend fun connectRoute(route: ConnectedRoute, timeoutMillis: Long): RawConnection {
        val prefix = hooks.routeErrorPrefix
        require(timeoutMillis > 0) { "Route connect timeout must be positive" }
        currentCoroutineContext().ensureActive()
        if (!route.isCurrent) throw OutboundRouteUnavailable("$prefix outbound route generation retired")
        val budget = minOf(timeoutMillis, LanConstants.TCP_CONNECT_TIMEOUT_MS.toLong())
        val deadline = System.nanoTime() + budget * NANOS_PER_MILLISECOND
        fun contextAllowed(): Boolean = hooks.isRouteContextAllowed(route.endpoint, route.context)
        if (!withContext(setupDispatcher) { contextAllowed() }) {
            throw OutboundRouteUnavailable("$prefix outbound route context changed")
        }
        if (!route.isCurrent) throw OutboundRouteUnavailable("$prefix outbound route generation retired")
        // A throwing factory does not prove retirement of anything it may have allocated internally.
        val socket = hooks.createRouteSocket(route.context)
        try {
            val admitted = synchronized(dialStateLock) {
                if (route.isCurrent) pendingDialSockets.add(socket) else false
            }
            if (!admitted) throw LanRouteRejected("$prefix outbound route generation retired")
            withContext(setupDispatcher) {
                if (!route.isCurrent || !contextAllowed()) {
                    throw LanRouteRejected("$prefix outbound route context changed")
                }
                hooks.configureRouteSocketBeforeConnect(socket, route.context)
                socket.connect(route.endpoint.socketAddress(), routeTimeoutMillis(deadline))
                socket.tcpNoDelay = true
                if (!hooks.validateReplayedSocket(socket, route.context)) {
                    throw LanRouteRejected("Organization LAN path validation failed")
                }
                if (!contextAllowed() || !route.isCurrent || socket.connectedLanEndpoint() != route.endpoint) {
                    throw LanRouteRejected("$prefix outbound route numeric destination or context changed")
                }
            }
            currentCoroutineContext().ensureActive()
            routeTimeoutMillis(deadline)
            beforeDialOwnershipHandoffForTest?.invoke()
            if (!withContext(setupDispatcher) { contextAllowed() }) {
                throw LanRouteRejected("$prefix outbound route context changed before handoff")
            }
            currentCoroutineContext().ensureActive()
            routeTimeoutMillis(deadline)
            val handedOff = synchronized(dialStateLock) {
                if (route.isCurrent) pendingDialSockets.remove(socket) else false
            }
            if (!handedOff) throw LanRouteRejected("$prefix outbound route generation retired")
            return hooks.wrapReplayedSocket(socket, route.context, route)
        } catch (cancelled: CancellationException) {
            closeSocketRetainingFailure(socket, requireObserved = true)?.let(cancelled::addSuppressed)
            throw cancelled
        } catch (error: Throwable) {
            val cleanupFailure = closeSocketRetainingFailure(socket, requireObserved = true)
            rethrowRouteCancellation(error, cleanupFailure)
            if (cleanupFailure == null && error.suppressedExceptions.isEmpty() &&
                (error is IOException || error is LanRouteRejected)
            ) throw OutboundRouteUnavailable("$prefix outbound route unavailable after confirmed socket retirement")
            cleanupFailure?.let(error::addSuppressed)
            throw error
        } finally {
            synchronized(dialStateLock) { pendingDialSockets -= socket }
        }
    }

    private fun routeTimeoutMillis(deadlineNanos: Long): Int {
        val remaining = deadlineNanos - System.nanoTime()
        if (remaining <= 0) throw LanRouteRejected("${hooks.routeErrorPrefix} outbound route probe deadline expired")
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
            val acceptContext = hooks.captureAcceptContext(sock)
            val incoming = Channel<PendingInboundConnection>(
                capacity = LanConstants.MAX_BUFFERED_INBOUND_CONNECTIONS,
                onUndeliveredElement = PendingInboundConnection::discard
            )
            val channel = sock.channel
            val accepterJob: Job = launch(if (channel != null) SocketIoWorkers.read else acceptDispatcher) {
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
                        hooks.log(
                            "accept",
                            "inbound from ${socket.remoteSocketAddress} -> local ${socket.localSocketAddress}"
                        )
                        if (!hooks.isAcceptedSocketAllowed(socket, acceptContext)) {
                            hooks.log(
                                "accept",
                                "REJECTED ${socket.remoteSocketAddress} on excluded local " +
                                    socket.localAddress.hostAddress
                            )
                            closeSocketRetainingFailure(socket)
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
                            hooks.log("accept", "REJECTED inbound socket: TCP_NODELAY configuration failed")
                            continue
                        }
                        val source = runCatching { socket.inetAddress.hostAddress }
                            .getOrNull()
                            ?.takeIf(String::isNotBlank)
                            ?: UNKNOWN_INBOUND_SOURCE
                        val admissionLease = inboundAdmission.tryAcquire(source)
                        if (admissionLease == null) {
                            hooks.log(
                                "accept",
                                "REJECTED ${socket.remoteSocketAddress}: per-source pre-handshake " +
                                    "capacity ($MAX_PRE_HANDSHAKE_CONNECTIONS_PER_SOURCE)"
                            )
                            closeSocketRetainingFailure(socket)
                            continue
                        }
                        // Close the socket when the channel refuses it (buffer full
                        // under an accept burst / stalled collector): silently
                        // dropping leaked the fd while the remote believed it had
                        // connected (AUDIT-2026-06 fix).
                        // No raw-connection scope exists until a consumer actually receives this socket.
                        val pending = PendingInboundConnection(
                            lease = admissionLease,
                            create = { hooks.wrapAcceptedSocket(socket, acceptContext) },
                            closeSocket = { closeSocketRetainingFailure(socket) }
                        )
                        val offered = incoming.trySend(pending)
                        if (offered.isFailure) {
                            hooks.log("accept", "DROPPED ${socket.remoteSocketAddress} (channel full) — closing")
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
            hooks.afterCloseFinally()
        }
    }

    private fun stopLocked(preserveRestartPort: Boolean) {
        hooks.beforeStopCleanup()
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
            hooks.log("data", hooks.formatStopListenerLog(closed, it.localSocketAddress))
        }
        listenerCleanup.forEach { listener ->
            closeServerSocketRetainingFailure(listener)?.let(failures::add)
        }
        hooks.afterStopCleanup()?.let(failures::add)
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
        val bindContext = hooks.prepareListenerBind()
        val socket = hooks.createListenerSocket(bindContext)
        return try {
            hooks.configureAndBindListenerSocket(socket, port, bindContext)
            socket
        } catch (error: Throwable) {
            closeServerSocketRetainingFailure(socket)?.let(error::addSuppressed)
            throw error
        }
    }

    private companion object {
        const val NANOS_PER_MILLISECOND: Long = 1_000_000
        const val UNKNOWN_INBOUND_SOURCE: String = "unknown"
    }
}
