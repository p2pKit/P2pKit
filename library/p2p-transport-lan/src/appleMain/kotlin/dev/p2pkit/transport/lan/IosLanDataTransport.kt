@file:OptIn(ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.HasLocalTcpEndpoint
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.RawConnection
import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.transport.lan.interop.p2pkit_nw_create_plain_tcp_parameters
import kotlin.concurrent.Volatile
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import platform.Network.nw_connection_cancel
import platform.Network.nw_connection_t
import platform.Network.nw_interface_type_cellular
import platform.Network.nw_listener_t
import platform.Network.nw_parameters_get_include_peer_to_peer
import platform.Network.nw_parameters_prohibit_interface_type
import platform.Network.nw_parameters_set_include_peer_to_peer
import platform.Network.nw_parameters_t
import platform.darwin.dispatch_queue_create
import platform.darwin.dispatch_queue_t

/**
 * iOS LAN [DataTransport].
 *
 * Owns one `nw_listener_t` bound to an OS-chosen ephemeral TCP port for
 * inbound connections. Outbound `connect(peer)` looks the peer's resolved
 * `nw_endpoint_t` up in [IosEndpointRegistry] (populated by
 * [IosLanDiscoveryTransport]) and builds an `nw_connection_t` to it.
 *
 * **Lifecycle (v0.3 refactor).** The listener bind no longer happens in
 * `init` — instead [start] is a `suspend` method that starts the listener
 * and cancellably awaits its ready callback. A bind failure surfaces
 * as `Result.failure(IllegalStateException)`, which the kit wraps in
 * `P2pError.TransportStartFailed`. This replaces the v0.2 behaviour where
 * a port=0 outcome would `throw IllegalStateException` from `init` and
 * tear down the entire kit-construction call site (which, on iOS, was a
 * runtime panic because Kotlin/Native doesn't bridge un-`@Throws` exceptions
 * to ObjC).
 *
 * [start] is idempotent: after the first success subsequent calls return
 * `Result.success(Unit)` immediately. After a failure they retry — a port
 * that was unavailable a moment ago might be free now.
 */
internal class IosLanDataTransport(
    private val transportContext: TransportContext,
    private val endpointRegistry: IosEndpointRegistry,
    /** Test-only suspension point after native readiness but before ownership is committed. */
    private val listenerReadyBarrierForTest: suspend () -> Unit = {},
    /** Test seam for proving rejected, unstarted native connections are cancelled. */
    private val connectionRejector: (nw_connection_t) -> Unit = ::nw_connection_cancel,
    /** Test-only synchronization point inside the inbound admission transaction. */
    private val beforeInboundOfferForTest: (() -> Unit)? = null,
    /** Test-only signal immediately before stop/rebind acquires inbound ownership. */
    private val beforeInboundRetireForTest: (() -> Unit)? = null,
    /** Test-only synchronization point before a connected dial transfers ownership. */
    private val beforeDialOwnershipHandoffForTest: (() -> Unit)? = null,
    /** Test seam for the accepted connection's stable remote-address key. */
    private val inboundSourceProvider: (nw_connection_t) -> String? = ::appleInboundSource,
    private val connectionFactory: (nw_connection_t, dispatch_queue_t) -> IosConnectionHandle =
        { connection, connectionQueue -> IosRawConnection.wrap(connection, connectionQueue) },
    private val policy: OrganizationLan? = null,
    private val role: LanRole = LanRole.Host,
    /** Optional numeric readback; absence must not break a previously successful ordinary dial. */
    private val outboundEndpointProvider: (nw_connection_t) -> LanTcpEndpoint? = ::appleConnectedEndpoint,
    /** Controlled context-observation seam, without weakening the production organization path policy. */
    private val outboundInterfaceIndexForTest: ((nw_parameters_t) -> Int?)? = null,
    /** Test seam for injecting native plain-TCP parameter creation failures. */
    private val plainTcpParametersFactory: () -> nw_parameters_t = { p2pkit_nw_create_plain_tcp_parameters() },
    /** Test seam for injecting parameter-restriction failures on start/rebind. */
    private val selectedParametersForTest: (suspend (Int, suspend () -> nw_parameters_t) -> nw_parameters_t)? = null
) : DataTransport, HasLocalTcpEndpoint {

    override val type: TransportKind = TransportKind.LAN
    override val priority: Int = 100

    /** Serial queue for the listener and all connections it owns. */
    internal val queue: dispatch_queue_t =
        dispatch_queue_create("dev.p2pkit.lan.ios", null)

    /**
     * Non-TLS TCP parameters, matching the JVM/Android `Socket` wire format.
     * `SecurityMode.NoneForMvp` parity. Shared between listener and outbound
     * connections. Built lazily via [ensureParameters] in ObjC through the
     * [p2pkit_nw_create_plain_tcp_parameters] cinterop helper.
     *
     * Cellular is prohibited so the LAN listener never binds on a cellular-only
     * interface (which would advertise an Android-unreachable Bonjour port
     * during a Wi-Fi gap) and outbound dials never route over cellular. Closes
     * the v0.5 residual edge case where an iPhone with cellular ENABLED would
     * rotate its listener through an intermediate cellular-only port during a
     * Wi-Fi flap. Wired Ethernet remains permitted.
     *
     * AUDIT-2026-06: construction was previously an eager property initializer
     * that called `error()` when the cinterop helper returned null. A throw out
     * of a constructor crosses into ObjC at `P2pKit.create { }`, and because
     * Kotlin/Native cannot bridge an un-`@Throws` exception it panics the host
     * process. It is now created lazily so the failure surfaces as a typed
     * `Result.failure` / `P2pError` through [start] / [connect] instead.
     */
    private val _parameters = kotlin.concurrent.AtomicReference<nw_parameters_t>(null)

    private val startMutex = Mutex()

    @Volatile
    private var closed: Boolean = false

    /** Host start intent, independent of whether a live listener is currently available. */
    @Volatile
    private var startedByHost: Boolean = false

    private val inboundAcceptor: IosLanInboundAcceptor = IosLanInboundAcceptor(
        policy = policy,
        connectionRejector = connectionRejector,
        beforeInboundOfferForTest = beforeInboundOfferForTest,
        beforeInboundRetireForTest = beforeInboundRetireForTest,
        inboundSourceProvider = inboundSourceProvider,
        wrapConnection = ::wrapConnection,
    )

    private val outboundDialer: IosLanOutboundDialer = IosLanOutboundDialer(
        ownerTransport = this,
        endpointRegistry = endpointRegistry,
        policy = policy,
        isClosed = { closed },
        selectedParameters = { selectedParameters() },
        wrapConnection = ::wrapConnection,
        rejectNativeConnection = inboundAcceptor::rejectNativeConnection,
        beforeDialOwnershipHandoffForTest = beforeDialOwnershipHandoffForTest,
        outboundEndpointProvider = outboundEndpointProvider,
        outboundInterfaceIndexForTest = outboundInterfaceIndexForTest,
    )

    private val listenerController: IosLanNativeListenerController = IosLanNativeListenerController(
        queue = queue,
        localPeerId = transportContext.localPeerId,
        policy = policy,
        selectedParameters = { port -> selectedParameters(port) },
        listenerReadyBarrierForTest = listenerReadyBarrierForTest,
        onInboundConnection = { owner, conn -> inboundAcceptor.handleInboundConnection(owner, conn) },
        onListenerTerminated = ::onNativeListenerTerminated,
    )

    private val pathAndLifecycleMonitor: IosLanPathAndLifecycleMonitor = IosLanPathAndLifecycleMonitor(
        onRebindRequested = { reason, admit -> scheduleRebind(reason = reason, admit = admit) },
    )

    override val tcpPort: StateFlow<Int?> = listenerController.tcpPort

    /**
     * Exposed for the discovery transport to attach an advertise descriptor.
     * Null until [start] succeeds. Reading from `nw_listener_set_advertise_descriptor`
     * before start would silently no-op, so [IosLanDiscoveryTransport]'s
     * `startAdvertising` is sequenced after `data.start()` via
     * `P2pKitImpl.ensureStarted`.
     */
    internal val listener: nw_listener_t
        get() = listenerController.currentListener

    /**
     * Scope for the debounced rebind coroutine. SupervisorJob so one
     * failed rebind cycle does not poison the scope for future rebinds.
     */
    private val rebindScope: CoroutineScope =
        CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** Most recent debounced rebind job; cancelled when superseded. */
    @Volatile
    private var pendingRebindJob: Job? = null

    /** Serializes job replacement across path, foreground, and listener callbacks. */
    private val rebindScheduleMutex = Mutex()

    /**
     * Hook fired by [rebindNow] BEFORE the old listener is cancelled.
     * The discovery transport uses this to cancel resources owned by the
     * retiring listener/path generation. Current host intent remains the
     * source of truth for the after-hook.
     * Wired by [IosLanDiscoveryTransport]'s `init` block.
     */
    internal var beforeListenerRebind: (suspend () -> Unit)? = null

    /**
     * Hook fired by [rebindNow] AFTER a fresh listener has reached
     * `ready` and [listener] has been re-assigned. Receives the new
     * listener so discovery can re-attach its advertise descriptor and
     * recreate its NWBrowser on top of it. Wired by
     * [IosLanDiscoveryTransport]'s `init` block.
     *
     * Not invoked when listener rebuild fails — discovery has nothing to
     * attach to in that case. A bounded self-retry continues while host
     * start intent remains active.
     */
    internal var afterListenerRebind: (suspend (newListener: nw_listener_t) -> Unit)? = null

    /**
     * Lazily create (and cache) the shared TCP parameters. Returns `null` if the
     * cinterop helper fails — callers map that to a typed failure rather than a
     * process-killing throw. Normally created by [start] under [startMutex]
     * before any [connect]; a [connect] racing the very first [start] is
     * resolved by the compareAndSet below (AUDIT-2026-06 #20a) — exactly one
     * creation wins, so every listener and outbound connection shares ONE
     * params object. A losing racer's extra object is never assigned; it is a
     * K/N-managed ObjC reference the GC releases once it goes out of scope.
     */
    private fun ensureParameters(): nw_parameters_t {
        _parameters.value?.let { return it }
        val p = plainTcpParametersFactory() ?: run {
            IosLanDebug.log(
                "data",
                "ensureParameters: p2pkit_nw_create_plain_tcp_parameters returned NULL"
            )
            return null
        }
        nw_parameters_prohibit_interface_type(p, nw_interface_type_cellular)
        nw_parameters_set_include_peer_to_peer(p, policy == null)
        if (!_parameters.compareAndSet(null, p)) {
            IosLanDebug.log(
                "data",
                "ensureParameters: lost create race — dropping duplicate, using winner's params"
            )
            return _parameters.value
        }
        IosLanDebug.log(
            "data",
            "TCP params built: cellular=PROHIBITED, include_peer_to_peer=${policy == null} " +
                "(listener + outbound)"
        )
        return p
    }

    internal fun parametersIncludePeerToPeerForTest(): Boolean =
        ensureParameters()?.let(::nw_parameters_get_include_peer_to_peer) == true

    private suspend fun selectedParameters(port: Int = 0): nw_parameters_t {
        val defaultProvider: suspend () -> nw_parameters_t = {
            if (policy == null) ensureParameters()
            else restrictAppleLanParameters(plainTcpParametersFactory(), policy, queue, port)
        }
        return selectedParametersForTest?.invoke(port, defaultProvider) ?: defaultProvider()
    }

    private fun wrapConnection(connection: nw_connection_t): IosConnectionHandle = if (policy == null) {
        connectionFactory(connection, queue)
    } else {
        IosRawConnection.wrap(connection, queue, policy)
    }

    override suspend fun start(): Result<Unit> = startMutex.withLock {
        if (closed) {
            IosLanDebug.log("data", "start: refused (transport already closed)")
            return Result.failure(IllegalStateException("transport already closed"))
        }
        if (outboundDialer.hasRetainedRouteCleanups()) {
            return Result.failure(IllegalStateException("iOS LAN route ownership awaits native cleanup; retry stop()"))
        }
        if (role == LanRole.DialOnly) {
            return try {
                if (selectedParameters() == null) {
                    IosLanDebug.log("data", "start: refused (TCP parameters unavailable)")
                    if (transportContext.logger !== P2pLogger.NoOp) {
                        runCatching {
                            transportContext.logger.warn("[lan/ios] start rejected: SelectedInterfaceUnsafeOrDown")
                        }
                    }
                    Result.failure(
                        P2pError.ConnectionFailed(
                            "iOS LAN TCP parameters unavailable " +
                                "(p2pkit_nw_create_plain_tcp_parameters returned null)"
                        )
                    )
                } else Result.success(Unit)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                if (transportContext.logger !== P2pLogger.NoOp) {
                    runCatching { transportContext.logger.warn("[lan/ios] start failed") }
                }
                Result.failure(failure)
            }
        }
        if (listener != null && startedByHost) {
            IosLanDebug.log("data", "start: already started (port=${listenerController.currentPort})")
            return Result.success(Unit)
        }
        if (!listenerController.releasePending("listener start retry")) {
            return Result.failure(
                IllegalStateException(
                    "previous iOS LAN listener ownership is still awaiting native cleanup"
                )
            )
        }
        val l = listenerController.buildListener().getOrElse { return Result.failure(it) }
        listenerController.install(l)
        startedByHost = true
        inboundAcceptor.publishListener(l.handle)
        IosLanDebug.log("data", "start: SUCCESS port=${listenerController.currentPort}")
        pathAndLifecycleMonitor.startOnSuccessfulBind()
        return Result.success(Unit)
    }

    override fun canConnect(peer: InternalPeer): Boolean = outboundDialer.canConnect(peer)

    override suspend fun connect(peer: InternalPeer): RawConnection = outboundDialer.connect(peer)

    override fun incomingConnections(): Flow<RawConnection> = inboundAcceptor.incomingConnections()

    override suspend fun stop(): Unit = withContext(NonCancellable) {
        startMutex.withLock {
            if (closed) return@withLock
            stopStartedResources(closeQueue = false, clearEndpoints = false)
            finishTransportCleanup("transport stop")
        }
    }

    override suspend fun close(): Unit = withContext(NonCancellable) {
        startMutex.withLock {
            val firstClose = !closed
            if (firstClose) {
                IosLanDebug.log(
                    "data",
                    "close: cancelling path monitor, foreground observer, listener, and incoming channel"
                )
                closed = true
                stopStartedResources(closeQueue = true, clearEndpoints = true)
            }

            finishTransportCleanup("transport close")
        }
    }

    /** Caller holds [startMutex]. */
    private suspend fun stopStartedResources(closeQueue: Boolean, clearEndpoints: Boolean) {
        startedByHost = false
        pathAndLifecycleMonitor.retireLifecycleCoordinator()
        inboundAcceptor.retireListener(closeQueue = closeQueue)
        outboundDialer.stopPendingDials("transport lifecycle stopped")
        pathAndLifecycleMonitor.stopMonitors()
        cancelPendingRebind()
        rebindScope.coroutineContext.cancelChildren()
        listenerController.retainCurrentForCleanup()
        if (clearEndpoints) endpointRegistry.clear()
    }

    /** A route-cleanup failure must not short-circuit listener/monitor retirement or a later close retry. */
    private suspend fun finishTransportCleanup(reason: String) {
        val listenersReleased = listenerController.releasePending(reason)
        val routeFailure = runCatching { outboundDialer.releaseRetainedRouteDials() }.exceptionOrNull()
        if (!listenersReleased) throw IllegalStateException(
            "iOS LAN listener did not acknowledge cancellation within ${LISTENER_CANCEL_TIMEOUT_MILLIS}ms"
        ).also { failure -> routeFailure?.let(failure::addSuppressed) }
        routeFailure?.let { throw it }
    }

    /**
     * A listener can fail long after its initial ready callback. Serialize
     * that terminal callback with start/rebind/close, depublish the stale
     * port, stop Bonjour resources through the pre-hook, and start a fresh
     * bounded recovery generation. Intentional cancellation first clears
     * [listener], so its later callback is ignored by the identity guard.
     */
    private fun onNativeListenerTerminated(
        terminated: IosLanNativeListenerController.ListenerLease,
        state: String
    ) {
        rebindScope.launch {
            val recover = startMutex.withLock {
                if (closed || !startedByHost || !listenerController.detachIfCurrent(terminated)) {
                    return@withLock false
                }
                IosLanDebug.log(
                    "data",
                    "listener terminal state=$state for current owner — port depublished"
                )
                inboundAcceptor.retireListener(closeQueue = false)
                // Fence and cancel old-path dials before the suspendable
                // discovery hook so none can hand off while browser cleanup
                // is waiting on native/coroutine work.
                outboundDialer.stopPendingDials("listener terminal state=$state")
                invokeBeforeRebindHook("listener terminal state=$state")
                // The discovery pre-hook retires the browser callback owner.
                // Clear once more afterwards so a callback that committed
                // immediately before retirement cannot republish a stale
                // endpoint after the earlier listener-terminal transition.
                endpointRegistry.clear()
                true
            }
            if (recover) scheduleRebind("listener terminal state=$state")
        }
    }

    /**
     * Debounce-schedule a rebind. Each call cancels any pending job and
     * launches a fresh delay; back-to-back path callbacks during a single
     * physical rotation collapse into one actual rebind. Callbacks must
     * remain cheap and non-blocking — the lock + NSD/NWListener work all
     * happens inside [rebindNow].
     */
    private fun scheduleRebind(
        reason: String,
        attempt: Int = 0,
        delayMillis: Long = REBIND_DEBOUNCE_MILLIS,
        admit: () -> Boolean = { true }
    ) {
        if (!admit() || closed || !startedByHost) return
        rebindScope.launch(start = CoroutineStart.UNDISPATCHED) {
            rebindScheduleMutex.withLock {
                if (!admit() || closed || !startedByHost) return@withLock
                pendingRebindJob?.cancel()
                IosLanDebug.log(
                    "data",
                    "scheduleRebind: $reason (attempt=$attempt delay=${delayMillis}ms)"
                )
                pendingRebindJob = rebindScope.launch {
                    delay(delayMillis)
                    if (!admit()) {
                        IosLanDebug.log(
                            "data",
                            "scheduleRebind: retired callback owner ignored ($reason)"
                        )
                        return@launch
                    }
                    rebindNow(reason, attempt, admit)
                }
            }
        }
    }

    private suspend fun cancelPendingRebind() = rebindScheduleMutex.withLock {
        pendingRebindJob?.cancel()
        pendingRebindJob = null
    }

    private fun scheduleRebindRetry(
        reason: String,
        failedAttempt: Int,
        admit: () -> Boolean
    ) {
        val nextAttempt = failedAttempt + 1
        if (nextAttempt > REBIND_RETRY_MAX_ATTEMPTS) {
            IosLanDebug.log(
                "data",
                "rebindNow: retry budget exhausted after $failedAttempt attempt(s) ($reason)"
            )
            return
        }
        scheduleRebind(
            reason = "retry $nextAttempt/$REBIND_RETRY_MAX_ATTEMPTS after $reason",
            attempt = nextAttempt,
            delayMillis = REBIND_RETRY_BASE_DELAY_MILLIS * nextAttempt,
            admit = admit
        )
    }

    /**
     * Cancel-and-recreate cycle for the listener. Runs under [startMutex]
     * so it cannot race with [start] / [close]. Coordinates with
     * [IosLanDiscoveryTransport] via the two suspend hooks so the browser
     * is torn down before and the advertise descriptor is re-attached
     * after the listener is rebuilt.
     *
     * On rebuild failure: leaves [listener] = null and does NOT invoke
     * [afterListenerRebind] — discovery has nothing to attach to in that
     * case. The bounded retry generation continues without requiring an
     * external path event.
     */
    private suspend fun rebindNow(
        reason: String,
        attempt: Int,
        admit: () -> Boolean
    ): Unit = startMutex.withLock {
        if (!admit()) {
            IosLanDebug.log("data", "rebindNow: callback owner retired; skipping ($reason)")
            return@withLock
        }
        if (closed) {
            IosLanDebug.log("data", "rebindNow: transport closed; skipping ($reason)")
            return@withLock
        }
        if (!startedByHost) {
            IosLanDebug.log("data", "rebindNow: host no longer started; skipping ($reason)")
            return@withLock
        }
        // Fence inbound and outbound handoffs immediately, then retire the
        // browser callback owner before the final endpoint clear. This avoids
        // both late dial success and stale endpoint republication.
        inboundAcceptor.retireListener(closeQueue = false)
        outboundDialer.stopPendingDials("listener/path rebind")
        invokeBeforeRebindHook(reason)
        // Retire the browser owner before the final clear. Otherwise a queued
        // old-generation result can refill the registry after the clear and
        // after the dial generation has already advanced.
        endpointRegistry.clear()
        val oldPort = listenerController.currentPort
        IosLanDebug.log("data", "rebindNow: starting ($reason) oldPort=$oldPort")

        val old = listenerController.detachCurrent()
        val oldReleased = old?.let {
            listenerController.releaseOrRetain(it, "listener rebind")
        } ?: listenerController.releasePending("listener rebind")
        IosLanDebug.log(
            "data",
            if (old != null) "rebindNow: old listener cancelled (oldPort=$oldPort)"
            else "rebindNow: rebuilding from missing-listener state"
        )
        if (!oldReleased || !listenerController.releasePending("listener rebind")) {
            IosLanDebug.log(
                "data",
                "rebindNow: old listener release is still pending; rebuild deferred ($reason)"
            )
            scheduleRebindRetry("listener cleanup pending", attempt, admit)
            return@withLock
        }

        val fresh = listenerController.buildListener().getOrElse { failure ->
            IosLanDebug.log(
                "data",
                "rebindNow: REBUILD FAILED (${failure.message ?: failure::class.simpleName}) — " +
                    "listener stays null ($reason)"
            )
            scheduleRebindRetry(reason, attempt, admit)
            return@withLock
        }
        // Keep the defensive re-check even though close() is now serialized
        // by startMutex: it protects against future lifecycle call sites that
        // may latch terminal state before acquiring this lock.
        if (closed) {
            IosLanDebug.log("data", "rebindNow: closed during rebuild — cancelling fresh listener ($reason)")
            listenerController.releaseOrRetain(fresh, "closed during listener rebuild")
            return@withLock
        }
        listenerController.install(fresh)
        inboundAcceptor.publishListener(fresh.handle)
        val newPort = listenerController.currentPort
        IosLanDebug.log("data", "rebindNow: new listener ready newPort=$newPort")

        try {
            afterListenerRebind?.invoke(fresh.handle)
            pathAndLifecycleMonitor.onSuccessfulRebind()
            IosLanDebug.log(
                "data",
                "rebindNow: complete (port rotated: $oldPort -> $newPort)"
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            IosLanDebug.log(
                "data",
                "rebindNow: listener ready but discovery restore failed: " +
                    "${error.message ?: error::class.simpleName} (listener=$newPort)"
            )
            scheduleRebindRetry("discovery restore failure", attempt, admit)
        }
    }

    private suspend fun invokeBeforeRebindHook(reason: String) {
        try {
            beforeListenerRebind?.invoke()
            IosLanDebug.log("data", "rebindNow: beforeListenerRebind hook complete")
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            IosLanDebug.log(
                "data",
                "rebindNow: beforeListenerRebind hook failed during $reason: " +
                    (error.message ?: error::class.simpleName.orEmpty())
            )
        }
    }

    /** Deterministic native callback seam used by Apple ownership tests. */
    internal fun handleInboundConnectionForTest(
        owner: nw_listener_t,
        connection: nw_connection_t
    ): Boolean = inboundAcceptor.handleInboundConnection(owner, connection)

    internal val lifecycleObserverCountForTest: Int
        get() = pathAndLifecycleMonitor.lifecycleObserverCountForTest

    /** Deterministic signal seam; follows the exact observer admission path. */
    internal fun handleLifecycleSignalForTest(signal: AppleLifecycleSignal): Boolean =
        pathAndLifecycleMonitor.handleLifecycleSignalForTest(signal)

    /** Real Network.framework failure seam used by the Apple lifecycle suite. */
    internal fun cancelCurrentListenerForTest() {
        listenerController.cancelCurrentForTest()
    }

    internal companion object {
        /** Bounded outbound connect; LAN should resolve + handshake in << 10 s. */
        const val CONNECT_TIMEOUT_MILLIS: Long = 10_000

        /**
         * Debounce window for back-to-back path callbacks. Matches the
         * V0.4-NSD/V0.4-AP value for cross-platform symmetry — a single
         * Wi-Fi -> hotspot transition typically emits multiple path events
         * within a few hundred ms; 800ms catches the burst while keeping
         * recovery latency bounded.
         */
        const val REBIND_DEBOUNCE_MILLIS: Long = 800

        const val LISTENER_READY_TIMEOUT_MILLIS: Long = 5_000
        const val LISTENER_CANCEL_TIMEOUT_MILLIS: Long = 2_000
        const val REBIND_RETRY_BASE_DELAY_MILLIS: Long = 250
        const val REBIND_RETRY_MAX_ATTEMPTS: Int = 5
        const val UNKNOWN_INBOUND_SOURCE: String = "unknown"
    }
}
