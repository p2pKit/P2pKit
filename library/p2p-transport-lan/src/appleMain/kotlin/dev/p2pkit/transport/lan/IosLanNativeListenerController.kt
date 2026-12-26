@file:OptIn(ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.core.P2pError
import dev.p2pkit.core.PeerId
import kotlin.concurrent.Volatile
import kotlin.coroutines.resume
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.toKString
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import platform.Network.nw_connection_t
import platform.Network.nw_endpoint_get_bonjour_service_name
import platform.Network.nw_error_get_error_code
import platform.Network.nw_interface_type_cellular
import platform.Network.nw_listener_cancel
import platform.Network.nw_listener_create
import platform.Network.nw_listener_get_port
import platform.Network.nw_listener_set_advertised_endpoint_changed_handler
import platform.Network.nw_listener_set_new_connection_handler
import platform.Network.nw_listener_set_queue
import platform.Network.nw_listener_set_state_changed_handler
import platform.Network.nw_listener_start
import platform.Network.nw_listener_state_cancelled
import platform.Network.nw_listener_state_failed
import platform.Network.nw_listener_state_ready
import platform.Network.nw_listener_t
import platform.Network.nw_parameters_get_include_peer_to_peer
import platform.Network.nw_parameters_iterate_prohibited_interface_types
import platform.Network.nw_parameters_t
import platform.darwin.dispatch_queue_t

/**
 * Owns Apple `nw_listener_t` lifecycle, bound port publication, and deferred native
 * cancellation cleanup. All mutations are serialized by the caller's `startMutex`.
 */
internal class IosLanNativeListenerController(
    private val queue: dispatch_queue_t,
    private val localPeerId: PeerId,
    private val policy: OrganizationLan?,
    private val selectedParameters: suspend (port: Int) -> nw_parameters_t,
    private val listenerReadyBarrierForTest: suspend () -> Unit,
    private val onInboundConnection: (owner: nw_listener_t, connection: nw_connection_t) -> Unit,
    private val onListenerTerminated: (terminated: ListenerLease, state: String) -> Unit,
) {
    /**
     * Owns both the native handle and its terminal acknowledgement. Merely
     * calling `nw_listener_cancel` does not release the descriptor
     * synchronously; close/rebind must wait for `.cancelled`/`.failed` before
     * considering ownership released.
     */
    internal class ListenerLease(
        val handle: nw_listener_t,
        val terminated: CompletableDeferred<Unit> = CompletableDeferred()
    )

    private val _tcpPort = MutableStateFlow<Int?>(null)
    val tcpPort: StateFlow<Int?> = _tcpPort.asStateFlow()

    @Volatile
    private var currentLease: ListenerLease? = null

    /** Leases whose cancellation has not yet received a native terminal callback. */
    private val pendingListenerCleanups = mutableListOf<ListenerLease>()

    val currentListener: nw_listener_t
        get() = currentLease?.handle

    val currentPort: Int?
        get() = _tcpPort.value

    fun install(lease: ListenerLease) {
        currentLease = lease
    }

    fun detachCurrent(): ListenerLease? {
        val old = currentLease
        currentLease = null
        _tcpPort.value = null
        return old
    }

    fun detachIfCurrent(terminated: ListenerLease): Boolean {
        if (currentLease !== terminated) return false
        currentLease = null
        _tcpPort.value = null
        return true
    }

    fun retainCurrentForCleanup() {
        currentLease?.let(::retainForCleanup)
        currentLease = null
        _tcpPort.value = null
    }

    /**
     * Retain ownership until Network.framework confirms the handle is terminal.
     * Access is serialized by `startMutex`.
     */
    fun retainForCleanup(lease: ListenerLease) {
        if (pendingListenerCleanups.none { it === lease }) {
            pendingListenerCleanups += lease
        }
    }

    /**
     * Create and bind a fresh `nw_listener_t`. Sets [_tcpPort] as a side
     * effect on success and returns the listener in `ready` state. Parameter
     * setup errors and bind timeouts surface as `Result.failure(...)` while
     * [CancellationException] always propagates — caller decides whether to
     * surface that as a start failure (`start`) or schedule a retry (`rebindNow`).
     *
     * Caller is responsible for installing the result via [install].
     */
    suspend fun buildListener(): Result<ListenerLease> {
        IosLanDebug.log("data", "buildListener: nw_listener_create")
        val params = try {
            selectedParameters(policy?.listenPort ?: 0)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            IosLanDebug.log(
                "data",
                "buildListener: TCP parameter setup failed (${failure.message ?: failure::class.simpleName})"
            )
            return Result.failure(failure)
        } ?: run {
            IosLanDebug.log(
                "data",
                "buildListener: TCP parameters unavailable (cinterop helper returned null)"
            )
            return Result.failure(
                P2pError.ConnectionFailed(
                    "iOS LAN TCP parameters unavailable " +
                        "(p2pkit_nw_create_plain_tcp_parameters returned null)"
                )
            )
        }
        try {
            var cellularProhibited = false
            nw_parameters_iterate_prohibited_interface_types(params) { type ->
                if (type == nw_interface_type_cellular) cellularProhibited = true
                true
            }
            val peerToPeer = nw_parameters_get_include_peer_to_peer(params)
            IosLanDebug.log(
                "data",
                "native params: kind=TCP peerToPeer=$peerToPeer cellularProhibited=$cellularProhibited"
            )
        } catch (_: Throwable) {
            // Read-only diagnostics must not change listener creation.
        }
        val l = nw_listener_create(params)
            ?: run {
                IosLanDebug.log("data", "buildListener: nw_listener_create returned NULL")
                return Result.failure(
                    IllegalStateException(
                        "iOS LAN listener failed to become ready within " +
                            "${IosLanDataTransport.LISTENER_READY_TIMEOUT_MILLIS}ms"
                    )
                )
            }
        val lease = ListenerLease(l)

        nw_listener_set_queue(l, queue)
        IosLanDebug.log("data", "buildListener: queue attached, wiring handlers")

        nw_listener_set_new_connection_handler(l) connectionHandler@ { conn ->
            onInboundConnection(l, conn)
            return@connectionHandler
        }

        // Observe configured-local registration only; never retain or emit the native service name.
        nw_listener_set_advertised_endpoint_changed_handler(l) registrationHandler@ { endpoint, added ->
            try {
                val localMatch = endpoint?.let {
                    nw_endpoint_get_bonjour_service_name(it)?.toKString()
                } == localPeerId.value
                val current = currentLease === lease
                IosLanDebug.log(
                    "advertise",
                    "native registration: added=$added localMatch=$localMatch current=$current"
                )
            } catch (_: Throwable) {
                // A diagnostic callback must never throw through the native boundary.
            }
            return@registrationHandler
        }

        val readyListener = try {
            val candidate = withTimeoutOrNull(IosLanDataTransport.LISTENER_READY_TIMEOUT_MILLIS) {
                suspendCancellableCoroutine<ListenerLease?> { continuation ->
                    val readinessResolved = kotlin.concurrent.AtomicInt(0)
                    continuation.invokeOnCancellation {
                        readinessResolved.compareAndSet(0, 1)
                        _tcpPort.value = null
                        nw_listener_cancel(l)
                    }
                    nw_listener_set_state_changed_handler(l) listenerStateHandler@ { state, error ->
                        val label = when (state) {
                            nw_listener_state_ready -> "ready"
                            nw_listener_state_failed -> "failed"
                            nw_listener_state_cancelled -> "cancelled"
                            else -> "raw=$state"
                        }
                        val errorCode = error?.let { nw_error_get_error_code(it) }
                        IosLanDebug.log(
                            "data",
                            "listener state -> $label" +
                                (errorCode?.let { " errCode=$it" } ?: "")
                        )
                        when (state) {
                            nw_listener_state_ready -> {
                                val port = nw_listener_get_port(l).toInt()
                                if (port > 0 && readinessResolved.compareAndSet(0, 1)) {
                                    _tcpPort.value = port
                                    continuation.resume(lease)
                                } else if (port <= 0 && readinessResolved.compareAndSet(0, 1)) {
                                    continuation.resume(null)
                                }
                            }
                            nw_listener_state_failed,
                            nw_listener_state_cancelled -> {
                                lease.terminated.complete(Unit)
                                if (readinessResolved.compareAndSet(0, 1)) {
                                    continuation.resume(null)
                                }
                                nw_listener_set_new_connection_handler(lease.handle, null)
                                nw_listener_set_advertised_endpoint_changed_handler(lease.handle, null)
                                nw_listener_set_state_changed_handler(lease.handle, null)
                                if (state == nw_listener_state_failed) {
                                    nw_listener_cancel(lease.handle)
                                }
                                onListenerTerminated(lease, label)
                            }
                        }
                        return@listenerStateHandler
                    }
                    IosLanDebug.log(
                        "data",
                        "buildListener: nw_listener_start " +
                            "(awaiting ready <=${IosLanDataTransport.LISTENER_READY_TIMEOUT_MILLIS}ms)"
                    )
                    nw_listener_start(l)
                }
            }
            if (candidate != null) listenerReadyBarrierForTest()
            candidate
        } catch (cancelled: CancellationException) {
            _tcpPort.value = null
            releaseOrRetain(lease, "cancelled listener start")
            throw cancelled
        }
        if (readyListener == null) {
            IosLanDebug.log(
                "data",
                "buildListener: listener did not become ready — cancelling candidate"
            )
            releaseOrRetain(lease, "listener did not become ready")
            _tcpPort.value = null
            return Result.failure(
                IllegalStateException(
                    "iOS LAN listener failed to become ready within " +
                        "${IosLanDataTransport.LISTENER_READY_TIMEOUT_MILLIS}ms"
                )
            )
        }
        if (lease.terminated.isCompleted) {
            IosLanDebug.log("data", "buildListener: listener terminated before ownership commit")
            _tcpPort.value = null
            return Result.failure(
                IllegalStateException(
                    "iOS LAN listener failed to become ready within " +
                        "${IosLanDataTransport.LISTENER_READY_TIMEOUT_MILLIS}ms"
                )
            )
        }
        IosLanDebug.log("data", "buildListener: SUCCESS port=${_tcpPort.value}")
        return Result.success(readyListener)
    }

    suspend fun releaseOrRetain(
        lease: ListenerLease,
        reason: String
    ): Boolean = withContext(NonCancellable) {
        nw_listener_cancel(lease.handle)
        val released = withTimeoutOrNull(IosLanDataTransport.LISTENER_CANCEL_TIMEOUT_MILLIS) {
            lease.terminated.await()
            true
        } ?: false
        if (released) {
            // Break Network.framework's retained callback graph before dropping
            // the final lease. The state callback captures [lease]; leaving it
            // installed creates a native -> Kotlin block -> lease -> native
            // ownership cycle and can keep the bound descriptor alive.
            nw_listener_set_new_connection_handler(lease.handle, null)
            nw_listener_set_advertised_endpoint_changed_handler(lease.handle, null)
            nw_listener_set_state_changed_handler(lease.handle, null)
            pendingListenerCleanups.removeAll { it === lease }
        } else {
            retainForCleanup(lease)
            IosLanDebug.log(
                "data",
                "listener cancellation acknowledgement timed out ($reason); ownership retained"
            )
        }
        released
    }

    suspend fun releasePending(reason: String): Boolean {
        val snapshot = pendingListenerCleanups.toList()
        var allReleased = true
        for (lease in snapshot) {
            if (!releaseOrRetain(lease, reason)) allReleased = false
        }
        return allReleased
    }

    /** Real Network.framework failure seam used by the Apple lifecycle suite. */
    fun cancelCurrentForTest() {
        currentLease?.handle?.let { nw_listener_cancel(it) }
    }
}
