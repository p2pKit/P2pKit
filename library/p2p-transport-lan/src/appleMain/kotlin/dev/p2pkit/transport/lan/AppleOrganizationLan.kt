@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.core.P2pError
import dev.p2pkit.transport.lan.interop.p2pkit_nw_lan_path_is_allowed
import dev.p2pkit.transport.lan.interop.p2pkit_nw_restrict_lan_parameters
import kotlinx.cinterop.toKString
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import platform.Network.nw_connection_t
import platform.Network.nw_interface_type_cellular
import platform.Network.nw_interface_type_loopback
import platform.Network.nw_interface_type_other
import platform.Network.nw_parameters_t
import platform.Network.nw_path_monitor_cancel
import platform.Network.nw_path_monitor_create
import platform.Network.nw_path_monitor_prohibit_interface_type
import platform.Network.nw_path_monitor_set_queue
import platform.Network.nw_path_monitor_set_update_handler
import platform.Network.nw_path_monitor_start
import platform.Network.nw_path_t
import platform.darwin.dispatch_queue_t
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.coroutines.resume

/** A bounded native path snapshot supplies the actual interface object required by Network.framework. */
@OptIn(ExperimentalAtomicApi::class)
internal suspend fun restrictAppleLanParameters(
    parameters: nw_parameters_t,
    policy: OrganizationLan,
    queue: dispatch_queue_t,
    port: Int? = null,
): nw_parameters_t {
    if (parameters == null) throw P2pError.ConnectionFailed("Organization LAN parameters are unavailable")
    val allowed = withTimeoutOrNull(3_000) {
        suspendCancellableCoroutine<Boolean> { continuation ->
            val monitor = nw_path_monitor_create()
            if (monitor == null) {
                continuation.resume(false)
                return@suspendCancellableCoroutine
            }
            // Prohibit cellular, other, and loopback so an offline org Wi-Fi VLAN is visible
            // even when cellular carries the system internet default route.
            nw_path_monitor_prohibit_interface_type(monitor, nw_interface_type_cellular)
            nw_path_monitor_prohibit_interface_type(monitor, nw_interface_type_other)
            nw_path_monitor_prohibit_interface_type(monitor, nw_interface_type_loopback)
            // Capture continuation/policy through an atomic slot cleared on settle or cancel
            // instead of mutating nw_path_monitor_set_update_handler after start/across threads.
            val pending = AtomicReference<((nw_path_t) -> Unit)?>(null)
            fun cancelMonitor() {
                pending.exchange(null)
                nw_path_monitor_cancel(monitor)
            }
            pending.store({ path ->
                val result = p2pkit_nw_restrict_lan_parameters(
                    parameters, path, policy.interfaceName, policy.localAddress, port?.toString()
                )
                nw_path_monitor_cancel(monitor)
                if (continuation.isActive) continuation.resume(result)
            })
            continuation.invokeOnCancellation { cancelMonitor() }
            nw_path_monitor_set_queue(monitor, queue)
            nw_path_monitor_set_update_handler(monitor) { path ->
                pending.exchange(null)?.invoke(path)
            }
            if (pending.load() != null) nw_path_monitor_start(monitor) else nw_path_monitor_cancel(monitor)
        }
    }
    if (allowed != true) throw P2pError.ConnectionFailed("Selected organization LAN path cannot be verified")
    return parameters
}

internal fun OrganizationLan.allowsAppleConnection(connection: nw_connection_t): Boolean =
    p2pkit_nw_lan_path_is_allowed(connection, interfaceName, localAddress) { address ->
        address?.toKString()?.let(::allows) == true
    }
