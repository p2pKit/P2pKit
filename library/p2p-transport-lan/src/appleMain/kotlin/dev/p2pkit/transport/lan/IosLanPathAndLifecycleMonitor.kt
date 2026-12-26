@file:OptIn(ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.transport.lan.interop.p2pkit_lan_interface_fingerprint
import kotlin.concurrent.Volatile
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSNotification
import platform.Foundation.NSNotificationCenter
import platform.Foundation.NSNotificationName
import platform.Network.nw_interface_type_cellular
import platform.Network.nw_interface_type_other
import platform.Network.nw_interface_type_wifi
import platform.Network.nw_interface_type_wired
import platform.Network.nw_path_get_status
import platform.Network.nw_path_monitor_cancel
import platform.Network.nw_path_monitor_create
import platform.Network.nw_path_monitor_set_queue
import platform.Network.nw_path_monitor_set_update_handler
import platform.Network.nw_path_monitor_start
import platform.Network.nw_path_monitor_t
import platform.Network.nw_path_status_satisfied
import platform.Network.nw_path_uses_interface_type
import platform.UIKit.UIApplicationDidBecomeActiveNotification
import platform.UIKit.UIApplicationWillEnterForegroundNotification
import platform.UIKit.UIApplicationWillResignActiveNotification
import platform.darwin.NSObjectProtocol
import platform.darwin.dispatch_queue_create
import platform.darwin.dispatch_queue_t

/**
 * Owns Apple `nw_path_monitor_t` path-change watching and UIKit foreground/active
 * lifecycle observers that request listener/browser rebinds.
 *
 * Callbacks only hold leaf `NSLock` state inside [ApplePathMonitorCallbackState] /
 * [AppleLifecycleRecoveryCoordinator] and invoke [onRebindRequested] non-blockingly.
 */
internal class IosLanPathAndLifecycleMonitor(
    private val onRebindRequested: (reason: String, admit: () -> Boolean) -> Unit,
) {
    /** Serial queue dedicated to the rebind path monitor. */
    private val pathQueue: dispatch_queue_t =
        dispatch_queue_create("dev.p2pkit.lan.ios.path", null)

    @Volatile
    private var pathMonitor: nw_path_monitor_t = null

    /** Callback authority for [pathMonitor], retired before native cancellation. */
    @Volatile
    private var pathMonitorOwner: ApplePathMonitorOwner? = null

    private val pathMonitorCallbackState = ApplePathMonitorCallbackState()

    /**
     * Tokens returned by NSNotificationCenter for the three UIKit lifecycle
     * signals coordinated by the current [AppleLifecycleRecoveryCoordinator].
     * Held so stop and close can unregister every callback deterministically.
     *
     * Lifecycle-driven rebind is needed because the path-monitor signal
     * is insufficient on its own — iOS may invalidate `nw_listener_t` /
     * `nw_browser_t` during prolonged app suspension while the network
     * path itself remains "satisfied". No `becameSatisfied=true` event
     * fires on wake; our V0.4-IOS-LISTENER-REBIND trigger stays silent.
     * `WillEnterForeground` covers background return; `DidBecomeActive`
     * covers inactive-foreground recovery after Control Center or a system
     * interruption. `WillResignActive` opens the episode that coalesces them.
     */
    @Volatile
    private var lifecycleObservers: List<NSObjectProtocol> = emptyList()

    /** A fresh coalescing owner is installed for every successful start. */
    @Volatile
    private var lifecycleRecoveryCoordinator: AppleLifecycleRecoveryCoordinator? = null

    fun startOnSuccessfulBind() {
        val lifecycleOwner = lifecycleRecoveryCoordinator
            ?: AppleLifecycleRecoveryCoordinator().also {
                lifecycleRecoveryCoordinator = it
            }
        lifecycleOwner.onSuccessfulRebind()
        startPathMonitor()
        startForegroundObserver(lifecycleOwner)
    }

    fun onSuccessfulRebind() {
        lifecycleRecoveryCoordinator?.onSuccessfulRebind()
    }

    fun retireLifecycleCoordinator() {
        val retiredLifecycleOwner = lifecycleRecoveryCoordinator
        lifecycleRecoveryCoordinator = null
        retiredLifecycleOwner?.retire()
    }

    fun stopMonitors() {
        stopPathMonitor()
        stopForegroundObserver()
    }

    val lifecycleObserverCountForTest: Int
        get() = lifecycleObservers.size

    /** Deterministic signal seam; follows the exact observer admission path. */
    fun handleLifecycleSignalForTest(signal: AppleLifecycleSignal): Boolean =
        lifecycleRecoveryCoordinator?.let { handleLifecycleSignal(it, signal) } ?: false

    /**
     * Start an `nw_path_monitor_t` dedicated to driving the rebind cycle.
     * Idempotent. Called from `start` after the initial listener is bound.
     *
     * Update handler treats only a "satisfied AFTER a transition" as a
     * rebind trigger — the initial satisfied observation right after
     * startup is skipped because the listener was just bound against the
     * current path. Subsequent unsatisfied -> satisfied transitions
     * (typical of Wi-Fi rotation / hotspot join) trigger a debounced rebind.
     */
    private fun startPathMonitor() {
        if (pathMonitor != null) return
        val m = nw_path_monitor_create() ?: run {
            IosLanDebug.log(
                "data",
                "startPathMonitor: nw_path_monitor_create returned NULL — no rebind on path changes"
            )
            return
        }
        val owner = pathMonitorCallbackState.begin()
        pathMonitorOwner = owner
        nw_path_monitor_set_queue(m, pathQueue)
        nw_path_monitor_set_update_handler(m) pathHandler@ { path ->
            // Cancellation can leave an update queued on pathQueue. The
            // owner check is a cheap early exit; publish below performs the
            // authoritative generation check under the callback-state lock.
            if (!owner.isActive()) return@pathHandler
            val status = nw_path_get_status(path)
            val isSatisfied = (status == nw_path_status_satisfied)

            // V0.4-IOS-PATH-INTERFACE-CHANGE: complementary trigger that
            // fires when the satisfied path's interface set changes
            // (Wi-Fi flap masked by cellular fallback — the satisfaction
            // bit never flips, but the LAN listener needs rebinding
            // because the underlying interface has changed).
            val usesWifi = nw_path_uses_interface_type(path, nw_interface_type_wifi)
            val usesCellular = nw_path_uses_interface_type(path, nw_interface_type_cellular)
            val usesWired = nw_path_uses_interface_type(path, nw_interface_type_wired)
            val usesOther = nw_path_uses_interface_type(path, nw_interface_type_other)
            val fingerprint = appleInterfaceFingerprint(
                usesWifi = usesWifi,
                // Cellular signal/path churn must not trigger spurious LAN listener/browser rebinds;
                // a Wi-Fi drop masked by cellular still flips usesWifi from true to false.
                usesCellular = false,
                usesWired = usesWired,
                usesOther = usesOther
            )
            val addressFingerprint = p2pkit_lan_interface_fingerprint()
            val update = pathMonitorCallbackState.publish(
                owner = owner,
                isSatisfied = isSatisfied,
                interfaceFingerprint = fingerprint,
                addressFingerprint = addressFingerprint
            ) ?: return@pathHandler

            IosLanDebug.log(
                "data",
                "path-monitor: status=$status isSatisfied=$isSatisfied " +
                    "becameSatisfied=${update.becameSatisfied} " +
                    "isFirst=${update.isFirstSatisfied} " +
                    "usesWifi=$usesWifi usesCellular=$usesCellular usesWired=$usesWired " +
                    "usesOther=$usesOther " +
                    "fingerprint=$fingerprint prev=${update.previousInterfaceFingerprint} " +
                    "interfaceChanged=${update.interfaceChanged} " +
                    "addressFingerprint=$addressFingerprint " +
                    "previousAddressFingerprint=${update.previousAddressFingerprint} " +
                    "addressChanged=${update.addressChanged}"
            )

            if (!update.needsRebind) return@pathHandler
            when {
                update.becameSatisfied && !update.isFirstSatisfied -> {
                    onRebindRequested(
                        "path satisfied after change (status=$status)",
                        owner::isActive
                    )
                }
                update.interfaceChanged || update.addressChanged -> {
                    onRebindRequested(
                        "active LAN path changed: " +
                            "interface=${update.previousInterfaceFingerprint}->$fingerprint " +
                            "addresses=${update.previousAddressFingerprint}->$addressFingerprint " +
                            "(usesWifi=$usesWifi usesCellular=$usesCellular " +
                            "usesWired=$usesWired usesOther=$usesOther)",
                        owner::isActive
                    )
                }
            }
            return@pathHandler
        }
        pathMonitor = m
        nw_path_monitor_start(m)
        IosLanDebug.log("data", "startPathMonitor: monitor started")
    }

    private fun stopPathMonitor() {
        val owner = pathMonitorOwner
        pathMonitorOwner = null
        owner?.let(pathMonitorCallbackState::detach)
        val m = pathMonitor
        pathMonitor = null
        if (m == null) return
        // Native cancellation does not drain callbacks already queued on
        // pathQueue; the owner was retired before this call so they no-op.
        nw_path_monitor_cancel(m)
        IosLanDebug.log("data", "stopPathMonitor: monitor cancelled, pending rebind cleared")
    }

    /**
     * Observe the complete UIKit inactive/background return sequence. The
     * coordinator emits at most one rebind request per inactive episode and
     * treats a successful path-driven rebind while inactive as satisfying the
     * later foreground signal. This prevents back-to-back listener rotations
     * while retaining recovery after Control Center/system-dialog dismissal.
     *
     * Idempotent: a second call while already subscribed is a no-op.
     * Notifications fire on the posting thread (main thread for UIKit
     * notifications); the callback only schedules — it does no I/O.
     */
    private fun startForegroundObserver(owner: AppleLifecycleRecoveryCoordinator) {
        if (lifecycleObservers.isNotEmpty()) return

        fun observe(
            name: NSNotificationName,
            signal: AppleLifecycleSignal
        ): NSObjectProtocol = NSNotificationCenter.defaultCenter.addObserverForName(
            name = name,
            `object` = null,
            queue = null
        ) lifecycleHandler@ { _: NSNotification? ->
            handleLifecycleSignal(owner, signal)
            return@lifecycleHandler
        }

        lifecycleObservers = listOf(
            observe(
                UIApplicationWillResignActiveNotification,
                AppleLifecycleSignal.WillResignActive
            ),
            observe(
                UIApplicationWillEnterForegroundNotification,
                AppleLifecycleSignal.WillEnterForeground
            ),
            observe(
                UIApplicationDidBecomeActiveNotification,
                AppleLifecycleSignal.DidBecomeActive
            )
        )
        IosLanDebug.log(
            "data",
            "startForegroundObserver: registered WillResignActive, " +
                "WillEnterForeground, and DidBecomeActive"
        )
    }

    private fun handleLifecycleSignal(
        owner: AppleLifecycleRecoveryCoordinator,
        signal: AppleLifecycleSignal
    ): Boolean {
        val shouldRecover =
            lifecycleRecoveryCoordinator === owner && owner.onSignal(signal)
        IosLanDebug.log(
            "data",
            "lifecycle notification observed signal=$signal " +
                "rebindScheduled=$shouldRecover"
        )
        if (shouldRecover) {
            onRebindRequested(
                "lifecycle recovery signal=$signal",
                {
                    lifecycleRecoveryCoordinator === owner && owner.isAcceptingSignals()
                }
            )
        }
        return shouldRecover
    }

    private fun stopForegroundObserver() {
        val tokens = lifecycleObservers
        if (tokens.isEmpty()) return
        lifecycleObservers = emptyList()
        tokens.forEach(NSNotificationCenter.defaultCenter::removeObserver)
        IosLanDebug.log("data", "stopForegroundObserver: unregistered all lifecycle observers")
    }
}

internal fun applePathNeedsRebind(
    becameSatisfied: Boolean,
    isFirstEver: Boolean,
    interfaceChanged: Boolean,
    addressChanged: Boolean
): Boolean = (becameSatisfied && !isFirstEver) || interfaceChanged || addressChanged

internal fun appleInterfaceFingerprint(
    usesWifi: Boolean,
    usesCellular: Boolean,
    usesWired: Boolean,
    usesOther: Boolean
): Int = (if (usesWifi) 1 else 0) or
    (if (usesCellular) 2 else 0) or
    (if (usesWired) 4 else 0) or
    (if (usesOther) 8 else 0)
