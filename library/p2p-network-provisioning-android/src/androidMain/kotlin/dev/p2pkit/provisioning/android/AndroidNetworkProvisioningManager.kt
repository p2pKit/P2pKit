package dev.p2pkit.provisioning.android

import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.NetworkProvisioningError
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.provisioning.JoinNetworkResult
import dev.p2pkit.core.provisioning.LocalNetworkConfig
import dev.p2pkit.core.provisioning.LocalNetworkResult
import dev.p2pkit.core.provisioning.ManualConnectionInfo
import dev.p2pkit.core.provisioning.NetworkProvisioningEvent
import dev.p2pkit.core.provisioning.NetworkProvisioningManager
import dev.p2pkit.core.provisioning.NetworkProvisioningState
import dev.p2pkit.core.provisioning.NetworkState
import dev.p2pkit.core.provisioning.ProvisioningContext
import dev.p2pkit.core.provisioning.WifiCredentials
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow

/**
 * Android implementation of [NetworkProvisioningManager].
 *
 * - [startLocalNetwork] / [stopLocalNetwork]: wraps `WifiManager.startLocalOnlyHotspot`.
 *   Random SSID + passphrase chosen by the OS (non-system apps cannot pick
 *   their own). Lifetime is bound to the underlying
 *   `LocalOnlyHotspotReservation` — [stopLocalNetwork] (or scope
 *   cancellation) closes the reservation.
 * - [joinLocalNetwork]: joins a specific Wi-Fi network via
 *   `WifiNetworkSpecifier` + `ConnectivityManager.requestNetwork` (the
 *   system always shows a user-approval prompt; on success the process is
 *   bound to the joined network). Requires Android 10 (API 29) — returns
 *   [JoinNetworkResult.Unsupported] below that.
 * - [getManualConnectionInfo] / [createManualPeer]: identical shape to the
 *   JVM impl. A single IO-dispatched, all-interface snapshot reports usable
 *   IPv4 and non-link-local unicast IPv6 candidates, including the soft-AP
 *   interface once it is visible. IPv6 sender-local zone IDs are not exported.
 *   These candidates are not a reachability guarantee; LAN route admission
 *   and authenticated manual-peer pinning remain separate checks.
 *
 * A hotspot and a joined network can coexist. Each state snapshot belongs
 * to its publishing operation/resource: terminating the other resource does
 * not erase it. OS terminal events are published promptly, before serialized
 * native cleanup; a subsequent cleanup failure emits a separate typed event
 * and remains owned for retry. An in-flight acquisition can still succeed.
 *
 * Construction takes an internal `WifiManagerWrapper` seam for testability.
 * The production factory wires in `WifiManagerWrapperImpl`; tests inject a
 * fake so the host JVM can exercise the state machine without Robolectric.
 */
@OptIn(ExperimentalP2pApi::class)
public class AndroidNetworkProvisioningManager internal constructor(
    private val ctx: ProvisioningContext,
    wifi: WifiManagerWrapper,
    lifecycleHooks: ProvisioningLifecycleHooks = ProvisioningLifecycleHooks(),
    addressScanDispatcher: CoroutineDispatcher = Dispatchers.IO
) : NetworkProvisioningManager {

    private val stateStore: AndroidProvisioningStateStore = AndroidProvisioningStateStore(
        ctx = ctx,
        wifi = wifi,
        closeTimeoutMs = CLOSE_TIMEOUT_MS
    )
    private val diagnostics: AndroidProvisioningDiagnostics = AndroidProvisioningDiagnostics(
        ctx = ctx,
        wifi = wifi,
        addressScanDispatcher = addressScanDispatcher
    )
    private val hotspotController: AndroidHotspotController = AndroidHotspotController(
        ctx = ctx,
        wifi = wifi,
        lifecycleHooks = lifecycleHooks,
        stateStore = stateStore,
        diagnostics = diagnostics,
        osCallbackTimeoutMs = OS_CALLBACK_TIMEOUT_MS
    )
    private val joinController: AndroidWifiJoinController = AndroidWifiJoinController(
        ctx = ctx,
        wifi = wifi,
        lifecycleHooks = lifecycleHooks,
        stateStore = stateStore,
        diagnostics = diagnostics,
        osCallbackTimeoutMs = OS_CALLBACK_TIMEOUT_MS
    )

    override val state: StateFlow<NetworkProvisioningState> = stateStore.state
    override val networkState: StateFlow<NetworkState> = stateStore.networkState
    override val events: Flow<NetworkProvisioningEvent> = stateStore.events

    // --- NetworkProvisioningManager surface -------------------------------

    override suspend fun startLocalNetwork(config: LocalNetworkConfig): LocalNetworkResult =
        hotspotController.startLocalNetwork(config)

    /**
     * Stops the hotspot only. It does **not** release a joined network —
     * joined-network state is released when the kit is closed or [close] is
     * called (decision #8c, 2026-07-04).
     */
    override suspend fun stopLocalNetwork(): Unit = hotspotController.stopLocalNetwork()

    /**
     * At most one joined network is active per manager. A call made while a
     * join is still active fails with "a joined network is already active";
     * there is no leave path in this version — the joined-network state
     * (process-wide binding + NetworkCallback) is released when the kit is
     * closed (parent-job cancellation) or [close] is called. A `leaveNetwork()`
     * surface (or redefining stop semantics) is deferred to the post-RC spec
     * discussion (decision #8c, 2026-07-04; PRM-16).
     */
    override suspend fun joinLocalNetwork(credentials: WifiCredentials): JoinNetworkResult =
        joinController.joinLocalNetwork(credentials)

    override suspend fun getManualConnectionInfo(): ManualConnectionInfo? =
        stateStore.runManagerOperation({ throw NetworkProvisioningError.ManagerClosed() }) {
            stateStore.ensureOpen()
            diagnostics.buildManualInfo()
        }

    @ExperimentalP2pApi
    @Deprecated(
        message = "Secure manual-IP connections require an expected fingerprint. Use the fingerprint overload.",
        replaceWith = ReplaceWith("createManualPeer(host, port, expectedFingerprint)")
    )
    override suspend fun createManualPeer(host: String, port: Int): Peer =
        stateStore.runManagerOperation({ throw NetworkProvisioningError.ManagerClosed() }) {
            stateStore.ensureOpen()
            ctx.logger.info("provisioning: createManualPeer")
            ctx.manualPeerRegistrar.registerManualPeer(host = host, port = port)
        }

    @ExperimentalP2pApi
    override suspend fun createManualPeer(
        host: String,
        port: Int,
        expectedFingerprint: PeerFingerprint
    ): Peer = stateStore.runManagerOperation({ throw NetworkProvisioningError.ManagerClosed() }) {
        stateStore.ensureOpen()
        ctx.logger.info("provisioning: createManualPeer with authenticated pin")
        ctx.manualPeerRegistrar.registerManualPeer(
            host = host,
            port = port,
            expectedFingerprint = expectedFingerprint
        )
    }

    private companion object {
        // Both fields are already in the published Android ABI. This companion's
        // visibility does not make its const fields private in JVM bytecode.
        // Preserve them; new implementation constants need explicit private visibility.
        /** Upper bound for OS-callback waits (LOHS start, specifier join approval). */
        const val OS_CALLBACK_TIMEOUT_MS: Long = 60_000
        const val CLOSE_TIMEOUT_MS: Long = 5_000
    }

    /**
     * Cancels the background scope and releases any active hotspot or
     * Wi-Fi join. Called automatically when the kit's parent job is
     * cancelled (via [ProvisioningContext.parentJob]); apps may also call
     * it directly for explicit teardown.
     *
     * Once close begins, the manager is terminal: concurrent or later
     * [startLocalNetwork] / [joinLocalNetwork] calls return a deterministic
     * failed result and never retain a newly delivered OS handle. The same
     * terminal gate is set by parent-job cancellation before owned resources
     * are released, so a callback arriving after kit shutdown cannot create a
     * reservation or process binding outside teardown ownership.
     */
    override suspend fun close(): Unit = stateStore.close()
}

/** Deterministic lifecycle seams used only by host-side concurrency tests. */
internal class ProvisioningLifecycleHooks(
    val afterHotspotAcquired: suspend () -> Unit = {},
    val afterJoinAcquired: suspend () -> Unit = {},
    val beforeHotspotSystemStopCleanup: suspend () -> Unit = {},
    val afterHotspotSystemStopCleanup: suspend () -> Unit = {}
)
