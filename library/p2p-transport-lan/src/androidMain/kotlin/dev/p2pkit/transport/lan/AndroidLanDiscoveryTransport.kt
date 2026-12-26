package dev.p2pkit.transport.lan

import android.content.Context
import android.net.ConnectivityManager
import android.net.wifi.WifiManager
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.DiscoveryTransport
import dev.p2pkit.core.transport.LocalPeerInfo
import dev.p2pkit.core.transport.PeerEvent
import dev.p2pkit.transport.lan.internal.jmdns.JmDNS
import dev.p2pkit.transport.lan.internal.jmdns.ServiceInfo
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import dev.p2pkit.transport.lan.AndroidLanDiag as Log

/**
 * [DiscoveryTransport] backed by JmDNS — same in-process mDNS stack the JVM
 * transport uses, replacing the v0.4 `NsdManager`-based implementation.
 *
 * Wire-compatibility: JmDNS uses the profile-specific `_p2pkit._tcp.local.`
 * (explicit legacy) or `_p2pkit2._tcp.local.` (secure v2) service type and
 * the shared TXT schema used by the JVM and Apple implementations. Explicit
 * legacy peers therefore remain interoperable with older peers; secure v2 is
 * intentionally segregated and never negotiated from discovery data.
 *
 * Wi-Fi multicast lock: incoming mDNS multicast packets (224.0.0.251:5353)
 * are dropped by Android's Wi-Fi power-save firmware unless an app
 * explicitly holds a [WifiManager.MulticastLock]. The lock is acquired on
 * first start (advertise or discover, whichever comes first) and released
 * when both have stopped.
 *
 * Network-rotation rebind is delegated to [AndroidLanNetworkWatcher] and the
 * platform-neutral [JmdnsLifecycleCoordinator] (`commonMain`). Listener
 * admission and TXT-less removal ownership live in [AndroidServiceAdmissions]
 * and [buildAndroidJmdnsListenerLease].
 */
internal class AndroidLanDiscoveryTransport(
    private val context: Context,
    private val registration: LanServiceRegistration,
    private val networkState: AndroidLanNetworkState = AndroidLanNetworkState(),
    private val policy: OrganizationLan? = null,
    private val role: LanRole = LanRole.Host
) : DiscoveryTransport {

    override val type: TransportKind = TransportKind.LAN

    private val peerEventRelay = ReliablePeerEventRelay { peerId ->
        Log.w(
            TAG,
            "discovery peer capacity ($MAX_TRACKED_LAN_PEERS) reached; suppressing new peer " +
                peerId.value.take(8)
        )
    }
    override val events: Flow<PeerEvent> = peerEventRelay.events

    private val wifi: WifiManager? =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private val connectivity: ConnectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE)
            as ConnectivityManager

    private var multicastLock: WifiManager.MulticastLock? = null

    /**
     * Scope for the debounced rebind coroutine. Uses [SupervisorJob] so a
     * single failed rebind does not poison the scope for future rebinds.
     * Lifetime is the transport instance — children are cancelled via the
     * coordinator's pending-job handles when the watcher stops, but the
     * scope itself persists for re-use on the next start.
     */
    private val rebindScope: CoroutineScope =
        CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Volatile
    private var boundTarget: AndroidLanBindTarget? = null

    private val handleCreator = BoundedBlockingHandleCreator<JmDNS>(
        timeoutMillis = JMDNS_CREATE_TIMEOUT_MS,
        threadName = "p2pkit-jmdns-create-${registration.localPeerId.value.take(8)}",
        closeOrphan = JmDNS::close,
        onCleanupFailure = { error ->
            Log.w(
                TAG,
                "late JmDNS handle cleanup failed; further creation is blocked",
                error
            )
        }
    )

    private val networkWatcher = AndroidLanNetworkWatcher(
        connectivity = connectivity,
        networkState = networkState,
        policy = policy,
        rebindScope = rebindScope,
        onRebindNeeded = { reason, admit ->
            coordinator.scheduleRebind(reason = reason, admit = admit)
        }
    )

    /** Service-instance ownership admitted only after full record validation. */
    private val admittedServices = AndroidServiceAdmissions()

    /**
     * The lifecycle/rebind state machine. All start/stop/refresh/rebind
     * serialization happens on the coordinator's internal lock.
     */
    private val coordinator = JmdnsLifecycleCoordinator<AndroidLanBindTarget, JmDNS>(
        ops = buildOps(),
        rebindScope = rebindScope,
        ioContext = Dispatchers.IO,
        onHandleRetiring = {
            admittedServices.drain()
            peerEventRelay.clear()
        }
    )

    // ──────────────────────────────────────────────────────────────────
    // DiscoveryTransport API
    // ──────────────────────────────────────────────────────────────────

    override suspend fun startAdvertising(localPeer: LocalPeerInfo) {
        check(role == LanRole.Host) { "A dial-only LAN transport cannot advertise" }
        coordinator.startAdvertising(localPeer)
    }

    override suspend fun stopAdvertising() = coordinator.stopAdvertising()

    override suspend fun startDiscovery() = coordinator.startDiscovery()

    override suspend fun stopDiscovery() {
        try {
            coordinator.stopDiscovery()
        } finally {
            // The coordinator deactivates the callback generation before a
            // native detach can fail. Drain transport-managed peer ownership
            // even on that retained-for-retry failure, or stale peers would
            // survive without any active callback able to remove them.
            admittedServices.drain()
            peerEventRelay.clear()
        }
    }

    /**
     * V0.4-DISCOVERY-REFRESH + V0.5-FORCED-REFRESH: force a fresh round
     * of active mDNS queries plus per-peer cache invalidation.
     *
     * No-op if discovery isn't currently running.
     */
    override suspend fun refresh(): Unit = coordinator.refreshDiscovery { handle ->
        Log.d(TAG, "refresh: rotating listener + force re-querying known peers")

        // Listener rotation is transactionally owned by the coordinator.
        // Per-peer forced re-query: JmDNS.list() is NOT a pure
        // cache read — the default overload can block up to 6 s waiting for
        // service infos (ServiceCollector), and this runs under the
        // coordinator lock on the ~3 s reconnect refresh cadence. Use a short
        // snapshot timeout (AUDIT-2026-06 fix). requestServiceInfo(...,
        // persistent=true) then invalidates each entry and re-resolves.
        val cached = withContext(Dispatchers.IO) {
            runCatching { handle.list(registration.serviceTypeJmdns, 200L) }
                .getOrDefault(emptyArray())
        }
        var forced = 0
        cached.forEach { info ->
            val pid = validDiscoveryPeerIdOrNull(
                decodeLanTxtRecord(info.textBytes)?.get(LanConstants.TXT_PEER_ID)
            ) ?: info.name
            if (pid == registration.localPeerId.value) return@forEach
            val cachedPort = info.port
            Log.d(
                TAG,
                "refresh: force re-query pid=${pid.take(8)} " +
                    "name=${info.name} cachedPort=$cachedPort"
            )
            withContext(Dispatchers.IO) {
                runCatching {
                    handle.requestServiceInfoAsync(info.type, info.name, true, true)
                }
            }
            forced++
        }
        Log.d(TAG, "refresh: complete (rotated listener; forced re-query for $forced peers)")
    }

    // ──────────────────────────────────────────────────────────────────
    // JmdnsLifecycleOps — the JmDNS/Android specifics behind the coordinator
    // ──────────────────────────────────────────────────────────────────

    private fun buildOps(): JmdnsLifecycleOps<AndroidLanBindTarget, JmDNS> =
        object : JmdnsLifecycleOps<AndroidLanBindTarget, JmDNS> {

            override fun createHandleBlocking(
                target: AndroidLanBindTarget?,
                forRebind: Boolean
            ): JmdnsHandleBinding<AndroidLanBindTarget, JmDNS> {
                val selected = (if (policy != null) networkWatcher.currentBindTarget()
                    else target ?: networkWatcher.currentBindTarget())
                    ?: throw IOException(
                        "No Wi-Fi, Ethernet, AP, or tether LAN address is available for JmDNS"
                    )
                // Issue #2 smoking gun: classify the network we're binding
                // JmDNS to. A null Network is expected only for an explicitly
                // selected AP/tether Java interface; cellular/VPN never enters
                // the bind target. The two prefixes below are load-bearing
                // diagnostic lines used by docs/validation/ procedures.
                if (forRebind) {
                    Log.d(
                        TAG,
                        "rebindNow: rebinding onto $selected " +
                            Log.describeNetwork(connectivity, selected.network)
                    )
                } else {
                    Log.d(
                        TAG,
                        "ensureJmdns: active $selected " +
                            Log.describeNetwork(connectivity, selected.network)
                    )
                    if (Log.enabled) {
                        val nicLines = Log.describeInterfaceLines()
                        if (nicLines.isEmpty()) {
                            Log.d(TAG, "ensureJmdns: NICs: (none)")
                        } else {
                            nicLines.forEach { nic ->
                                Log.d(TAG, "ensureJmdns: NIC $nic")
                            }
                        }
                    }
                }
                val fresh = handleCreator.create {
                    JmDNS.create(selected.address, selected.address.hostAddress)
                }
                boundTarget = selected
                networkState.select(selected)
                Log.d(
                    TAG,
                    (if (forRebind) "rebindNow: JmDNS recreated" else "ensureJmdns: created handle") +
                        " bindAddr=${selected.address.hostAddress} iface=${selected.interfaceName}"
                )
                return JmdnsHandleBinding(selected, fresh)
            }

            override fun closeHandleBlocking(handle: JmDNS) {
                handle.close()
                boundTarget = null
                // Keep the last immutable route snapshot while the shared
                // handle is being recreated. TCP dials therefore remain
                // interface-bound (or fail on the stale route) instead of
                // silently falling back to the process-default cellular path.
                // The watcher teardown clears it only at the coordinator's
                // true-idle boundary, after both discovery intents stop.
            }

            override fun createServiceToken(localPeer: LocalPeerInfo): Any =
                buildJmdnsServiceInfo(registration, localPeer)

            override fun registerServiceBlocking(handle: JmDNS, token: Any) {
                handle.registerService(token as ServiceInfo)
            }

            override fun unregisterServiceBlocking(handle: JmDNS, token: Any) {
                handle.unregisterService(token as ServiceInfo)
            }

            override fun createListenerToken(handle: JmDNS): Any =
                buildAndroidJmdnsListenerLease(
                    handle = handle,
                    registration = registration,
                    policy = policy,
                    admittedServices = admittedServices,
                    peerEventRelay = peerEventRelay,
                    localLanInterfaceAddresses = ::localLanInterfaceAddresses
                )

            override fun addListenerBlocking(handle: JmDNS, token: Any) {
                handle.addServiceListener(
                    registration.serviceTypeJmdns,
                    (token as AndroidListenerLease).listener
                )
            }

            override fun activateListenerBlocking(token: Any) {
                (token as AndroidListenerLease).activate()
            }

            override fun deactivateListenerToken(token: Any) {
                val lease = token as AndroidListenerLease
                lease.deactivate()
                admittedServices.listenerDeactivated(lease)
            }

            override fun removeListenerBlocking(handle: JmDNS, token: Any) {
                handle.removeServiceListener(
                    registration.serviceTypeJmdns,
                    (token as AndroidListenerLease).listener
                )
            }

            override fun currentNetwork(): AndroidLanBindTarget? = networkWatcher.currentBindTarget()

            override fun observedNetwork(): AndroidLanBindTarget? = networkWatcher.observedBindTarget()

            override fun observedDefaultNetwork(): String? = networkWatcher.observedDefaultNetworkId()

            override fun isWatcherActive(): Boolean = networkWatcher.isActive()

            override fun acquireMulticastLock() = acquireMulticastLockIfNeeded()

            override fun releaseMulticastLock() {
                val held = multicastLock ?: return
                if (held.isHeld) held.release()
                // Clear ownership only after release succeeds. A failed
                // release remains retryable on the next terminal stop.
                multicastLock = null
            }

            override fun startNetworkWatcher(boundNetwork: AndroidLanBindTarget?) =
                networkWatcher.start(boundNetwork)

            override fun stopNetworkWatcher() = networkWatcher.stop()

            override fun logDebug(message: String) {
                Log.d(TAG, message)
            }

            override fun logWarn(message: String, error: Throwable?) {
                if (error != null) Log.w(TAG, message, error) else Log.w(TAG, message)
            }
        }

    private fun localLanInterfaceAddresses(): List<LanInterfaceAddress> {
        return boundTarget?.localAddresses
            ?: networkWatcher.currentBindTarget()?.localAddresses
            ?: emptyList()
    }

    // ──────────────────────────────────────────────────────────────────
    // Multicast lock
    // ──────────────────────────────────────────────────────────────────

    private fun acquireMulticastLockIfNeeded() {
        val existing = multicastLock
        if (existing != null) {
            if (!existing.isHeld) existing.acquire()
            return
        }
        val wm = wifi ?: return
        val lock = wm.createMulticastLock("p2pkit-mdns")
        lock.setReferenceCounted(false)
        // Publish ownership before acquire: if the platform throws after a
        // partial side effect, failed-start rollback and a later stop still
        // retain the only handle capable of releasing it.
        multicastLock = lock
        lock.acquire()
    }

    private companion object {
        const val TAG = "P2pKitJmDNS"
        const val JMDNS_CREATE_TIMEOUT_MS: Long = 5_000
    }
}
