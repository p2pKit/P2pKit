package dev.p2pkit.transport.lan

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.p2pkit.transport.lan.AndroidLanDiag as Log

/** One restartable ownership generation for Android topology callbacks. */
internal class AndroidNetworkWatcherLease {
    private val gate = Any()

    @Volatile
    private var active: Boolean = true

    fun isActive(): Boolean = active

    fun deactivate() = synchronized(gate) { active = false }

    fun publishIfActive(block: () -> Unit) = synchronized(gate) {
        if (active) block()
    }
}

/** Pure decision used by the Android callback and its host-side regression test. */
internal data class AndroidPrimaryNetworkLoss<N : Any>(
    val observedAfterLoss: N?,
    val requiresSelectorReconciliation: Boolean
)

internal fun <N : Any> androidPrimaryNetworkLoss(
    observed: N?,
    selected: N?,
    lost: N
): AndroidPrimaryNetworkLoss<N> {
    val observedAfterLoss = observed.takeUnless { it == lost }
    return AndroidPrimaryNetworkLoss(
        observedAfterLoss = observedAfterLoss,
        // registerNetworkCallback may already have reported an alternative,
        // leaving `observed` on B while the JmDNS/data route is still selected
        // on A. Losing selected A must still re-run the safe selector; Android
        // does not emit a second onAvailable for already-present B.
        requiresSelectorReconciliation = observed == lost || selected == lost
    )
}

/**
 * Owns Android topology watching for [AndroidLanDiscoveryTransport]:
 * primary `WIFI|ETHERNET` [ConnectivityManager.NetworkCallback], default-network callback
 * (AP/tether transition fallback), and the bounded Java-interface fingerprint poller.
 *
 * Lock ordering:
 * - [start] and [stop] are called exclusively under `JmdnsLifecycleCoordinator`'s internal lock.
 * - Callbacks strictly acquire `lease.gate` -> [networkLock], never reversed.
 * - [stop] snapshots `retiredLease` under [networkLock], releases [networkLock], and only then
 *   calls `retiredLease?.deactivate()`.
 */
internal class AndroidLanNetworkWatcher(
    private val connectivity: ConnectivityManager,
    private val networkState: AndroidLanNetworkState,
    private val policy: OrganizationLan?,
    private val rebindScope: CoroutineScope,
    private val onRebindNeeded: (reason: String, admit: () -> Boolean) -> Unit,
) {
    /**
     * Primary [ConnectivityManager] callback filtered on
     * `TRANSPORT_WIFI | TRANSPORT_ETHERNET`. Tracks client-mode LAN
     * availability — Wi-Fi / Ethernet networks the device has joined as a
     * client. Non-null iff watcher is active.
     */
    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    /**
     * V0.4-AP: secondary [ConnectivityManager] callback registered via
     * `registerDefaultNetworkCallback`. Catches transitions that the
     * primary `TRANSPORT_WIFI/ETHERNET` callback misses — most importantly
     * the device-becomes-hotspot-host case, where the AP interface is
     * surfaced as tethering rather than as a client-Wi-Fi `Network` and so
     * never fires `onAvailable` on the primary callback. The default
     * network's onLost (when client Wi-Fi goes away and there's no
     * replacement default) is also a valid rebind trigger.
     */
    @Volatile
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null

    /** Active callback/poller generation; retired before any teardown begins. */
    @Volatile
    private var networkWatcherLease: AndroidNetworkWatcherLease? = null

    private val networkLock = Any()

    /** Most recent network reported by the primary callback. `null` after `onLost`. */
    private var observedNetwork: Network? = null

    /** Most recent system-default network reported by the default callback. */
    private var observedDefaultNetwork: Network? = null

    /** Polling fallback for AP/tether interfaces invisible to ConnectivityManager. */
    @Volatile
    private var interfaceWatcherJob: Job? = null

    @Volatile
    private var observedInterfaceFingerprint: String? = null

    fun isActive(): Boolean =
        networkCallback != null ||
            defaultNetworkCallback != null ||
            interfaceWatcherJob?.isActive == true

    fun currentBindTarget(): AndroidLanBindTarget? {
        if (policy != null) return organizationAndroidTarget(policy, connectivity)
        synchronized(networkLock) {
            observedNetwork?.let { network ->
                androidLanBindTargetForNetwork(connectivity, network)?.let { return it }
            }
        }
        return currentAndroidLanBindTarget(connectivity)
    }

    fun observedBindTarget(): AndroidLanBindTarget? {
        if (policy != null) return organizationAndroidTarget(policy, connectivity)
        return synchronized(networkLock) { observedNetwork }
            ?.let { androidLanBindTargetForNetwork(connectivity, it) }
    }

    fun observedDefaultNetworkId(): String? =
        synchronized(networkLock) {
            observedDefaultNetwork?.toString()
        }

    /**
     * Registers the primary `TRANSPORT_WIFI|ETHERNET` callback (V0.4-NSD),
     * the default-network callback (V0.4-AP), and a bounded Java-interface
     * fingerprint watcher. The three signals are complementary: the primary
     * covers client-mode LAN rotation; the default covers everything else
     * that mutates the system default, most importantly the
     * device-becomes-hotspot-host transition where the AP interface is
     * invisible to a transport-filtered request.
     *
     * Idempotent — calling again while either callback is already registered
     * leaves that callback alone but ensures the other is up. Called by the
     * coordinator from `startAdvertising` / `startDiscovery` inside its
     * lock, so it never races with the rebind body.
     */
    fun start(boundNetwork: AndroidLanBindTarget?) {
        // A failed unregister retains the old callback as retryable ownership,
        // but that generation is already retired. Do not silently reuse it as
        // the next start's watcher.
        networkWatcherLease?.takeUnless(AndroidNetworkWatcherLease::isActive)?.let {
            stop()
        }
        val lease = synchronized(networkLock) {
            networkWatcherLease?.takeIf(AndroidNetworkWatcherLease::isActive)
                ?: AndroidNetworkWatcherLease().also { networkWatcherLease = it }
        }
        if (networkCallback == null) {
            val cb = buildPrimaryNetworkCallback(lease)
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            try {
                connectivity.registerNetworkCallback(request, cb)
                networkCallback = cb
                Log.d(TAG, "ensureNetworkWatcherStarted: registered NetworkCallback (WIFI|ETHERNET)")
            } catch (error: Exception) {
                Log.w(TAG, "ensureNetworkWatcherStarted: registerNetworkCallback failed", error)
            }
        }
        if (defaultNetworkCallback == null) {
            val cb = buildDefaultNetworkCallback(lease)
            try {
                connectivity.registerDefaultNetworkCallback(cb)
                defaultNetworkCallback = cb
                Log.d(TAG, "ensureNetworkWatcherStarted: registered DefaultNetworkCallback")
            } catch (error: Exception) {
                Log.w(TAG, "ensureNetworkWatcherStarted: registerDefaultNetworkCallback failed", error)
            }
        }
        if (interfaceWatcherJob?.isActive != true) {
            val job = rebindScope.launch(start = CoroutineStart.LAZY) {
                // Interface enumeration and ConnectivityManager selection can
                // perform JNI/binder work. This watcher is started while the
                // coordinator owns its lifecycle lock, so take both initial
                // snapshots asynchronously on IO before publishing them.
                val initialFingerprint = withContext(Dispatchers.IO) {
                    androidLanInterfaceFingerprint()
                }
                publishForCurrentWatcher(lease) {
                    observedInterfaceFingerprint = initialFingerprint
                }

                val initialTarget = withContext(Dispatchers.IO) {
                    currentBindTarget()
                }
                if (initialTarget != boundNetwork) {
                    publishForCurrentWatcher(lease) {
                        onRebindNeeded(
                            "Android LAN bind target changed before watcher admission: " +
                                "$boundNetwork -> $initialTarget",
                            lease::isActive
                        )
                    }
                }

                while (isActive) {
                    delay(INTERFACE_WATCH_INTERVAL_MS)
                    val hasTrackedConnectivityNetwork = synchronized(networkLock) {
                        policy == null && observedNetwork != null
                    }
                    if (hasTrackedConnectivityNetwork) continue
                    val next = withContext(Dispatchers.IO) {
                        androidLanInterfaceFingerprint()
                    }
                    publishForCurrentWatcher(lease) {
                        val previous = observedInterfaceFingerprint
                        if (next != previous) {
                            observedInterfaceFingerprint = next
                            Log.d(
                                TAG,
                                "AP/tether interface fingerprint changed: $previous -> $next"
                            )
                            onRebindNeeded(
                                "AP/tether interface/address set changed",
                                lease::isActive
                            )
                        }
                    }
                }
            }
            val installed = synchronized(networkLock) {
                if (networkWatcherLease !== lease || !lease.isActive()) {
                    false
                } else {
                    observedInterfaceFingerprint = null
                    interfaceWatcherJob = job
                    true
                }
            }
            if (installed) {
                job.start()
                Log.d(TAG, "ensureNetworkWatcherStarted: started AP/tether interface watcher")
            } else {
                job.cancel()
            }
        }
    }

    /**
     * Tears down BOTH callbacks (primary + default) and resets observed
     * state. Invoked by the coordinator only when **both** advertising and
     * discovery intents have been cleared (its AUDIT-2026-06 #5 intent-based
     * idle check); the coordinator also cancels any pending debounced
     * rebind/retry in the same step. Both callbacks and the interface watcher
     * are started/stopped as one ownership group to keep the lifecycle
     * invariant tight. Failed unregisters remain owned and are rethrown so
     * the coordinator/kit can report incomplete cleanup and a later stop can
     * retry. The coordinator still cancels its work and attempts independent
     * multicast release; swallowing this error would conceal retained native
     * callbacks from startup repair.
     */
    fun stop() {
        var firstFailure: Exception? = null
        val retiredLease = synchronized(networkLock) { networkWatcherLease }
        // Retire callback publication before cancellation/unregistration;
        // Android may already have queued a callback on a binder thread.
        retiredLease?.deactivate()
        interfaceWatcherJob?.cancel()
        interfaceWatcherJob = null
        observedInterfaceFingerprint = null
        networkCallback?.let { cb ->
            try {
                connectivity.unregisterNetworkCallback(cb)
                networkCallback = null
            } catch (error: Exception) {
                firstFailure = error
                Log.w(TAG, "stopNetworkWatcherIfIdle: primary callback cleanup failed; retaining ownership", error)
            }
        }
        defaultNetworkCallback?.let { cb ->
            try {
                connectivity.unregisterNetworkCallback(cb)
                defaultNetworkCallback = null
            } catch (error: Exception) {
                val existing = firstFailure
                if (existing == null) firstFailure = error else existing.addSuppressed(error)
                Log.w(TAG, "stopNetworkWatcherIfIdle: default callback cleanup failed; retaining ownership", error)
            }
        }
        if (networkCallback == null && defaultNetworkCallback == null) {
            synchronized(networkLock) {
                observedNetwork = null
                observedDefaultNetwork = null
                if (networkWatcherLease === retiredLease) networkWatcherLease = null
            }
            // Discovery no longer owns a live route. A later manual-peer dial
            // must invoke the safe resolver instead of reusing this retired
            // immutable snapshot.
            networkState.clear()
            Log.d(TAG, "stopNetworkWatcherIfIdle: stopped callbacks/interface watcher and reset state")
        }
        firstFailure?.let { throw it }
    }

    /**
     * Primary WIFI/ETHERNET callback. Every callback is fenced by [lease].
     * `onLost` schedules a selector reconciliation as well as clearing the
     * observation: an already-available fallback network does not generate a
     * second `onAvailable` merely because the currently bound network died.
     */
    private fun buildPrimaryNetworkCallback(
        lease: AndroidNetworkWatcherLease
    ): ConnectivityManager.NetworkCallback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                publishForCurrentWatcher(lease) {
                    if (!isSafeAndroidLanNetwork(connectivity, network)) {
                        Log.d(TAG, "NetworkCallback.onAvailable: ignoring non-LAN network $network")
                        return@publishForCurrentWatcher
                    }
                    val previous = observedNetwork
                    observedNetwork = network
                    // registerNetworkCallback reports the currently available
                    // network once. Ignore that initial callback only when the
                    // JmDNS handle is actually bound to the same Network; a null
                    // or different selected network still requires a rebind.
                    val alreadyBound =
                        previous == null && networkState.selectedNetwork() == network
                    if (previous != network && !alreadyBound) {
                        Log.d(
                            TAG,
                            "NetworkCallback.onAvailable: rotation detected, " +
                                "prev=$previous now=$network"
                        )
                        onRebindNeeded(
                            "onAvailable rotation: $previous -> $network",
                            lease::isActive
                        )
                    } else {
                        Log.d(TAG, "NetworkCallback.onAvailable: $network (no rebind)")
                    }
                }
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                publishForCurrentWatcher(lease) {
                    if (observedNetwork == network && isSafeAndroidLanNetwork(connectivity, network)) {
                        Log.d(TAG, "NetworkCallback.onLinkPropertiesChanged: $network")
                        onRebindNeeded(
                            "LAN addresses changed on $network",
                            lease::isActive
                        )
                    }
                }
            }

            override fun onLost(network: Network) {
                publishForCurrentWatcher(lease) {
                    val loss = androidPrimaryNetworkLoss(
                        observed = observedNetwork,
                        selected = networkState.selectedNetwork(),
                        lost = network
                    )
                    observedNetwork = loss.observedAfterLoss
                    if (loss.requiresSelectorReconciliation) {
                        Log.d(TAG, "NetworkCallback.onLost: $network (reconciling selector)")
                        // A safe fallback may already have been present before
                        // the bound network disappeared, in which case Android
                        // emits no new onAvailable callback. Re-read the
                        // selector through the normal debounced transaction.
                        onRebindNeeded(
                            "primary LAN network lost: $network",
                            lease::isActive
                        )
                    } else {
                        Log.d(TAG, "NetworkCallback.onLost: $network (was not current observed)")
                    }
                }
            }
        }

    /**
     * Default-network callback (V0.4-AP). Schedules a rebind on BOTH
     * onAvailable and onLost — the hotspot-host scenario surfaces as
     * "default Wi-Fi lost, no equivalent default replaces it" and we want
     * JmDNS to re-bind regardless of whether the primary callback also
     * saw a change. Debounce + the two-target no-change check in the
     * coordinator's `rebindNow` absorb any redundant fires when both
     * callbacks see the same transition.
     */
    private fun buildDefaultNetworkCallback(
        lease: AndroidNetworkWatcherLease
    ): ConnectivityManager.NetworkCallback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                publishForCurrentWatcher(lease) {
                    val prev = observedDefaultNetwork
                    observedDefaultNetwork = network
                    if (prev != network) {
                        Log.d(TAG, "DefaultNetworkCallback.onAvailable: prev=$prev now=$network")
                        onRebindNeeded(
                            "default network changed: $prev -> $network",
                            lease::isActive
                        )
                    } else {
                        Log.d(TAG, "DefaultNetworkCallback.onAvailable: $network (no change)")
                    }
                }
            }

            override fun onLost(network: Network) {
                publishForCurrentWatcher(lease) {
                    val cleared = if (observedDefaultNetwork == network) {
                        observedDefaultNetwork = null
                        true
                    } else false
                    if (cleared) {
                        Log.d(TAG, "DefaultNetworkCallback.onLost: $network (default cleared)")
                        onRebindNeeded(
                            "default network lost: $network",
                            lease::isActive
                        )
                    } else {
                        Log.d(TAG, "DefaultNetworkCallback.onLost: $network (was not current default)")
                    }
                }
            }
        }

    /** Publish one callback only while [lease] owns the active watcher generation. */
    private fun publishForCurrentWatcher(
        lease: AndroidNetworkWatcherLease,
        block: () -> Unit
    ) {
        lease.publishIfActive {
            synchronized(networkLock) {
                if (networkWatcherLease === lease) block()
            }
        }
    }

    private companion object {
        const val TAG = "P2pKitJmDNS"
        const val INTERFACE_WATCH_INTERVAL_MS: Long = 1_000
    }
}
