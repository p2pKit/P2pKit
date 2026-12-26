@file:OptIn(ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.DiscoveryTransport
import dev.p2pkit.core.transport.LocalPeerInfo
import dev.p2pkit.core.transport.PeerEvent
import dev.p2pkit.core.transport.TransportContext
import kotlin.concurrent.Volatile
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import platform.Foundation.NSLock
import platform.Network.nw_endpoint_t
import platform.Network.nw_listener_t
import platform.Network.nw_txt_record_t

/**
 * iOS LAN [DiscoveryTransport].
 *
 * Browsing uses `nw_browser_t` via [IosLanBrowserController]; advertising rides on
 * the listener inside [IosLanDataTransport] via [IosLanAdvertiser].
 *
 * NWBrowser owns DNS-SD TTL expiry. An admitted service remains live until a
 * matching native removal or a non-admissible re-resolution withdraws it.
 * Core therefore does not require cache-derived heartbeat events. A small
 * reconciliation loop retires entries owned by a replaced browser generation
 * that can no longer send removals.
 *
 * **Diagnostics:** every browser state change, every result-change call,
 * every TXT decode, and every filter outcome is appended to
 * [IosLanDebug.events]. The iOS sample subscribes to that non-replaying flow
 * for an in-app log; release consumers can ignore it.
 */
internal class IosLanDiscoveryTransport(
    private val transportContext: TransportContext,
    private val endpointRegistry: IosEndpointRegistry,
    private val dataTransport: IosLanDataTransport,
    txtDns: IosLanTxtDns? = null,
    private val policy: OrganizationLan? = null,
    private val role: LanRole = LanRole.Host
) : DiscoveryTransport {

    override val type: TransportKind = TransportKind.LAN

    private val peerEventRelay = ReliablePeerEventRelay { peerId ->
        IosLanDebug.log(
            "browse",
            "discovery peer capacity ($MAX_TRACKED_LAN_PEERS) reached; suppressing new peer " +
                peerId.value.take(8)
        )
    }
    override val events: Flow<PeerEvent> = peerEventRelay.events

    private val lock = Mutex()

    /**
     * V0.4-IOS-FOREGROUND-REBIND follow-up: tracks whether the host app
     * asked us to be discovering (via [startDiscovery]), independent of
     * whether the current browser instance is alive. The two diverge
     * when iOS reaps DNS-SD subscriptions during app suspension — the
     * `nw_browser_t` transitions to `failed` and the state-changed
     * handler nulls the browser, but the host's intent (we should still
     * be browsing) is unchanged. [onBeforeListenerRebind] reads this
     * flag instead of browser presence so the post-rebind hook can
     * correctly recreate a fresh browser after a sleep/wake cycle.
     */
    @Volatile
    private var discoveryStartedByHost: Boolean = false

    /**
     * V0.4-D-IOS-NUDGE: scope for the post-rebind Bonjour re-announce
     * nudge, browser recovery, and stale-generation reconciliation loop.
     * SupervisorJob so one failed task doesn't poison the scope.
     * Lives for the transport's lifetime.
     */
    private val nudgeScope: CoroutineScope =
        CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /**
     * Single shared transaction lock passed to both [cache] and [txtMonitor]
     * so browser generation, TXT owners, announce cache, endpoint registry,
     * and peer-event relay always transition in one atomic step.
     */
    private val announceCacheLock = NSLock()

    private val cache: IosLanAnnounceCache = IosLanAnnounceCache(
        lock = announceCacheLock,
        localPeerId = transportContext.localPeerId,
        endpointRegistry = endpointRegistry,
        peerEventRelay = peerEventRelay,
    )

    private val txtMonitor: IosLanTxtMonitor = IosLanTxtMonitor(
        announceCacheLock,
        txtDns ?: PlatformIosLanTxtDns(dataTransport.queue),
        { generation -> browserController.isCurrentGeneration(generation) },
        { snapshot -> admission.acceptTxtSnapshot(snapshot) },
        cache::withdrawTxtOwnerLocked
    )

    private val admission: IosLanBrowseResultAdmission = IosLanBrowseResultAdmission(
        transportContext = transportContext,
        endpointRegistry = endpointRegistry,
        peerEventRelay = peerEventRelay,
        cache = cache,
        txtMonitor = txtMonitor,
        policy = policy,
        hasInjectedTxtDns = txtDns != null,
        isCurrentGeneration = { generation -> browserController.isCurrentGeneration(generation) },
        queryScopeForGeneration = { generation -> browserController.queryScopeForGeneration(generation) },
    )

    private val advertiser: IosLanAdvertiser = IosLanAdvertiser(
        transportContext = transportContext,
        dataTransport = dataTransport,
        policy = policy,
        role = role,
        lock = lock,
        nudgeScope = nudgeScope,
    )

    private val browserController: IosLanBrowserController = IosLanBrowserController(
        transportContext = transportContext,
        endpointRegistry = endpointRegistry,
        peerEventRelay = peerEventRelay,
        dataTransport = dataTransport,
        policy = policy,
        lock = lock,
        nudgeScope = nudgeScope,
        cache = cache,
        txtMonitor = txtMonitor,
        isDiscoveryStartedByHost = { discoveryStartedByHost },
        onBrowseResultChange = admission::handleBrowseResultChange,
    )

    /** Re-announce loop for stale-generation cache pruning; runs while discovery is on. */
    @Volatile
    private var announceJob: Job? = null

    init {
        // Wire the listener-rebind hooks at factory construction time —
        // both transports are built together by `IosLanTransportFactory`,
        // so dataTransport is fully constructed and ready to accept hook
        // wiring before either transport is started.
        dataTransport.beforeListenerRebind = ::onBeforeListenerRebind
        dataTransport.afterListenerRebind = ::onAfterListenerRebind
    }

    override suspend fun startAdvertising(localPeer: LocalPeerInfo) = lock.withLock {
        advertiser.startAdvertisingLocked(localPeer)
    }

    override suspend fun stopAdvertising() = lock.withLock {
        advertiser.stopAdvertisingLocked()
    }

    override suspend fun startDiscovery() = lock.withLock {
        if (browserController.hasBrowser) return@withLock
        logAppleLanPackagingIssues(transportContext.lanServiceTypeBonjour, "startDiscovery")
        IosLanDebug.log(
            "browse",
            "startDiscovery: type=${transportContext.lanServiceTypeBonjour} " +
                "app=${transportContext.appId.value} localPid=${transportContext.localPeerId.value.take(8)}"
        )
        discoveryStartedByHost = true
        try {
            browserController.createBrowserLocked(recoveryAttempt = 0)
        } catch (cancelled: CancellationException) {
            discoveryStartedByHost = false
            throw cancelled
        } catch (error: Exception) {
            discoveryStartedByHost = false
            throw error
        }
        startAnnounceLoopLocked()
    }

    /** Caller must hold [lock]. Idempotent. */
    private fun startAnnounceLoopLocked() {
        if (announceJob?.isActive == true) return
        announceJob = nudgeScope.launch {
            while (isActive) {
                delay(STALE_RECONCILE_INTERVAL_MS)
                if (!discoveryStartedByHost) continue
                // One native lock serializes reconcile/loss side effects with
                // browse re-adds. A fresh result either wins first and is
                // retained, or follows Lost and publishes a correctly ordered
                // Found; stale prune can no longer delete a fresh endpoint.
                val effectiveGeneration = browserController.effectiveReconcileGeneration
                cache.reconcileAtomically(
                    currentGeneration = effectiveGeneration,
                    graceTicks = ANNOUNCE_STALE_GRACE_TICKS,
                    onLost = { pid ->
                        IosLanDebug.log(
                            "browse",
                            "announce loop: pruning ghost pid=${pid.take(8)} — not " +
                                "re-confirmed by browser generation $effectiveGeneration"
                        )
                        cache.emitLostByIdLocked(pid, removeCacheEntry = false)
                    }
                )
            }
        }
    }

    override suspend fun stopDiscovery() = lock.withLock {
        // Clear host intent BEFORE the browser null-check: when iOS reaps the
        // browser during suspension the field is already null, and the old
        // early-return left discoveryStartedByHost=true — the next rebind
        // silently resurrected browsing the host had stopped
        // (AUDIT-2026-06 fix).
        discoveryStartedByHost = false
        browserController.cancelPendingRecoveryLocked()
        announceJob?.cancel()
        announceJob = null
        // Retire the native generation, opaque endpoint leases, announce
        // cache, and core-visible peer state as one ownership transaction.
        // A queued result callback either commits before this block and is
        // then withdrawn, or observes the retired generation/host intent and
        // cannot resurrect a peer after stop.
        browserController.retireCurrentBrowser(
            clearAnnounceCache = true,
            clearRelay = true,
            cancelLogMessage = "stopDiscovery: cancelling browser"
        )
    }

    /**
     * V0.4-DISCOVERY-REFRESH: cancel and immediately recreate the NWBrowser
     * so a fresh Bonjour query goes out on the wire. Called by
     * SessionManager when an outgoing session enters Reconnecting — closes
     * the gap where the remote peer rebound to a new port but we haven't
     * received the unsolicited announce yet.
     *
     * Reads [discoveryStartedByHost] (not browser presence) because iOS
     * may have transiently nulled the browser between the host's intent
     * and now — we want to honour the host's intent regardless.
     *
     * No-op if the host hasn't started discovery.
     */
    override suspend fun refresh() = lock.withLock {
        if (!discoveryStartedByHost) {
            IosLanDebug.log("browse", "refresh: host not discovering — skipping")
            return@withLock
        }
        IosLanDebug.log("browse", "refresh: cancel + recreate browser to flush Bonjour cache")
        browserController.retireCurrentBrowser(
            clearAnnounceCache = false,
            clearRelay = false,
            cancelLogMessage = null
        )
        try {
            browserController.createBrowserLocked(recoveryAttempt = 0)
            IosLanDebug.log("browse", "refresh: fresh browser started")
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            IosLanDebug.log(
                "browse",
                "refresh: browser recreation failed; scheduling bounded recovery (${error.message})"
            )
            browserController.scheduleRecoveryLocked("refresh create failure", attempt = 1)
        }
    }

    // ──────────────────────────────────────────────────────────────────
    // V0.4-IOS-LISTENER-REBIND: listener-rebind hook handlers.
    //
    // These are invoked by IosLanDataTransport.rebindNow while it holds
    // its startMutex. Each handler acquires this transport's [lock]
    // independently — lock order is `data.startMutex -> discovery.lock`,
    // never the reverse (no discovery method calls into data methods
    // that acquire startMutex while holding discovery.lock).
    // ──────────────────────────────────────────────────────────────────

    private suspend fun onBeforeListenerRebind(): Unit = lock.withLock {
        // A nudge is scoped to the listener it captured. It must not issue a
        // delayed descriptor mutation after that native listener is retired.
        advertiser.cancelPendingNudgeLocked()
        browserController.retireCurrentBrowser(
            clearAnnounceCache = false,
            clearRelay = false,
            cancelLogMessage = "rebind: cancelling old browser"
        )
        IosLanDebug.log(
            "browse",
            "rebind: pre-rebind state captured " +
                "(advertising=${advertiser.isAdvertising} discoveryIntent=$discoveryStartedByHost " +
                "cachedPeer=${advertiser.cachedPeerIdPrefix})"
        )
    }

    private suspend fun onAfterListenerRebind(newListener: nw_listener_t): Unit = lock.withLock {
        advertiser.onAfterListenerRebindLocked(newListener)
        if (discoveryStartedByHost && !browserController.hasBrowser) {
            try {
                browserController.createBrowserLocked(recoveryAttempt = 0)
                IosLanDebug.log("browse", "rebind: browser recreated on new listener queue")
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                IosLanDebug.log(
                    "browse",
                    "rebind: browser recreation failed; scheduling bounded recovery (${error.message})"
                )
                browserController.scheduleRecoveryLocked("listener rebind create failure", attempt = 1)
            }
        } else {
            IosLanDebug.log(
                "browse",
                "rebind: browser restore not required by current host intent/state"
            )
        }
    }

    // ──────────────────────────────────────────────────────────────────
    // Internal test seams (preserved identically for appleTest suite)
    // ──────────────────────────────────────────────────────────────────

    internal fun reconcileAnnounceCacheAtomically(
        currentGeneration: Int,
        graceTicks: Int,
        onLost: (String) -> Unit
    ) = cache.reconcileAtomically(currentGeneration, graceTicks, onLost)

    internal fun confirmAnnounceEntryAtomically(
        pid: String,
        entry: AnnounceEntry,
        isCurrentGeneration: () -> Boolean = { true },
        onConfirmed: () -> Unit = {}
    ): Boolean = cache.confirmAtomically(pid, entry, isCurrentGeneration, onConfirmed)

    internal fun announceEntryForTest(pid: String): AnnounceEntry? = cache.entryForTest(pid)

    internal fun beginBrowserGenerationForTest() = browserController.beginBrowserGeneration()

    /** Deterministic rebind interleaving seams for Apple lifecycle tests. */
    internal suspend fun beforeListenerRebindForTest() = onBeforeListenerRebind()

    internal suspend fun afterListenerRebindForTest(newListener: nw_listener_t) =
        onAfterListenerRebind(newListener)

    internal fun txtServiceForTest(
        endpoint: nw_endpoint_t,
        generation: Int,
        previousOwner: IosLanTxtMonitor.Owner? = null
    ): IosLanTxtMonitor.Owner? = admission.txtServiceForTest(endpoint, generation, previousOwner)

    internal fun removeTxtServiceForTest(owner: IosLanTxtMonitor.Owner) = txtMonitor.replace(owner, null)

    internal fun txtSnapshotForTest(pid: String): IosLanTxtMonitor.Snapshot? = txtMonitor.snapshotForTest(pid)

    internal val txtQueryCountForTest: Int
        get() = txtMonitor.queryCountForTest

    internal val txtReservedQueryCountForTest: Int
        get() = txtMonitor.reservedQueryCountForTest

    internal val txtRetainedBytesForTest: Int
        get() = txtMonitor.retainedBytesForTest

    internal fun acceptOrganizationTxtSnapshotForTest(
        snapshot: IosLanTxtMonitor.Snapshot,
        organizationPolicy: OrganizationLan
    ) = admission.acceptOrganizationTxtSnapshotForTest(snapshot, organizationPolicy)

    internal fun emitResolvedPeer(
        endpoint: nw_endpoint_t,
        txt: nw_txt_record_t,
        isUpdate: Boolean,
        generation: Int
    ) = admission.emitResolvedPeer(endpoint, txt, isUpdate, generation)

    internal fun cancelCurrentBrowserForTest() = browserController.cancelCurrentBrowserForTest()

    internal val browserGenerationForTest: Int
        get() = browserController.currentGeneration

    internal val hasBrowserForTest: Boolean
        get() = browserController.hasBrowser

    internal val hasPendingNudgeForTest: Boolean
        get() = advertiser.hasPendingNudgeForTest

    private companion object {
        /** Cadence for retiring entries owned by a replaced browser generation. */
        const val STALE_RECONCILE_INTERVAL_MS: Long = 5_000

        /**
         * AUDIT-2026-06 (#8): consecutive announce ticks an announce-cache
         * entry may stay unconfirmed by the current browser generation
         * before the announce loop prunes it and emits [PeerEvent.Lost].
         * 2 ticks * [STALE_RECONCILE_INTERVAL_MS] ~= 10 s of grace for a
         * replacement browser to re-add a live peer — comfortably longer
         * than NWBrowser's typical sub-second result delivery, comfortably
         * shorter than retaining a native-ownership ghost indefinitely.
         */
        const val ANNOUNCE_STALE_GRACE_TICKS: Int = 2
    }
}
