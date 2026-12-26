@file:OptIn(ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.transport.lan.interop.p2pkit_nw_required_lan_interface_index
import kotlin.concurrent.Volatile
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import platform.Network.nw_browse_descriptor_create_bonjour_service
import platform.Network.nw_browse_descriptor_set_include_txt_record
import platform.Network.nw_browse_result_t
import platform.Network.nw_browser_cancel
import platform.Network.nw_browser_create
import platform.Network.nw_browser_set_browse_results_changed_handler
import platform.Network.nw_browser_set_queue
import platform.Network.nw_browser_set_state_changed_handler
import platform.Network.nw_browser_start
import platform.Network.nw_browser_state_cancelled
import platform.Network.nw_browser_state_failed
import platform.Network.nw_browser_state_ready
import platform.Network.nw_browser_state_waiting
import platform.Network.nw_browser_t
import platform.Network.nw_error_get_error_code
import platform.Network.nw_interface_type_cellular
import platform.Network.nw_parameters_create
import platform.Network.nw_parameters_get_include_peer_to_peer
import platform.Network.nw_parameters_iterate_prohibited_interface_types
import platform.Network.nw_parameters_prohibit_interface_type
import platform.Network.nw_parameters_set_include_peer_to_peer
import platform.Network.nw_parameters_t

/** Build one browser policy symmetric with listener/outbound LAN policy. */
internal fun createAppleLanBrowserParameters(): nw_parameters_t {
    val parameters = nw_parameters_create()
    nw_parameters_prohibit_interface_type(parameters, nw_interface_type_cellular)
    nw_parameters_set_include_peer_to_peer(parameters, true)
    return parameters
}

internal fun appleLanBrowserIncludesPeerToPeerForTest(parameters: nw_parameters_t): Boolean =
    nw_parameters_get_include_peer_to_peer(parameters)

internal fun appleLanBrowserProhibitsCellularForTest(parameters: nw_parameters_t): Boolean {
    var prohibitsCellular = false
    nw_parameters_iterate_prohibited_interface_types(parameters) { type ->
        if (type == nw_interface_type_cellular) prohibitsCellular = true
        true
    }
    return prohibitsCellular
}

/**
 * Owns Apple `nw_browser_t` creation, generation fencing, coordinated retirement,
 * and bounded browser-failure recovery.
 *
 * Lock ordering:
 * - `dataTransport.startMutex` -> [lock] (`discovery.lock`) -> [browserScheduleMutex]
 * - [lock] -> `cache.lock` (`announceCacheLock`) -> `endpointRegistry` / `peerEventRelay`
 * - `txtMonitor.retire(...)`, `nw_browser_cancel(...)`, and `txtMonitor.drain()` are
 *   always called outside `cache.lock`.
 */
internal class IosLanBrowserController(
    private val transportContext: TransportContext,
    private val endpointRegistry: IosEndpointRegistry,
    private val peerEventRelay: ReliablePeerEventRelay,
    private val dataTransport: IosLanDataTransport,
    private val policy: OrganizationLan?,
    private val lock: Mutex,
    private val nudgeScope: CoroutineScope,
    private val cache: IosLanAnnounceCache,
    private val txtMonitor: IosLanTxtMonitor,
    private val isDiscoveryStartedByHost: () -> Boolean,
    private val onBrowseResultChange: (
        old: nw_browse_result_t,
        new: nw_browse_result_t,
        batchComplete: Boolean,
        generation: Int
    ) -> Unit,
) {
    private class BrowserLease(
        val handle: nw_browser_t,
        val generation: Int,
        val txtQueryScope: IosLanTxtQueryScope,
        @Volatile var recoveryAttempt: Int
    )

    @Volatile
    private var browser: BrowserLease? = null

    @Volatile
    private var browserReady: Boolean = false

    /**
     * AUDIT-2026-06 (#8): incremented (under [lock]) every time a new
     * NWBrowser instance is built in [createBrowserLocked] — initial
     * `startDiscovery`, `refresh`, and the listener-rebind recreate path all
     * funnel through there. Browse-result callbacks stamp announce-cache
     * entries with this value. Volatile: written under [lock], read from
     * the browse callback queue and the announce coroutine.
     */
    @Volatile
    private var browserGeneration: Int = 0

    private val browserScheduleMutex = Mutex()

    @Volatile
    private var pendingBrowserRecoveryJob: Job? = null

    val hasBrowser: Boolean
        get() = browser != null

    val currentGeneration: Int
        get() = browserGeneration

    val effectiveReconcileGeneration: Int
        get() = if (browserReady) browserGeneration else browserGeneration + 1

    /** Called inside `announceCacheLock` at either admission or withdrawal. */
    fun isCurrentGeneration(generation: Int): Boolean =
        isDiscoveryStartedByHost() && generation == browserGeneration && browser?.generation == generation

    fun queryScopeForGeneration(generation: Int): IosLanTxtQueryScope? =
        browser?.takeIf { it.generation == generation }?.txtQueryScope

    fun beginBrowserGeneration() {
        val retiringTxt = cache.withLock {
            browserGeneration++
            // A replaced browser cannot lend a new incarnation its old opaque route or TXT state.
            cache.clearAdmittedTxtOwnersLocked()
            endpointRegistry.clear()
            txtMonitor.invalidateAllLocked()
        }
        txtMonitor.retire(retiringTxt)
    }

    /**
     * Atomically retires the active browser generation, invalidates TXT owners and
     * endpoints inside `cache.lock`, and cancels native resources outside the lock.
     * Caller holds [lock].
     */
    suspend fun retireCurrentBrowser(
        clearAnnounceCache: Boolean,
        clearRelay: Boolean,
        cancelLogMessage: String?
    ) {
        var retiringTxt = emptyList<IosLanTxtMonitor.Owner>()
        val previous = cache.withLock {
            val current = browser
            browser = null
            browserReady = false
            retiringTxt = txtMonitor.invalidateAllLocked()
            if (clearAnnounceCache) {
                cache.clearAllLocked()
            } else {
                cache.clearAdmittedTxtOwnersLocked()
            }
            endpointRegistry.clear()
            if (clearRelay) peerEventRelay.clear()
            current
        }
        txtMonitor.retire(retiringTxt)
        previous?.handle?.let { handle ->
            cancelLogMessage?.let { IosLanDebug.log("browse", it) }
            nw_browser_cancel(handle)
        }
        txtMonitor.drain()
    }

    /**
     * Browser-creation body, shared across `startDiscovery`, `refresh`,
     * `onAfterListenerRebind`, and recovery retries. Caller MUST hold [lock]
     * and MUST have checked that [browser] is null.
     */
    suspend fun createBrowserLocked(recoveryAttempt: Int) {
        // AUDIT-2026-06 (#8): every new browser instance opens a fresh
        // generation. Entries in announce cache confirmed by an older
        // generation are ghost candidates until this browser re-adds them.
        beginBrowserGeneration()
        val descriptor = nw_browse_descriptor_create_bonjour_service(
            type = transportContext.lanServiceTypeBonjour,
            domain = null
        )
        // Ordinary Bonjour supplies the eligible opaque route. A live DNS-SD query supplies
        // strictly validated, untrusted TXT claims for this current logical service incarnation.
        nw_browse_descriptor_set_include_txt_record(descriptor, false)

        val browserParams = if (policy == null) createAppleLanBrowserParameters() else {
            restrictAppleLanParameters(nw_parameters_create(), policy, dataTransport.queue)
        }
        IosLanDebug.log(
            "browse",
            "browser params: cellular=PROHIBITED, " +
                "include_peer_to_peer=${policy == null} " +
                "(AWDL discovery ${if (policy == null) "ENABLED" else "DISABLED"})"
        )

        try {
            var cellularProhibited = false
            nw_parameters_iterate_prohibited_interface_types(browserParams) { type ->
                if (type == nw_interface_type_cellular) cellularProhibited = true
                true
            }
            val peerToPeer = nw_parameters_get_include_peer_to_peer(browserParams)
            IosLanDebug.log(
                "browse",
                "native params: kind=BARE peerToPeer=$peerToPeer cellularProhibited=$cellularProhibited"
            )
        } catch (_: Throwable) {
            // Read-only diagnostics must not change browser creation.
        }
        val txtQueryScope = if (policy == null) IosLanTxtQueryScope.ordinary else {
            IosLanTxtQueryScope.organization {
                p2pkit_nw_required_lan_interface_index(browserParams, policy.interfaceName, policy.localAddress)
            }
        }
        val b = nw_browser_create(descriptor, browserParams)
            ?: error("nw_browser_create returned null")
        val lease = BrowserLease(
            handle = b,
            generation = browserGeneration,
            txtQueryScope = txtQueryScope,
            recoveryAttempt = recoveryAttempt
        )
        cache.withLock {
            browser = lease
            browserReady = false
        }

        nw_browser_set_queue(b, dataTransport.queue)
        nw_browser_set_state_changed_handler(b) browserStateHandler@ { state, error ->
            val label = when (state) {
                nw_browser_state_ready -> "ready"
                nw_browser_state_waiting -> "waiting"
                nw_browser_state_failed -> "failed"
                nw_browser_state_cancelled -> "cancelled"
                else -> "raw=$state"
            }
            val errorCode = error?.let { nw_error_get_error_code(it) }
            IosLanDebug.log(
                "browse",
                "state -> $label" + (errorCode?.let { " errCode=$it" } ?: "")
            )
            if (state == nw_browser_state_waiting || state == nw_browser_state_failed) {
                logAppleLanPackagingIssues(
                    transportContext.lanServiceTypeBonjour,
                    "browser state=$label errCode=${errorCode ?: 0}"
                )
            }
            when (state) {
                nw_browser_state_ready -> cache.withLock {
                    if (browser === lease) {
                        browserReady = true
                        lease.recoveryAttempt = 0
                    }
                }
                nw_browser_state_failed, nw_browser_state_cancelled -> {
                    // Break the native callback-retention graph for both
                    // expected and unexpected terminal transitions.
                    nw_browser_set_browse_results_changed_handler(lease.handle, null)
                    nw_browser_set_state_changed_handler(lease.handle, null)
                    if (state == nw_browser_state_failed) {
                        nw_browser_cancel(lease.handle)
                    }
                    // Identity check: this handler belongs to `b`. refresh()
                    // cancels the old browser and installs a replacement; the
                    // old instance's async cancelled callback must not clobber
                    // the field, or the replacement is orphaned (still browsing,
                    // unreachable, re-created again on the next refresh — an
                    // accumulating leak during the ~3s Reconnecting refresh
                    // cadence). Only clear state for the CURRENT browser
                    // (AUDIT-2026-06 fix).
                    var retiringTxt = emptyList<IosLanTxtMonitor.Owner>()
                    val shouldRecover = cache.withLock {
                        if (browser === lease) {
                            browserReady = false
                            browser = null
                            retiringTxt = txtMonitor.invalidateAllLocked()
                            cache.clearAdmittedTxtOwnersLocked()
                            endpointRegistry.clear()
                            true
                        } else {
                            false
                        }
                    }
                    txtMonitor.retire(retiringTxt)
                    if (shouldRecover) {
                        scheduleRecoveryFromCallback(
                            reason = "browser state=$label",
                            attempt = lease.recoveryAttempt + 1
                        )
                    }
                }
            }
            return@browserStateHandler
        }
        nw_browser_set_browse_results_changed_handler(b) browserResultsHandler@ { old, new, batchComplete ->
            val currentAtEntry = browser === lease
            try {
                IosLanDebug.log("browse", "native result: currentAtEntry=$currentAtEntry")
            } catch (_: Throwable) {
                // The original later identity guard remains authoritative.
            }
            // AUDIT-2026-06 (#15): same identity guard as the state handler
            // above — refresh()/rebind cancel this browser and install a
            // replacement, and a stale instance's queued result callbacks
            // (e.g. a result_removed for a peer the CURRENT browser still
            // sees) must not mutate the announce cache / endpoint registry
            // or emit Lost once a newer browser owns the field.
            if (browser === lease) {
                onBrowseResultChange(old, new, batchComplete, lease.generation)
            }
            return@browserResultsHandler
        }
        nw_browser_start(b)
        IosLanDebug.log("browse", "nw_browser_start invoked")
    }

    /** Caller holds [lock]. */
    fun scheduleRecoveryLocked(reason: String, attempt: Int) {
        if (!isDiscoveryStartedByHost() || browser != null) return
        if (attempt > BROWSER_RECOVERY_MAX_ATTEMPTS) {
            IosLanDebug.log(
                "browse",
                "browser recovery budget exhausted after ${attempt - 1} attempt(s): $reason"
            )
            return
        }
        nudgeScope.launch(start = CoroutineStart.UNDISPATCHED) {
            browserScheduleMutex.withLock {
                pendingBrowserRecoveryJob?.cancel()
                pendingBrowserRecoveryJob = nudgeScope.launch {
                    delay(BROWSER_RECOVERY_BASE_DELAY_MS * attempt)
                    lock.withLock {
                        if (!isDiscoveryStartedByHost() || browser != null) return@withLock
                        try {
                            createBrowserLocked(recoveryAttempt = attempt)
                            IosLanDebug.log(
                                "browse",
                                "browser recovery $attempt/$BROWSER_RECOVERY_MAX_ATTEMPTS started"
                            )
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (error: Exception) {
                            IosLanDebug.log(
                                "browse",
                                "browser recovery attempt $attempt failed (${error.message})"
                            )
                            scheduleRecoveryLocked(reason, attempt + 1)
                        }
                    }
                }
            }
        }
    }

    /** Caller holds [lock]. */
    suspend fun cancelPendingRecoveryLocked() {
        browserScheduleMutex.withLock {
            pendingBrowserRecoveryJob?.cancel()
            pendingBrowserRecoveryJob = null
        }
    }

    /** Real Network.framework failure seam used by the Apple lifecycle suite. */
    fun cancelCurrentBrowserForTest() {
        browser?.handle?.let { nw_browser_cancel(it) }
    }

    private fun scheduleRecoveryFromCallback(reason: String, attempt: Int) {
        nudgeScope.launch {
            lock.withLock {
                if (!isDiscoveryStartedByHost() || browser != null) return@withLock
                scheduleRecoveryLocked(reason, attempt)
            }
        }
    }

    private companion object {
        const val BROWSER_RECOVERY_BASE_DELAY_MS: Long = 250
        const val BROWSER_RECOVERY_MAX_ATTEMPTS: Int = 5
    }
}
