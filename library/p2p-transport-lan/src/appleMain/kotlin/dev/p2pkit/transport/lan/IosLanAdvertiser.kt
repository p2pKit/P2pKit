@file:OptIn(ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.core.transport.LocalPeerInfo
import dev.p2pkit.core.transport.TransportContext
import kotlin.concurrent.Volatile
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import platform.Network.nw_advertise_descriptor_create_bonjour_service
import platform.Network.nw_advertise_descriptor_set_no_auto_rename
import platform.Network.nw_advertise_descriptor_set_txt_record_object
import platform.Network.nw_advertise_descriptor_t
import platform.Network.nw_listener_set_advertise_descriptor
import platform.Network.nw_listener_t

/**
 * Owns Apple Bonjour advertisement state, advertise descriptor construction, and
 * the post-rebind mDNS goodbye/re-announce nudge.
 *
 * Shares [lock] (`discovery.lock`) with [IosLanDiscoveryTransport] so delayed nudge
 * steps synchronize with `stopAdvertising` and listener-rebind hooks.
 */
internal class IosLanAdvertiser(
    private val transportContext: TransportContext,
    private val dataTransport: IosLanDataTransport,
    private val policy: OrganizationLan?,
    private val role: LanRole,
    private val lock: Mutex,
    private val nudgeScope: CoroutineScope,
) {
    @Volatile
    private var advertising: Boolean = false

    /**
     * V0.4-IOS-LISTENER-REBIND: the most recent [LocalPeerInfo] passed to
     * [startAdvertisingLocked], retained so [onAfterListenerRebindLocked] can
     * rebuild the advertise descriptor on the new listener. Cleared in
     * [stopAdvertisingLocked]. Bonjour identity stability across rebinds
     * depends on reusing this exact instance — the peerId / service name
     * / TXT contents are all derived from it.
     */
    @Volatile
    private var cachedLocalPeer: LocalPeerInfo? = null

    /** Most recent pending nudge job; superseded on each new rebind. */
    @Volatile
    private var pendingNudgeJob: Job? = null

    val isAdvertising: Boolean
        get() = advertising

    val cachedPeerIdPrefix: String?
        get() = cachedLocalPeer?.peerId?.value?.take(8)

    val hasPendingNudgeForTest: Boolean
        get() = pendingNudgeJob?.isActive == true

    /** Caller holds [lock]. */
    fun startAdvertisingLocked(localPeer: LocalPeerInfo) {
        check(role == LanRole.Host) { "A dial-only LAN transport cannot advertise" }
        if (advertising) return
        logAppleLanPackagingIssues(transportContext.lanServiceTypeBonjour, "startAdvertising")
        IosLanDebug.log(
            "advertise",
            "starting: peerId=${localPeer.peerId.value.take(8)} " +
                "app=${localPeer.appId.value} name=${localPeer.deviceName}"
        )
        // Listener may be null in the rebind rebuild window (or after a
        // failed rebind); check before building the descriptor because
        // organization policy reads dataTransport.tcpPort (also null while
        // unbound). Record intent — onAfterListenerRebind re-applies the
        // descriptor once a fresh listener exists.
        val l = dataTransport.listener
        if (l != null && (policy == null || dataTransport.tcpPort.value != null)) {
            val descriptor = buildAdvertiseDescriptor(localPeer)
            nw_listener_set_advertise_descriptor(l, descriptor)
        } else {
            IosLanDebug.log(
                "advertise",
                "listener/port unavailable (rebind window?) — descriptor deferred to rebind hook"
            )
        }
        advertising = true
        cachedLocalPeer = localPeer
        IosLanDebug.log("advertise", "started")
    }

    /** Caller holds [lock]. */
    suspend fun stopAdvertisingLocked() {
        cancelPendingNudgeLocked()
        if (!advertising) return
        IosLanDebug.log("advertise", "stopping")
        val l = dataTransport.listener
        if (l != null) {
            nw_listener_set_advertise_descriptor(l, null)
        }
        advertising = false
        cachedLocalPeer = null
    }

    /** Caller holds [lock], so the nudge cannot concurrently own that lock. */
    suspend fun cancelPendingNudgeLocked() {
        val pending = pendingNudgeJob
        pendingNudgeJob = null
        pending?.cancelAndJoin()
    }

    /** Caller holds [lock]. */
    fun onAfterListenerRebindLocked(newListener: nw_listener_t) {
        if (advertising) {
            val cached = cachedLocalPeer
            if (cached != null) {
                val descriptor = buildAdvertiseDescriptor(cached)
                nw_listener_set_advertise_descriptor(newListener, descriptor)
                IosLanDebug.log(
                    "advertise",
                    "rebind: re-attached descriptor on new listener " +
                        "(peerId=${cached.peerId.value.take(8)} name=${cached.deviceName})"
                )
                scheduleBonjourReannounceNudge(newListener, cached)
            } else {
                IosLanDebug.log(
                    "advertise",
                    "rebind: advertising=true but cachedLocalPeer=null — advertise NOT restored"
                )
            }
        } else {
            IosLanDebug.log("advertise", "rebind: was not advertising; nothing to re-attach")
        }
    }

    /**
     * V0.4-D-IOS-NUDGE: force Apple's mDNSResponder to emit a fresh
     * goodbye + announce sequence on the new interface.
     *
     * Background: when the listener rebinds during a Wi-Fi flap, Apple's
     * mDNSResponder may have multicast its previous announcement on a
     * dying interface (Wi-Fi just went off) so the new-port announcement
     * never reaches peers. Re-attaching the same descriptor onto the new
     * listener is often treated as a no-op by mDNSResponder because the
     * service identity (name+type) is unchanged.
     *
     * The nudge: after a small delay (so the rebind's initial registration
     * settles), explicitly null the descriptor (mDNS goodbye), wait for the
     * goodbye to multicast, then re-attach (mDNS fresh announcement). This
     * gives any peer whose cache is holding the pre-flap port a clear
     * "service-removed then service-added" sequence to act on.
     *
     * Runs on a separate scope so the rebind path returns promptly. The
     * pending job is cancelled if a fresh rebind supersedes us — only the
     * latest rebind's nudge needs to fire. Each step re-acquires [lock]
     * and re-checks state, so a `stopAdvertising` (or another rebind)
     * mid-nudge aborts cleanly without leaving the listener mis-configured.
     */
    private fun scheduleBonjourReannounceNudge(
        listener: nw_listener_t,
        peer: LocalPeerInfo
    ) {
        pendingNudgeJob?.cancel()
        pendingNudgeJob = nudgeScope.launch {
            // Let the rebind's normal announcement complete first.
            delay(NUDGE_INITIAL_DELAY_MS)
            lock.withLock {
                if (!advertising || cachedLocalPeer?.peerId != peer.peerId ||
                    dataTransport.listener !== listener
                ) {
                    IosLanDebug.log(
                        "advertise",
                        "rebind: nudge skipped — advertise state or listener changed before goodbye"
                    )
                    return@withLock
                }
                IosLanDebug.log(
                    "advertise",
                    "rebind: nudge — deregistering descriptor (mDNS goodbye)"
                )
                nw_listener_set_advertise_descriptor(listener, null)
            }
            // Wait for the goodbye to multicast before the fresh announce.
            delay(NUDGE_GAP_MS)
            lock.withLock {
                if (!advertising || cachedLocalPeer?.peerId != peer.peerId ||
                    dataTransport.listener !== listener ||
                    (policy != null && dataTransport.tcpPort.value == null)
                ) {
                    IosLanDebug.log(
                        "advertise",
                        "rebind: nudge — skipping re-register (state or listener changed mid-nudge)"
                    )
                    return@withLock
                }
                val freshDescriptor = buildAdvertiseDescriptor(peer)
                nw_listener_set_advertise_descriptor(listener, freshDescriptor)
                IosLanDebug.log(
                    "advertise",
                    "rebind: nudge — re-registered descriptor (mDNS fresh announce)"
                )
            }
        }
    }

    private fun buildAdvertiseDescriptor(localPeer: LocalPeerInfo): nw_advertise_descriptor_t {
        val descriptor = nw_advertise_descriptor_create_bonjour_service(
            name = localPeer.peerId.value,
            type = transportContext.lanServiceTypeBonjour,
            domain = null
        ) ?: error("nw_advertise_descriptor_create_bonjour_service returned null")
        nw_advertise_descriptor_set_no_auto_rename(descriptor, true)

        val properties = buildLanTxtProperties(
            peerId = localPeer.peerId,
            appId = localPeer.appId,
            deviceName = localPeer.deviceName,
            platform = localPeer.platform,
            supportedTransports = localPeer.supportedTransports,
            protocolVersion = transportContext.lanProtocolVersion,
            fingerprint = transportContext.localFingerprint,
            numericEndpoint = policy?.takeIf { transportContext.localFingerprint != null }?.let {
                LanEndpoint(it.localAddress, checkNotNull(dataTransport.tcpPort.value))
            },
        )
        val txt = IosBonjour.mapToTxtRecord(
            properties
        )
        nw_advertise_descriptor_set_txt_record_object(descriptor, txt)
        return descriptor
    }

    private companion object {
        /**
         * V0.4-D-IOS-NUDGE: wait this long after a listener rebind before
         * deregistering the Bonjour descriptor. Gives mDNSResponder time
         * to finish the rebind's initial announcement.
         */
        const val NUDGE_INITIAL_DELAY_MS: Long = 150

        /**
         * V0.4-D-IOS-NUDGE: gap between mDNS goodbye (descriptor=null) and
         * fresh announce (descriptor re-set). Lets the goodbye packet
         * multicast before the re-announce overwrites the responder's
         * internal state.
         */
        const val NUDGE_GAP_MS: Long = 100
    }
}
