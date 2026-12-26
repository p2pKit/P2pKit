package dev.p2pkit.transport.lan

import dev.p2pkit.core.PeerId
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.DiscoveryTransport
import dev.p2pkit.core.transport.LocalPeerInfo
import dev.p2pkit.core.transport.PeerEvent
import dev.p2pkit.transport.lan.internal.jmdns.JmDNS
import dev.p2pkit.transport.lan.internal.jmdns.ServiceEvent
import dev.p2pkit.transport.lan.internal.jmdns.ServiceInfo
import dev.p2pkit.transport.lan.internal.jmdns.ServiceListener
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.concurrent.atomic.AtomicLong

/** One callback generation installed in JmDNS by the lifecycle coordinator. */
internal class JvmListenerLease(
    private val maxStagedInstances: Int = MAX_TRACKED_LAN_PEERS,
    private val onStagingOverflow: () -> Unit = {}
) {
    internal val generation: Long = nextJvmListenerGeneration.incrementAndGet()

    private val gate = Any()

    private enum class State { STAGED, ACTIVE, INACTIVE }

    @Volatile
    private var state: State = State.STAGED

    private val stagedCallbacks = linkedMapOf<String, () -> Unit>()
    private var stagingOverflowed: Boolean = false

    init {
        require(maxStagedInstances > 0) { "maxStagedInstances must be > 0" }
    }

    lateinit var listener: ServiceListener

    /** Lock-free so a callback never nests two listener-generation locks. */
    fun isActive(): Boolean = state != State.INACTIVE

    fun activate() = synchronized(gate) {
        if (state != State.STAGED) return@synchronized
        val callbacks = stagedCallbacks.values.toList()
        stagedCallbacks.clear()
        val overflowed = stagingOverflowed
        stagingOverflowed = false
        state = State.ACTIVE
        if (overflowed) onStagingOverflow()
        callbacks.forEach { it() }
    }

    fun deactivate() = synchronized(gate) {
        state = State.INACTIVE
        stagedCallbacks.clear()
        stagingOverflowed = false
    }

    fun publishIfActive(instanceName: String, block: () -> Unit) = synchronized(gate) {
        when (state) {
            State.STAGED -> {
                // One latest transition per instance is sufficient because
                // the relay models current state, not callback history.
                // On distinct-key overflow, activation first clears all old
                // admissions so an evicted invalid/removal transition cannot
                // leave stale state behind.
                stagedCallbacks.remove(instanceName)
                if (stagedCallbacks.size >= maxStagedInstances) {
                    stagedCallbacks.remove(stagedCallbacks.keys.first())
                    stagingOverflowed = true
                }
                stagedCallbacks[instanceName] = block
            }
            State.ACTIVE -> block()
            State.INACTIVE -> Unit
        }
    }

    internal fun stagedCountForTest(): Int = synchronized(gate) { stagedCallbacks.size }
}

private val nextJvmListenerGeneration = AtomicLong(0L)

/**
 * Thread-safe ownership for service instances admitted after complete TXT
 * validation. JmDNS removal callbacks commonly omit TXT data, so the exact
 * peer identity must come from this registry rather than the removal record.
 */
internal class JvmServiceAdmissions {
    private sealed interface Entry

    private data class Admission(
        val peerId: PeerId,
        val owner: JvmListenerLease,
        val blockedPredecessors: Set<JvmListenerLease>
    ) : Entry

    /**
     * Prevents an overlapping older listener from restoring an admission
     * after a newer listener has invalidated it during add-first rotation.
     */
    private data class Invalidated(
        val owner: JvmListenerLease,
        val blockedPredecessors: Set<JvmListenerLease>
    ) : Entry

    private val gate = Any()
    private val entries = mutableMapOf<String, Entry>()

    /** Retain only a bounded number of unauthenticated DNS-SD identities. */
    fun admit(instanceName: String, peerId: PeerId, owner: JvmListenerLease): Boolean =
        admitAndPublish(instanceName, peerId, owner) { true }

    /** Keep registry ownership and relay publication one ordered transition. */
    fun admitAndPublish(
        instanceName: String,
        peerId: PeerId,
        owner: JvmListenerLease,
        publish: () -> Boolean
    ): Boolean = synchronized(gate) {
        val existing = entries[instanceName]
        val knownOwners = existing.knownOwners()
        if (knownOwners.any { it !== owner && it.isActive() && it.generation > owner.generation }) {
            return@synchronized false
        }
        val liveCount = entries.values.count { it is Admission }
        if (existing !is Admission && liveCount >= MAX_TRACKED_LAN_PEERS) return@synchronized false
        val admission = Admission(
            peerId = peerId,
            owner = owner,
            blockedPredecessors = knownOwners
                .filterTo(linkedSetOf()) {
                    it !== owner && it.isActive() && it.generation < owner.generation
                }
        )
        entries[instanceName] = admission
        if (publish()) {
            true
        } else {
            if (entries[instanceName] === admission) entries.remove(instanceName)
            false
        }
    }

    fun remove(instanceName: String, callbackOwner: JvmListenerLease): PeerId? =
        removeAndPublish(instanceName, callbackOwner) {}

    /** Keep registry withdrawal and relay removal one ordered transition. */
    fun removeAndPublish(
        instanceName: String,
        callbackOwner: JvmListenerLease,
        publish: (PeerId) -> Unit
    ): PeerId? = synchronized(gate) {
        val admission = entries[instanceName] as? Admission ?: return null
        // Add-first listener rotation briefly leaves both generations active.
        // A newer callback may supersede the old owner immediately, while an
        // older callback may never mutate state owned by the newer listener.
        val knownOwners = admission.knownOwners()
        if (knownOwners.any {
                it !== callbackOwner && it.isActive() && it.generation > callbackOwner.generation
            }
        ) {
            return null
        }
        val activePredecessors = knownOwners.filterTo(linkedSetOf()) {
            it !== callbackOwner && it.isActive() && it.generation < callbackOwner.generation
        }
        if (activePredecessors.isNotEmpty()) {
            entries[instanceName] = Invalidated(callbackOwner, activePredecessors)
        } else {
            entries.remove(instanceName)
        }
        publish(admission.peerId)
        admission.peerId
    }

    /** Drop overlap-only tombstones once either involved listener retires. */
    fun listenerDeactivated(owner: JvmListenerLease) = synchronized(gate) {
        entries.replaceAll { _, entry ->
            when (entry) {
                is Admission -> entry.copy(
                    blockedPredecessors = entry.blockedPredecessors.filterNotTo(linkedSetOf()) { it === owner }
                )
                is Invalidated -> entry.copy(
                    blockedPredecessors = entry.blockedPredecessors.filterNotTo(linkedSetOf()) { it === owner }
                )
            }
        }
        entries.entries.removeAll { (_, entry) ->
            entry is Invalidated &&
                (entry.owner === owner || entry.blockedPredecessors.isEmpty())
        }
    }

    fun drain(): Set<PeerId> = synchronized(gate) {
        val peers = entries.values.mapNotNullTo(mutableSetOf()) { (it as? Admission)?.peerId }
        entries.clear()
        return peers
    }

    internal fun sizeForTest(): Int = synchronized(gate) { entries.values.count { it is Admission } }

    private fun Entry?.knownOwners(): Set<JvmListenerLease> = when (this) {
        null -> emptySet()
        is Admission -> blockedPredecessors + owner
        is Invalidated -> blockedPredecessors + owner
    }
}

/** One process-local advertisement accepted by the internal test backend seam. */
internal data class JvmTestDiscoveryAdvertisement(
    val instanceName: String,
    val info: ServiceInfo,
    val candidates: List<InetAddress> = listOf(InetAddress.getLoopbackAddress())
)

/**
 * Internal constructor seam for deterministic JVM integration tests. The
 * implementation lives in `jvmTest`, so production artifacts contain no
 * process-local discovery bus and expose no switch that can activate one.
 */
internal interface JvmTestDiscoveryBackend {
    /** Callback-only fixtures may supply a snapshot without enumerating host interfaces. */
    fun localInterfaceAddresses(): List<LanInterfaceAddress>
    fun advertise(advertisement: JvmTestDiscoveryAdvertisement)
    fun withdraw(instanceName: String)
    fun subscribe(
        localPeerId: PeerId,
        resolved: (JvmTestDiscoveryAdvertisement) -> Unit,
        removed: (String) -> Unit
    )
    fun unsubscribe(localPeerId: PeerId)
    fun refresh(localPeerId: PeerId)
}

/**
 * [DiscoveryTransport] backed by JmDNS for service registration and browsing.
 *
 * Lifecycle:
 *   - [startAdvertising] registers the security-profile-specific LAN service
 *     namespace (`_p2pkit._tcp.local.` for explicit legacy or
 *     `_p2pkit2._tcp.local.` for secure v2) with TXT records that carry our
 *     [LanServiceRegistration].
 *   - [startDiscovery] browses for that same profile-specific service type. When peers are
 *     resolved we filter by `appId`, skip ourselves, and emit
 *     [PeerEvent.Found] / [PeerEvent.Lost].
 *   - [stopAdvertising] / [stopDiscovery] revert each side independently.
 *   - The underlying [JmDNS] handle is shared between advertise and discover
 *     and lazily created on first use; closed when both sides have stopped.
 */
internal class JvmLanDiscoveryTransport(
    private val registration: LanServiceRegistration,
    private val testDiscoveryBackend: JvmTestDiscoveryBackend? = null,
    private val policy: OrganizationLan? = null,
    private val role: LanRole = LanRole.Host
) : DiscoveryTransport {

    private val allowTestLoopbackCandidates: Boolean = testDiscoveryBackend != null

    override val type: TransportKind = TransportKind.LAN

    private val peerEventRelay = ReliablePeerEventRelay { peerId ->
        JvmLanDiag.log(
            "browse",
            "discovery peer capacity ($MAX_TRACKED_LAN_PEERS) reached; suppressing new peer " +
                "${peerId.value.take(8)}"
        )
    }
    override val events: Flow<PeerEvent> = peerEventRelay.events

    /** Shared lifecycle scope used by the platform-neutral coordinator. */
    private val lifecycleScope: CoroutineScope =
        CoroutineScope(SupervisorJob() + Dispatchers.Default)

    private val handleCreator = BoundedBlockingHandleCreator<JmDNS>(
        timeoutMillis = JMDNS_CREATE_TIMEOUT_MS,
        threadName = "p2pkit-jmdns-create-${registration.localPeerId.value.take(8)}",
        closeOrphan = JmDNS::close,
        onCleanupFailure = { error ->
            JvmLanDiag.log(
                "bind",
                "late JmDNS handle cleanup failed; further creation is blocked " +
                    "(${error::class.simpleName}: ${error.message})"
            )
        }
    )

    private val coordinator = JmdnsLifecycleCoordinator<JvmLanBindTarget, JmDNS>(
        ops = buildLifecycleOps(),
        rebindScope = lifecycleScope,
        ioContext = Dispatchers.IO,
        onHandleRetiring = {
            serviceAdmissions.drain()
            peerEventRelay.clear()
        }
    )

    /**
     * Lazy to avoid touching [coordinator] while its operations object is
     * being constructed. Each callback carries its watcher-generation
     * admission predicate into the coordinator's scheduling lock.
     */
    private val networkWatcher: JvmLanNetworkWatcher by lazy {
        JvmLanNetworkWatcher(
            scope = lifecycleScope,
            pollIntervalMillis = NETWORK_WATCH_INTERVAL_MS,
            snapshotContext = Dispatchers.IO,
            currentTarget = ::currentBindTarget,
            targetChanged = { previous, next, admit ->
                coordinator.scheduleRebind(
                    reason = "JVM LAN bind target changed: $previous -> $next",
                    admit = admit
                )
            }
        )
    }

    /** Service-instance ownership admitted only after full record validation. */
    private val serviceAdmissions = JvmServiceAdmissions()

    @Volatile
    private var boundTarget: JvmLanBindTarget? = null

    private val testLifecycleLock = Any()
    private var testAdvertising: Boolean = false
    private var testListenerLease: JvmListenerLease? = null

    override suspend fun startAdvertising(localPeer: LocalPeerInfo) {
        check(role == LanRole.Host) { "A dial-only LAN transport cannot advertise" }
        val backend = testDiscoveryBackend
        if (backend == null) {
            coordinator.startAdvertising(localPeer)
            return
        }
        val info = buildJmdnsServiceInfo(registration, localPeer)
        val shouldAdvertise = synchronized(testLifecycleLock) {
            if (testAdvertising) false else {
                testAdvertising = true
                true
            }
        }
        if (shouldAdvertise) {
            try {
                backend.advertise(
                    JvmTestDiscoveryAdvertisement(
                        instanceName = registration.localPeerId.value,
                        info = info
                    )
                )
            } catch (error: Throwable) {
                synchronized(testLifecycleLock) { testAdvertising = false }
                throw error
            }
        }
    }

    override suspend fun stopAdvertising() {
        val backend = testDiscoveryBackend
        if (backend == null) {
            coordinator.stopAdvertising()
            return
        }
        val shouldWithdraw = synchronized(testLifecycleLock) {
            val wasAdvertising = testAdvertising
            testAdvertising = false
            wasAdvertising
        }
        if (shouldWithdraw) {
            backend.withdraw(registration.localPeerId.value)
        }
    }

    override suspend fun startDiscovery() {
        val backend = testDiscoveryBackend
        if (backend == null) {
            coordinator.startDiscovery()
            return
        }
        val lease = synchronized(testLifecycleLock) {
            if (testListenerLease != null) null else createListenerLease().also {
                testListenerLease = it
            }
        } ?: return
        try {
            backend.subscribe(
                localPeerId = registration.localPeerId,
                resolved = { advertisement ->
                    processResolvedService(
                        instanceName = advertisement.instanceName,
                        info = advertisement.info,
                        candidates = advertisement.candidates,
                        lease = lease
                    )
                },
                removed = { instanceName -> processRemovedService(instanceName, lease) }
            )
            lease.activate()
        } catch (error: Throwable) {
            lease.deactivate()
            synchronized(testLifecycleLock) {
                if (testListenerLease === lease) testListenerLease = null
            }
            throw error
        }
    }

    override suspend fun stopDiscovery() {
        val backend = testDiscoveryBackend
        try {
            if (backend == null) {
                coordinator.stopDiscovery()
            } else {
                val lease = synchronized(testLifecycleLock) {
                    testListenerLease.also { testListenerLease = null }
                }
                if (lease != null) {
                    lease.deactivate()
                    backend.unsubscribe(registration.localPeerId)
                }
            }
        } finally {
            serviceAdmissions.drain()
            peerEventRelay.clear()
        }
    }

    private fun buildListenerLease(handle: JmDNS): JvmListenerLease {
        val lease = createListenerLease()
        lease.listener = buildServiceListener(handle, lease)
        return lease
    }

    private fun createListenerLease(): JvmListenerLease = JvmListenerLease(
        onStagingOverflow = {
            JvmLanDiag.log(
                "browse",
                "listener activation replay exceeded $MAX_TRACKED_LAN_PEERS instances; " +
                    "clearing prior discovery state before applying the bounded latest set"
            )
            serviceAdmissions.drain()
            peerEventRelay.clear()
        }
    )

    private fun buildServiceListener(
        handle: JmDNS,
        lease: JvmListenerLease
    ): ServiceListener = object : ServiceListener {
            override fun serviceAdded(event: ServiceEvent) {
                if (JvmLanDiag.enabled) {
                    JvmLanDiag.log(
                        "browse",
                        "serviceAdded callback: instance=${sanitizeLanDiagnostic(event.name)} " +
                            "leaseActive=${lease.isActive()}"
                    )
                }
                if (!lease.isActive()) return
                // Trigger non-blocking asynchronous resolution; we react in serviceResolved.
                runCatching { handle.requestServiceInfoAsync(event.type, event.name, true, false) }
            }

            override fun serviceRemoved(event: ServiceEvent) {
                if (JvmLanDiag.enabled) {
                    val eventInfo = runCatching { event.info }.getOrNull()
                    val hasPeerId = runCatching {
                        validDiscoveryPeerIdOrNull(
                            eventInfo?.let { decodeLanTxtRecord(it.textBytes) }?.get(LanConstants.TXT_PEER_ID)
                        ) != null
                    }.getOrDefault(false)
                    JvmLanDiag.log(
                        "browse",
                        "serviceRemoved callback: instance=${sanitizeLanDiagnostic(event.name)} " +
                            "leaseActive=${lease.isActive()} hasInfo=${eventInfo != null} " +
                            "hasPeerId=$hasPeerId"
                    )
                }
                processRemovedService(event.name, lease)
            }

            override fun serviceResolved(event: ServiceEvent) {
                if (JvmLanDiag.enabled) {
                    JvmLanDiag.log(
                        "browse",
                        "serviceResolved callback: instance=${sanitizeLanDiagnostic(event.name)} " +
                            "leaseActive=${lease.isActive()} hasInfo=${event.info != null}"
                    )
                }
                val info = event.info
                val rawCandidates = info?.inetAddresses?.toList().orEmpty()
                val scopedCandidates = scopeWireLinkLocalCandidates(
                    rawCandidates,
                    runCatching { handle.boundNetworkInterface }.getOrNull()
                )
                processResolvedService(
                    event.name,
                    info,
                    scopedCandidates,
                    lease
                )
            }
    }

    private fun processRemovedService(instanceName: String, lease: JvmListenerLease) {
        lease.publishIfActive(instanceName) {
            serviceAdmissions.removeAndPublish(instanceName, lease) { peerId ->
                JvmLanDiag.log(
                    "browse",
                    "serviceRemoved instance=$instanceName " +
                        "pid=${peerId.value.take(8)} — withdrawing peer state"
                )
                peerEventRelay.remove(peerId)
            }
        }
    }

    private fun processResolvedService(
        instanceName: String,
        info: ServiceInfo?,
        candidates: List<InetAddress>,
        lease: JvmListenerLease
    ) {
        lease.publishIfActive(instanceName) {
            val resolvedInfo = info
            if (resolvedInfo == null) {
                withdrawInvalidResolution(instanceName, lease, "missing service info")
                return@publishIfActive
            }
            val record = validateJmdnsDiscoveryRecord(resolvedInfo, registration)
            if (record == null) {
                withdrawInvalidResolution(instanceName, lease, "invalid TXT metadata")
                return@publishIfActive
            }
            if (instanceName != record.peerId.value || resolvedInfo.name != record.peerId.value) {
                withdrawInvalidResolution(instanceName, lease, "service/TXT identity mismatch")
                return@publishIfActive
            }
            // Issue #2: log every advertised address and the ordered, bounded
            // candidates retained for fallback. A peer that only advertises
            // non-routable addresses shows up here as "no routable host".
            val hosts = if (policy != null) {
                candidates.mapNotNull { it.hostAddress }.filter(policy::allows)
                    .distinct().take(LanConstants.MAX_DIAL_CANDIDATES)
            } else selectDiscoveryHosts(
                candidates = candidates,
                localAddresses = testDiscoveryBackend?.localInterfaceAddresses()
                    ?: boundTarget?.localAddresses
                    ?: localJvmLanInterfaceAddresses(),
                allowTestLoopback = allowTestLoopbackCandidates
            )
            if (hosts.isEmpty()) {
                withdrawInvalidResolution(instanceName, lease, "no routable host")
                return@publishIfActive
            }
            val port = resolvedInfo.port
            if (port !in 1..65_535) {
                withdrawInvalidResolution(instanceName, lease, "invalid port")
                return@publishIfActive
            }
            val internalPeer = record.toInternalPeer(lanTransportHints(hosts, port))
            if (!serviceAdmissions.admitAndPublish(instanceName, record.peerId, lease) {
                    peerEventRelay.upsert(internalPeer)
                }
            ) {
                return@publishIfActive
            }
            JvmLanDiag.log(
                "browse",
                "serviceResolved pid=${record.peerId.value.take(8)} " +
                    "name=${record.deviceName} plat=${record.platform} " +
                    "candidates=[${candidates.joinToString(",") { it.hostAddress }}] " +
                    "ordered=${hosts.joinToString(",") { "$it:$port" }} — publishing peer state"
            )
        }
    }

    /** Called only while [lease]'s publication gate is held. */
    private fun withdrawInvalidResolution(
        instanceName: String,
        lease: JvmListenerLease,
        reason: String
    ) {
        serviceAdmissions.removeAndPublish(instanceName, lease) { peerId ->
            JvmLanDiag.log(
                "browse",
                "serviceResolved instance=${sanitizeLanDiagnostic(instanceName)} became invalid " +
                    "($reason); withdrawing pid=${peerId.value.take(8)}"
            )
            peerEventRelay.remove(peerId)
        }
    }

    /**
     * V0.5-FORCED-REFRESH, JVM port (AUDIT-2026-06 fix). SessionManager
     * refires refresh() ~every 3 s for the entire Reconnecting window. The
     * Android transport rotates its service listener and force re-queries
     * every cached peer so stale SRV records (a peer whose listener port
     * rotated) re-resolve mid-reconnect; the JVM transport inherited the
     * interface's default no-op, leaving that documented recovery mechanism
     * inert on desktop. Mirrors AndroidLanDiscoveryTransport.refresh().
     * `list(type, timeout)` uses a short timeout: with the default 6 s
     * timeout JmDNS can block while it waits for service infos, and this
     * runs under the coordinator lifecycle lock.
     *
     * AUDIT-2026-06 (#7): the fresh listener is attached BEFORE the old one
     * is removed, and CancellationException is never swallowed. The previous
     * remove-then-`runCatching { add }` shape caught cancellations (and
     * genuine add failures) after the old listener was already gone, leaving
     * `listener = null` while `discovering` stayed true — at which point
     * refresh() (null-listener early-return) and startDiscovery()
     * (`discovering` guard) both became permanent no-ops and discovery was
     * dead until a full stopDiscovery/startDiscovery cycle. With add-first
     * ordering every failure path leaves at least one listener registered.
     */
    override suspend fun refresh(): Unit = if (testDiscoveryBackend != null) {
        testDiscoveryBackend.refresh(registration.localPeerId)
    } else coordinator.refreshDiscovery { handle ->
        val cached = withContext(Dispatchers.IO) {
            runCatching { handle.list(registration.serviceTypeJmdns, JMDNS_LIST_SNAPSHOT_TIMEOUT_MS) }
                .getOrDefault(emptyArray())
        }
        cached.forEach { info ->
            val pid = validDiscoveryPeerIdOrNull(
                decodeLanTxtRecord(info.textBytes)?.get(LanConstants.TXT_PEER_ID)
            ) ?: info.name
            if (pid == registration.localPeerId.value) return@forEach
            withContext(Dispatchers.IO) {
                runCatching { handle.requestServiceInfoAsync(info.type, info.name, true, true) }
            }
        }
    }

    private fun buildLifecycleOps(): JmdnsLifecycleOps<JvmLanBindTarget, JmDNS> =
        object : JmdnsLifecycleOps<JvmLanBindTarget, JmDNS> {
            override fun createHandleBlocking(
                target: JvmLanBindTarget?,
                forRebind: Boolean
            ): JmdnsHandleBinding<JvmLanBindTarget, JmDNS> {
                val selected = (if (policy != null) {
                    val selection = organizationJvmSelection(policy)
                    selection.target ?: throw IOException(
                        "Organization LAN discovery unavailable (${selection.failureCode})"
                    )
                } else target ?: currentBindTarget())
                    ?: throw IOException(
                        "No up multicast-capable LAN address is available for JmDNS"
                    )
                JvmLanDiag.log(
                    "bind",
                    (if (forRebind) "rebindNow: rebinding onto " else "ensureJmdns: binding onto ") +
                        selected
                )
                if (JvmLanDiag.enabled) {
                    val nicLines = JvmLanDiag.describeInterfaceLines()
                    if (nicLines.isEmpty()) {
                        JvmLanDiag.log("nic", "local interfaces: (no interfaces enumerated)")
                    } else {
                        nicLines.forEach { nic ->
                            JvmLanDiag.log("nic", "local interface: $nic")
                        }
                    }
                }
                val fresh = handleCreator.create {
                    // Supplying the numeric address as JmDNS's name prevents
                    // its constructor from performing reverse-DNS hostname
                    // lookup on the startup path.
                    JmDNS.create(selected.address, selected.address.hostAddress)
                }
                boundTarget = selected
                runCatching {
                    JvmLanDiag.log(
                        "bind",
                        "JmDNS created: boundInterface=${fresh.inetAddress?.hostAddress} " +
                            "name=${fresh.getName()}"
                    )
                }
                return JmdnsHandleBinding(selected, fresh)
            }

            override fun closeHandleBlocking(handle: JmDNS) {
                try {
                    handle.close()
                } finally {
                    boundTarget = null
                }
            }

            override fun createServiceToken(localPeer: LocalPeerInfo): Any =
                buildJmdnsServiceInfo(registration, localPeer)

            override fun registerServiceBlocking(handle: JmDNS, token: Any) {
                val info = token as ServiceInfo
                handle.registerService(info)
                runCatching {
                    JvmLanDiag.log(
                        "advertise",
                        "registered pid=${registration.localPeerId.value.take(8)} " +
                            "port=${info.port} " +
                            "publishedAddrs=[${info.inetAddresses.joinToString(",") { it.hostAddress }}]"
                    )
                }
            }

            override fun unregisterServiceBlocking(handle: JmDNS, token: Any) {
                handle.unregisterService(token as ServiceInfo)
            }

            override fun createListenerToken(handle: JmDNS): Any =
                buildListenerLease(handle)

            override fun addListenerBlocking(handle: JmDNS, token: Any) {
                handle.addServiceListener(
                    registration.serviceTypeJmdns,
                    (token as JvmListenerLease).listener
                )
            }

            override fun activateListenerBlocking(token: Any) {
                (token as JvmListenerLease).activate()
            }

            override fun deactivateListenerToken(token: Any) {
                val lease = token as JvmListenerLease
                lease.deactivate()
                serviceAdmissions.listenerDeactivated(lease)
            }

            override fun removeListenerBlocking(handle: JmDNS, token: Any) {
                handle.removeServiceListener(
                    registration.serviceTypeJmdns,
                    (token as JvmListenerLease).listener
                )
            }

            override fun currentNetwork(): JvmLanBindTarget? = currentBindTarget()
            override fun observedNetwork(): JvmLanBindTarget? = networkWatcher.observedTarget()
            override fun observedDefaultNetwork(): String? = null
            override fun isWatcherActive(): Boolean = networkWatcher.isActive()
            override fun acquireMulticastLock() = Unit
            override fun releaseMulticastLock() = Unit
            override fun startNetworkWatcher(boundNetwork: JvmLanBindTarget?) =
                networkWatcher.start(boundNetwork)

            override fun stopNetworkWatcher() = networkWatcher.stop()

            override fun logDebug(message: String) {
                JvmLanDiag.log("lifecycle", message)
            }

            override fun logWarn(message: String, error: Throwable?) {
                JvmLanDiag.log(
                    "lifecycle",
                    message + (error?.let { " (${it::class.simpleName}: ${it.message})" } ?: "")
                )
            }
        }

    private fun currentBindTarget(): JvmLanBindTarget? =
        if (policy == null) currentJvmLanBindTarget() else organizationJvmTarget(policy)

}

/**
 * Select an ordered, bounded list of safe dial candidates from `candidates`.
 * The caller publishes the complete list as routing hints so the data
 * transport can fall back when the first address is stale. The compatibility
 * [selectRoutableHost] helper below returns only the first candidate for older
 * tests/callers.
 *
 * Ordering is deterministic: IPv4 before IPv6, then original resolver order;
 * duplicates are removed and the result is capped at
 * [LanConstants.MAX_DIAL_CANDIDATES]. IPv4 link-local (169.254/16) is
 * accepted for direct-cable/auto-config segments. An [Inet6Address] whose
 * `scopeId` is non-zero is retained with its `%scope` suffix. Loopback,
 * wildcard, and unscoped IPv6 link-local addresses are rejected.
 *
 * When `localAddresses` contains valid interface prefixes, only same-subnet
 * candidates are admitted. If no usable prefix is available, the selector
 * retains the general routability filter for constrained environments. No
 * identity checks or network I/O occur here; peerId/appId validation happens
 * upstream and connection retry belongs to the data transport. The
 * implementation is duplicated in `AndroidLanDiscoveryTransport` because
 * the source sets cannot share JVM-only `InetAddress` code; keep both copies
 * in sync. `HostSelectorTest` pins the JVM contract for both implementations.
 */
internal data class LanInterfaceAddress(
    val address: InetAddress,
    val prefixLength: Int
)

internal const val TEST_JMDNS_BIND_PROPERTY: String = "dev.p2pkit.test.jmdnsBindAddress"

/**
 * Apply production routing policy, with a constructor-injected loopback path
 * for same-host integration tests. The injection interface and implementation
 * are internal/test-only; production callers always reject loopback discovery
 * candidates.
 */
internal fun selectDiscoveryHosts(
    candidates: List<InetAddress>,
    localAddresses: List<LanInterfaceAddress> = emptyList(),
    allowTestLoopback: Boolean = false
): List<String> {
    val routable = selectRoutableHosts(candidates, localAddresses)
    if (!allowTestLoopback) return routable
    return (routable + candidates.asSequence()
        .filter { it.isLoopbackAddress }
        .map { it.hostAddress }
        .toList())
        .distinct()
        .take(LanConstants.MAX_DIAL_CANDIDATES)
}

/**
 * Return every safe candidate in deterministic dial order. When local
 * interface prefixes are known, only same-subnet addresses are admitted;
 * this prevents a same-link mDNS record from turning discovery into an
 * arbitrary routed-address dial. With no interface information the legacy
 * routability filter remains available for constrained JVM environments.
 */
internal fun selectRoutableHosts(
    candidates: List<InetAddress>,
    localAddresses: List<LanInterfaceAddress> = emptyList()
): List<String> {
    val routable = candidates.withIndex().filter { (_, address) ->
        when (address) {
            is Inet4Address -> !address.isLoopbackAddress && !address.isAnyLocalAddress
            is Inet6Address -> !address.isLoopbackAddress &&
                !address.isAnyLocalAddress &&
                (!address.isLinkLocalAddress || address.scopeId != 0)
            else -> false
        }
    }
    val knownLocalAddresses = localAddresses.filter { local ->
        local.prefixLength in 1..(local.address.address.size * 8)
    }
    val admitted = if (knownLocalAddresses.isEmpty()) {
        routable
    } else {
        routable.filter { (_, candidate) ->
            knownLocalAddresses.any { local -> sameSubnet(candidate, local) }
        }
    }
    return admitted
        .sortedWith(compareBy<IndexedValue<InetAddress>>(
            { lanCandidatePreferenceRank(it.value) },
            { it.index }
        ))
        .mapNotNull { it.value.hostAddress }
        .distinct()
        .take(LanConstants.MAX_DIAL_CANDIDATES)
}

internal fun scopeWireLinkLocalCandidates(
    candidates: List<InetAddress>,
    boundInterface: NetworkInterface?
): List<InetAddress> {
    if (boundInterface == null) return candidates
    val scopeIndex = boundInterface.index
    return candidates.map { candidate ->
        if (candidate is Inet6Address && candidate.isLinkLocalAddress && candidate.scopeId == 0) {
            runCatching { Inet6Address.getByAddress(null, candidate.address, boundInterface) }
                .recoverCatching {
                    if (scopeIndex > 0) {
                        Inet6Address.getByAddress(null, candidate.address, scopeIndex)
                    } else {
                        candidate
                    }
                }
                .getOrDefault(candidate)
        } else {
            candidate
        }
    }
}

private fun lanCandidatePreferenceRank(address: InetAddress): Int = when (address) {
    is Inet4Address -> when {
        address.isSiteLocalAddress -> 0
        !address.isLinkLocalAddress -> 1
        else -> 2
    }
    is Inet6Address -> if (!address.isLinkLocalAddress) 3 else 4
    else -> 5
}

internal fun selectRoutableHost(candidates: List<InetAddress>): String? =
    selectRoutableHosts(candidates).firstOrNull()

private fun sameSubnet(candidate: InetAddress, local: LanInterfaceAddress): Boolean {
    val candidateBytes = candidate.address
    val localBytes = local.address.address
    if (candidateBytes.size != localBytes.size) return false
    val bitCount = candidateBytes.size * 8
    if (local.prefixLength !in 1..bitCount) return false
    if (candidate is Inet6Address && candidate.isLinkLocalAddress) {
        val local6 = local.address as? Inet6Address ?: return false
        if (!local6.isLinkLocalAddress || candidate.scopeId != local6.scopeId) return false
    }
    var remaining = local.prefixLength
    for (index in candidateBytes.indices) {
        if (remaining <= 0) return true
        val bits = minOf(8, remaining)
        val mask = (0xFF shl (8 - bits)) and 0xFF
        if ((candidateBytes[index].toInt() and mask) != (localBytes[index].toInt() and mask)) {
            return false
        }
        remaining -= bits
    }
    return true
}

/**
 * Short snapshot timeout for JmDNS.list() during refresh: the default
 * overload waits up to 6 s for service infos, which would stall the
 * transport lock on the reconnect hot path.
 */
private const val JMDNS_LIST_SNAPSHOT_TIMEOUT_MS: Long = 200
private const val NETWORK_WATCH_INTERVAL_MS: Long = 1_000
private const val JMDNS_CREATE_TIMEOUT_MS: Long = 5_000
