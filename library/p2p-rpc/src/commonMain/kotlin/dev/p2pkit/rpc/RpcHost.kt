package dev.p2pkit.rpc

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pSessionProfile
import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.core.permission.P2pPermissionManager
import dev.p2pkit.rpc.internal.EnrollmentGate
import dev.p2pkit.rpc.internal.MonotonicRpcClock
import dev.p2pkit.rpc.internal.RpcBodyCodec
import dev.p2pkit.rpc.internal.RpcClock
import dev.p2pkit.rpc.internal.RpcHostEngine
import dev.p2pkit.rpc.internal.SessionRpcLink
import dev.p2pkit.rpc.internal.WireKind
import dev.p2pkit.rpc.internal.WireMessage
import dev.p2pkit.rpc.internal.newWireId
import dev.p2pkit.rpc.internal.rpcBoundary
import dev.p2pkit.rpc.internal.safeRpcLogger
import dev.p2pkit.transport.lan.LanRole
import dev.p2pkit.transport.lan.OrganizationLan
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

public enum class RpcHostState { Idle, Starting, Running, Closed, Failed }
public class RpcPeerConnection internal constructor(
    public val peer: PeerIdentity,
    public val admission: PeerAdmission,
    public val state: ConnectionState,
    public val generation: Long,
)

/** Dedicated star-topology host. The application owns business logic, persistence, authorization and lifecycle. */
public class RpcHost private constructor(
    private val kit: P2pKit,
    public val trust: RpcTrust,
    private val scope: CoroutineScope,
    private val lan: OrganizationLan,
    private val advertise: Boolean,
    private val notificationDescriptors: Map<String, RpcNotification<*>>,
    private val engine: RpcHostEngine,
    private val clock: RpcClock,
    private val logger: P2pLogger,
    gate: EnrollmentGate,
    allowNearbyPairing: Boolean,
) {
    private val lifecycle = Mutex()
    private val closed = MutableStateFlow(false)
    private val terminalFailure = MutableStateFlow(false)
    private val hostState = MutableStateFlow(RpcHostState.Idle)
    public val state: StateFlow<RpcHostState> = hostState.asStateFlow()
    public val advertisingState: StateFlow<dev.p2pkit.core.FeatureState> get() = kit.advertisingState
    private val peerStates = MutableStateFlow<List<RpcPeerConnection>>(emptyList())
    public val connections: StateFlow<List<RpcPeerConnection>> = peerStates.asStateFlow()
    public val diagnostics: StateFlow<RpcDiagnostics> = engine.diagnostics
    /** Explicit administrator metadata, not diagnostic export or proof of remote delivery. */
    public val requests: StateFlow<RpcHostRequests> = engine.requests
    public val permissions: P2pPermissionManager get() = kit.permissions
    /** Actual owned Kit public identity; reading it does not start networking or enrollment. */
    public val localIdentity: RpcLocalIdentity = kit.rpcLocalIdentity()
    public val fingerprint: PeerFingerprint get() = localIdentity.fingerprint
    private val notificationBudget = engine.notificationBudget
    public val pairing: RpcPairing = RpcPairing(scope, trust, clock, gate, engine.incarnation,
        localIdentity.pairingQr, ::endpoint, allowNearbyPairing)

    init {
        engine.onPairRequest = pairing::onRequest
        trust.onRevoke = { pin ->
            engine.revoke(pin)
            // A core session can already be registered while its incoming RPC link is still
            // being attached. Retire that exact session too, including its retained close result.
            for (session in kit.sessions.value) {
                if (session.peerIdentity.fingerprint == pin) session.close()
            }
        }
        trust.onStorageFailure = { close() }
        // Install incoming collectors before start/listen/advertise. HELLO repeats handle remaining hot-flow races.
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                kit.incomingSessions.collect { session ->
                    val link = SessionRpcLink(
                        session, scope, engine.budget, notificationBudget, clock,
                        onBudgetReleased = engine::publishRetainedBytes,
                    )
                    // Continuous nearby admission must not let silent enrollment links occupy all four slots forever.
                    // Cancel the timer on detach so closed/replaced links cannot accumulate retained jobs.
                    val enrollmentExpiry = if (allowNearbyPairing && link.admission == PeerAdmission.EnrollmentOnly) {
                        scope.launch(start = CoroutineStart.LAZY) {
                            delay(120_000)
                            try { link.close() } catch (_: Exception) { /* Core retains incomplete cleanup. */ }
                        }
                    } else null
                    try {
                        engine.attach(link)
                        link.start(onMessage = { engine.onMessage(link, it) }, onClosed = {
                            enrollmentExpiry?.cancel()
                            try { pairing.onLinkClosed(link) } finally { engine.detach(link) }
                        })
                        enrollmentExpiry?.start()
                    } catch (cancelled: CancellationException) {
                        enrollmentExpiry?.cancel()
                        withContext(NonCancellable) {
                            try { engine.detach(link) } catch (_: Exception) { /* Best-effort rollback. */ }
                            try { link.close() } catch (_: Exception) { /* Core retains incomplete cleanup. */ }
                        }
                        throw cancelled
                    } catch (_: Exception) {
                        // Isolate a single peer's attach/start failure instead of killing the entire host.
                        enrollmentExpiry?.cancel()
                        withContext(NonCancellable) {
                            try { engine.detach(link) } catch (_: Exception) { /* Best-effort rollback. */ }
                            try { link.close() } catch (_: Exception) { /* Core retains incomplete cleanup. */ }
                        }
                    }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                // Losing the admission collector is terminal, never a silently running deaf host.
                terminalFailure.value = true
                try { close() } catch (_: Exception) { /* Public close retains the cleanup failure. */ }
            }
        }
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            val stateLock = Mutex()
            val watchers = LinkedHashMap<String, Job>()
            val snapshots = LinkedHashMap<String, RpcPeerConnection>()
            var orderedIds: List<String> = emptyList()
            fun publishLocked() {
                peerStates.value = orderedIds.mapNotNull { snapshots[it] }
            }
            try {
                kit.sessions.collect { sessions ->
                    val currentIds = sessions.map { it.id }
                    val currentSet = currentIds.toHashSet()
                    val toCancel = mutableListOf<Job>()
                    val toStart = mutableListOf<Job>()
                    stateLock.withLock {
                        orderedIds = currentIds
                        val iter = watchers.entries.iterator()
                        while (iter.hasNext()) {
                            val (id, job) = iter.next()
                            if (id !in currentSet) {
                                iter.remove()
                                snapshots.remove(id)
                                toCancel += job
                            }
                        }
                        for (session in sessions) {
                            if (session.id !in watchers) {
                                snapshots[session.id] = RpcPeerConnection(
                                    session.peerIdentity,
                                    session.admission,
                                    session.state.value,
                                    session.connectionInfo.value.generation,
                                )
                                val job = launch(start = CoroutineStart.LAZY) {
                                    combine(session.state, session.connectionInfo) { state, info ->
                                        RpcPeerConnection(
                                            session.peerIdentity,
                                            session.admission,
                                            state,
                                            info.generation,
                                        )
                                    }.collect { updated ->
                                        stateLock.withLock {
                                            if (session.id in watchers) {
                                                snapshots[session.id] = updated
                                                publishLocked()
                                            }
                                        }
                                    }
                                }
                                watchers[session.id] = job
                                toStart += job
                            }
                        }
                        publishLocked()
                    }
                    toCancel.forEach { it.cancel() }
                    toStart.forEach { it.start() }
                }
            } finally {
                val remaining = stateLock.withLock {
                    val jobs = watchers.values.toList()
                    watchers.clear()
                    snapshots.clear()
                    jobs
                }
                remaining.forEach { it.cancel() }
            }
        }
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            try { awaitCancellation() } finally {
                withContext(NonCancellable) {
                    try { close() } catch (_: Exception) { hostState.value = RpcHostState.Failed }
                }
            }
        }
    }

    @Throws(Exception::class)
    public suspend fun start(): Unit = lifecycle.withLock {
        if (closed.value) throw RpcFailure(RpcFailureKind.Closed, RpcFailurePhase.Admission)
        if (hostState.value == RpcHostState.Running) return@withLock
        hostState.value = RpcHostState.Starting
        try {
            rpcBoundary(
                operation = "host.start",
                logger = logger,
                onFailure = engine::recordTransportFailure,
            ) {
                if (!permissions.hasRequiredPermissions()) throw RpcFailure(
                    RpcFailureKind.PermissionMissing, RpcFailurePhase.Admission,
                    diagnosticCode = RpcTransportFailureCode.PermissionMissing,
                )
                kit.start()
                if (advertise) {
                    rpcBoundary(
                        operation = "host.startAdvertising",
                        logger = logger,
                        discoveryContext = true,
                        onFailure = engine::recordTransportFailure,
                    ) { kit.startAdvertising() }
                }
            }
            if (closed.value) throw RpcFailure(RpcFailureKind.Closed, RpcFailurePhase.Admission)
            engine.recordTransportFailure(RpcTransportFailureCode.None)
            hostState.value = RpcHostState.Running
        } catch (failure: Exception) {
            if (!closed.value) hostState.value = RpcHostState.Failed
            throw failure
        }
    }

    /** Numeric manual fallback uses the SAME identity pin and restrictions as discovery. */
    @Throws(Exception::class)
    public suspend fun endpoint(): RpcEndpoint = rpcBoundary(
        operation = "host.endpoint",
        logger = logger,
        onFailure = engine::recordTransportFailure,
    ) {
        if (hostState.value != RpcHostState.Running) throw RpcFailure(RpcFailureKind.Closed, RpcFailurePhase.Admission)
        val info = kit.networkProvisioning.getManualConnectionInfo()
            ?: throw RpcFailure(RpcFailureKind.NotConnected, RpcFailurePhase.Admission)
        RpcEndpoint(lan.localAddress, info.port)
    }

    /**
     * Refresh this running Host from its configured [RpcTrustStore] after an external durable commit.
     * Reads the complete [RpcTrustPurpose.HostClients] snapshot. Removed peers lose admission and
     * their sessions are closed. Peers retained in the snapshot keep their connections. New pins
     * become eligible for authenticated connections after reconciliation succeeds.
     *
     * Serialize external writes with SDK store mutations and call again after any later commit.
     * The application owns device approval and application-session authorization. A failed read,
     * validation or session cleanup seals admission and shuts down this Host.
     */
    @Throws(Exception::class)
    public suspend fun reloadTrustFromStore() {
        if (closed.value || hostState.value != RpcHostState.Running) {
            throw RpcFailure(RpcFailureKind.Closed, RpcFailurePhase.Trust)
        }
        trust.reloadFromStore()
    }

    /**
     * Device-only best-effort update; no employee/session isolation. Use tryNotifyScoped for private
     * application-session output. Enqueued means local acceptance, never remote disclosure approval.
     */
    @Throws(Exception::class)
    public suspend fun <T> tryNotify(
        peer: PeerFingerprint, notification: RpcNotification<T>, value: T,
    ): RpcNotifyResult {
        require(notificationDescriptors[notification.key] === notification) { "Register and reuse this notification" }
        if (!trust.isTrusted(peer)) return RpcNotifyResult.NotAuthorized
        val link = engine.trustedLink(peer) ?: return RpcNotifyResult.NotConnected
        val body = try { RpcBodyCodec.encode(notification.payload, value, notification.limitBytes, engine.budget) }
        catch (failure: RpcFailure) {
            if (failure.kind == RpcFailureKind.Overloaded) {
                engine.notificationDropped()
                return RpcNotifyResult.DroppedAtCapacity
            }
            throw failure
        }
        val message = WireMessage(WireKind.Notify, newWireId(), engine.incarnation,
            notification.name, notification.version, body = body)
        return try {
            if (link.offer(message, clock.now() + 1_000, notification = true) == null) {
                engine.notificationDropped()
                RpcNotifyResult.DroppedAtCapacity
            } else RpcNotifyResult.Enqueued
        } finally {
            message.release()
            engine.publishRetainedBytes()
        }
    }

    /**
     * Explicit private update for an application-verified session. Fresh deny-by-default authorization
     * runs before encoding and again at owned writer commitment. Session revocation/expiry wins against
     * uncommitted tickets, without revoking device trust. Enqueued is not proof of later delivery.
     */
    @Throws(Exception::class)
    public suspend fun <T> tryNotifyScoped(
        authorizationScope: RpcAuthorizationScope,
        notification: RpcNotification<T>,
        value: T,
        authorize: suspend (RpcAuthorizationContext) -> Boolean = { false },
    ): RpcNotifyResult {
        require(notificationDescriptors[notification.key] === notification) { "Register and reuse this notification" }
        return engine.tryNotifyScoped(authorizationScope, notification, value, authorize)
    }

    /**
     * A private update associated with an explicitly captured request connection. The authorizer sees
     * that original capability and the actual destination separately, including at writer commitment.
     * Origin is application-selected SDK evidence, not inferred from a request ID or current peer map.
     */
    @Throws(Exception::class)
    public suspend fun <T> tryNotifyScopedFrom(
        originalPhysicalSession: RpcPhysicalSession,
        authorizationScope: RpcAuthorizationScope,
        notification: RpcNotification<T>,
        value: T,
        authorize: suspend (RpcAuthorizationContext) -> Boolean = { false },
    ): RpcNotifyResult {
        require(notificationDescriptors[notification.key] === notification) { "Register and reuse this notification" }
        return engine.tryNotifyScopedFrom(originalPhysicalSession, authorizationScope, notification, value, authorize)
    }

    /**
     * Fence this application's original login, then request cancellation of matching owned work.
     * Await before switching employees/policy. Does not close the shared device's authenticated link.
     * Already committed output or noncooperative business effects still need application cleanup.
     */
    @Throws(Exception::class)
    public suspend fun revokeApplicationSession(session: RpcApplicationSession) {
        engine.revokeApplicationSession(session)
    }

    /** Cancels owned work; non-cooperative application handlers may retain resources until they actually exit. */
    @Throws(Exception::class)
    public suspend fun close() {
        closed.value = true
        withContext(NonCancellable) {
            lifecycle.withLock {
                var failed = terminalFailure.value
                try {
                    try { pairing.close() } catch (_: Exception) { failed = true }
                    try { engine.close() } catch (_: Exception) { failed = true }
                    // Reobserve retained core cleanup on repeated calls after a reported failure.
                    try { kit.stop() } catch (_: Exception) { failed = true }
                } finally {
                    hostState.value = if (failed) RpcHostState.Failed else RpcHostState.Closed
                    scope.cancel()
                }
                if (failed) throw RpcFailure(RpcFailureKind.Closed, RpcFailurePhase.Admission)
            }
        }
    }

    public companion object {
        @Throws(Exception::class)
        public suspend fun create(
            platform: RpcPlatform, applicationScope: CoroutineScope, configure: RpcHostConfiguration.() -> Unit,
        ): RpcHost {
            val configuration = RpcHostConfiguration().apply(configure)
            val appId = requireNotNull(configuration.appId) { "RPC appId is required" }
            val lan = requireNotNull(configuration.lan) { "Explicit organization LAN policy is required" }
            val store = requireNotNull(configuration.trustStore) { "A local durable trust store is required" }
            val limits = configuration.limits
            require(configuration.requestHistoryCapacity in 0..256)
            val trust = RpcTrust.load(appId, RpcTrustPurpose.HostClients, store)
            val clock = MonotonicRpcClock()
            val gate = EnrollmentGate(clock)
            val budget = PayloadBudget(limits.payloadBytes)
            val profile = P2pSessionProfile(admission = { identity ->
                when {
                    !trust.healthy -> PeerAdmission.Rejected
                    identity.fingerprint?.let(trust::isTrusted) == true -> PeerAdmission.Trusted
                    gate.isOpen -> PeerAdmission.EnrollmentOnly
                    else -> PeerAdmission.Rejected
                }
            }, payloadBudget = budget, maxTrustedSessions = limits.trustedClients)
            val safeLogger = safeRpcLogger(configuration.logger)
            val kit = rpcBoundary(operation = "host.create", logger = safeLogger) {
                platform.createKit(RpcKitSettings(appId, lan, LanRole.Host, profile,
                    deviceName = configuration.deviceName, logger = safeLogger))
            }
            val scope = CoroutineScope(
                applicationScope.coroutineContext + SupervisorJob(applicationScope.coroutineContext[Job]),
            )
            val engine = RpcHostEngine(scope, configuration.procedures.toMap(), limits, budget, clock, trust::isTrusted,
                requestHistoryCapacity = configuration.requestHistoryCapacity)
            return RpcHost(kit, trust, scope, lan, configuration.advertise, configuration.notifications.toMap(),
                engine, clock, safeLogger, gate, configuration.allowNearbyPairing)
        }
    }
}
