package dev.p2pkit.core.internal

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pSessionProfile
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.core.ReconnectPolicy
import dev.p2pkit.core.SessionFailureKind
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.OutboundRouteUnavailable
import dev.p2pkit.core.transport.PeerOrigin
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Coordinates outgoing-session reconnect loops, coalesced discovery refreshes,
 * and path-recovery wakeups for [SessionManager].
 */
internal class SessionReconnectCoordinator(
    private val transportManager: TransportManager,
    private val handshakeRunner: SessionHandshakeRunner,
    private val protectedRoutes: ProtectedRoutes,
    private val peerLookup: (PeerId) -> InternalPeer?,
    private val refreshDiscovery: suspend () -> Unit,
    private val discoveryRefreshTimeoutMillis: Long,
    private val monotonicClock: () -> Long,
    private val logger: P2pLogger,
    private val sessionProfile: P2pSessionProfile?
) {
    /** A timed-out refresh retains this permit until its actual worker exits. */
    private val discoveryRefreshGate = Semaphore(1)

    /** Coalesces simultaneous reconnect discovery refreshes onto one active wave. */
    private val refreshCoalesceLock = Mutex()
    private var inFlightRefresh: CompletableDeferred<BoundedOperationResult<Unit>>? = null

    /**
     * Monotonic generation counter bumped on every host-network transition
     * to [dev.p2pkit.core.NetworkPathStatus.Satisfied]. Every
     * [SessionReconnectHandler] in its retry loop snapshots the current
     * generation and parks until it changes (or its `retryDelayMillis`
     * elapses), waking immediately on a path-recovered transition instead of
     * waiting out the delay.
     *
     * A StateFlow generation counter (not a replay=0 SharedFlow) so a
     * Satisfied transition that lands *before* the handler parks is never
     * dropped: the counter retains its value, so `first { it != snapshot }`
     * returns at once. The previous SharedFlow dropped such a signal when no
     * handler was currently subscribed, which both contradicted this field's
     * own "is cached" KDoc and made the recovery race-dependent
     * (AUDIT-2026-06 fix).
     */
    private val pathSatisfiedGeneration = MutableStateFlow(0)

    internal fun notifyPathSatisfied() {
        pathSatisfiedGeneration.update { it + 1 }
    }

    internal fun createHandler(
        expectedPeer: Peer,
        expectedIdentity: PeerIdentity,
        originalInternalPeer: InternalPeer,
        policy: ReconnectPolicy.Enabled,
        protection: ProtectedRouteLease? = null
    ): ReconnectHandler = SessionReconnectHandler(
        expectedPeer = expectedPeer,
        expectedIdentity = expectedIdentity,
        originalInternalPeer = originalInternalPeer,
        policy = policy,
        protection = protection
    )

    /**
     * Per-outgoing-session reconnect driver. Lives only for sessions whose
     * policy is [ReconnectPolicy.Enabled]; invoked by [P2pSessionImpl] on
     * connection loss while the session is in [ConnectionState.Connected].
     *
     * Loop checks [dev.p2pkit.core.P2pSession.state] before each delay and
     * after each dial so that `session.close()` and `kit.stop()` stop retries
     * promptly. The loop itself runs on the session's coroutine scope, so
     * cancellation also propagates structurally.
     *
     * A protected attempt first probes its previously verified route with a bounded setup budget.
     * Only a clean provider refusal permits fallback; every returned stream is freshly authenticated.
     * Otherwise each attempt re-resolves the target [InternalPeer] via
     * [peerLookup] (typically `PeerRegistry::reconnectPeer`) so address
     * rotation — DHCP lease change, hotspot move, captive-portal reattach,
     * Android NSD rebind after network rotation — is picked up automatically.
     * The lookup is a lock-free [kotlinx.coroutines.flow.StateFlow.value]
     * snapshot read, performed immediately before transport selection /
     * dial to minimise the stale window. The result is NOT cached between
     * attempts; every attempt does a fresh lookup. If the registry has no
     * entry (peer evicted as stale, never registered), the fallback is the
     * [originalInternalPeer] captured at session creation — the address we
     * successfully connected to once, which is a reasonable last-resort
     * guess and matches the v0.3 behaviour.
     */
    private inner class SessionReconnectHandler(
        private val expectedPeer: Peer,
        private val expectedIdentity: PeerIdentity,
        private val originalInternalPeer: InternalPeer,
        private val policy: ReconnectPolicy.Enabled,
        private val protection: ProtectedRouteLease? = null
    ) : ReconnectHandler {

        /**
         * Path-recovered generation snapshot taken at the Reconnecting edge by
         * [onWillReconnect]. The retry loop waits for the counter to move past
         * this, so a Satisfied transition arriving any time after we entered
         * Reconnecting (even before the loop starts) wakes the dial early.
         */
        @kotlin.concurrent.Volatile
        private var pathWakeBaseline: Int = pathSatisfiedGeneration.value

        @kotlin.concurrent.Volatile
        private var recoveryStartedAt: Long = monotonicClock()

        @kotlin.concurrent.Volatile
        private var protectedRecovery: ProtectedRouteRecovery? = null

        override fun onWillReconnect() {
            pathWakeBaseline = pathSatisfiedGeneration.value
            recoveryStartedAt = monotonicClock()
            protectedRecovery = protection?.beginRecovery()
        }

        override suspend fun onConnectionLost(session: P2pSessionImpl) {
            val recovery = protectedRecovery
            if (!session.retireLostEpochBeforeReconnect()) return
            var attempt = 0
            var lastResolvedHints = originalInternalPeer.transportHints
            val peerShort = expectedPeer.id.value.take(8)
            val cachedStr = renderHints(originalInternalPeer.transportHints)
            val isManualPeer = originalInternalPeer.origin == PeerOrigin.Manual
            if (!isManualPeer) {
                // V0.4-DISCOVERY-REFRESH: ask every discovery transport to send
                // a fresh active query before the first dial. Manual peers bypass
                // mDNS discovery and keep their explicit endpoint hints.
                logger.info(
                    "reconnect: refresh requested peer=$peerShort name=${expectedPeer.name}"
                )
                runDiscoveryRefresh(peerShort, "initial")
            }

            // V0.5-PERIODIC-REFRESH (Phase 2.5): keep the local NSD cache
            // aligned with discovered peers throughout the retry budget.
            val periodicRefreshJob = if (isManualPeer) {
                null
            } else {
                launchPeriodicRefresh(
                    ownerScope = CoroutineScope(currentCoroutineContext()),
                    session = session,
                    peerShort = peerShort
                )
            }
            // Start from the baseline captured at the Reconnecting edge by
            // [onWillReconnect] (NOT a fresh read here — refreshDiscovery above
            // can take long enough under load that a Satisfied landing during
            // it would otherwise be captured as the baseline and missed). Each
            // iteration parks until the counter moves past lastPathGen, then
            // re-snapshots. StateFlow retains its value, so a transition that
            // already happened is observed immediately (no drop).
            var lastPathGen = pathWakeBaseline
            try {
                val maximumAttempts = if (sessionProfile == null) policy.maxAttempts else minOf(policy.maxAttempts, 5)
                while (attempt < maximumAttempts) {
                    if (remainingRecoveryMillis() <= 0) break
                    attempt++
                    try {
                        // Wait either for the retry delay OR for a path-satisfied
                        // signal, whichever fires first. The signal accelerates
                        // recovery on Wi-Fi handovers: an `Unsatisfied → Satisfied`
                        // transition wakes parked handlers immediately so the next
                        // dial happens within milliseconds of the network coming
                        // back instead of after the full `retryDelayMillis`.
                        val bounded = sessionProfile?.reconnect
                        val retryDelay = if (bounded == null) policy.retryDelayMillis else {
                            val cap = minOf(
                                bounded.maximumDelayMillis,
                                bounded.initialDelayMillis * (1L shl minOf(attempt - 1, 5))
                            )
                            kotlin.random.Random.Default.nextLong(cap + 1)
                        }
                        val wokeOnPath = withTimeoutOrNull(minOf(retryDelay, remainingRecoveryMillis())) {
                            pathSatisfiedGeneration.first { it != lastPathGen }
                        }
                        lastPathGen = pathSatisfiedGeneration.value
                        if (wokeOnPath != null && sessionProfile != null) {
                            val desync = kotlin.random.Random.Default.nextLong(251L)
                                .coerceAtMost(remainingRecoveryMillis())
                            if (desync > 0L) delay(desync)
                        }
                    } catch (e: CancellationException) {
                        throw e
                    }
                    if (session.state.value != ConnectionState.Reconnecting) return
                    if (remainingRecoveryMillis() <= 0) break

                    var dialedStr = "not-selected"
                    var source = "NONE"
                    fun recordOrdinaryTarget(resolved: InternalPeer?, target: InternalPeer) {
                        val registryHit = resolved != null
                        val resolvedStr = if (resolved != null) renderHints(resolved.transportHints) else "—"
                        dialedStr = renderHints(target.transportHints)
                        source = if (registryHit) "REGISTRY" else "FALLBACK"
                        val changedFromPrev = target.transportHints != lastResolvedHints
                        logger.info(
                            "reconnect: attempt=$attempt/${policy.maxAttempts} peer=$peerShort " +
                                "name=${expectedPeer.name} cached=$cachedStr resolved=$resolvedStr " +
                                "dialed=$dialedStr source=$source registryHit=$registryHit " +
                                "changedFromPrev=$changedFromPrev"
                        )
                        lastResolvedHints = target.transportHints
                    }

                    // Retain ownership across prompt cancellation of the enclosing deadline. A
                    // successful handshake can otherwise be lost between return and caller delivery.
                    var candidate: HandshakeOutputs? = null
                    var protectedAttempt = false
                    val outcome = runCatching {
                        suspend fun connectAndHandshake(): HandshakeOutputs {
                            val protectedRoute = protection?.routeForUse()
                            var selectedTransport: DataTransport? = null
                            val protectedRaw = if (protectedRoute == null) null else {
                                protectedAttempt = true
                                // Read provider metadata BEFORE acquiring a raw resource. A throwing
                                // getter after connect returned would otherwise lose stream ownership.
                                selectedTransport = protectedRoute.transport
                                dialedStr = "exact-numeric-route"
                                source = "PROTECTED"
                                logger.info(
                                    "reconnect: attempt=$attempt/${policy.maxAttempts} peer=$peerShort " +
                                        "name=${expectedPeer.name} dialed=$dialedStr source=$source"
                                )
                                try {
                                    protectedRoute.connect(minOf(1_500L, remainingRecoveryMillis()).coerceAtLeast(1L))
                                } catch (_: OutboundRouteUnavailable) {
                                    // The SPI marker promises observed clean retirement. Arbitrary transport,
                                    // cancellation and cleanup-uncertain failures do NOT take this fallback.
                                    protectedAttempt = false
                                    null
                                }
                            }
                            val raw = protectedRaw ?: run {
                                // Address rotation still works with maxAttempts=1: after a clean probe
                                // refusal use the freshest candidate within this same logical attempt.
                                val resolved = peerLookup(expectedPeer.id)
                                val fallback = resolved ?: originalInternalPeer
                                recordOrdinaryTarget(resolved, fallback)
                                val transport = transportManager.selectBestTransport(fallback)
                                selectedTransport = transport
                                transport.connect(fallback)
                            }
                            return handshakeRunner.runHandshake(
                                rawConnection = raw,
                                expectedPeer = expectedPeer,
                                expectedFingerprint = expectedIdentity.fingerprint,
                                isManualPeer = originalInternalPeer.origin == PeerOrigin.Manual,
                                isIncoming = false,
                                expectedAdmission = if (sessionProfile == null) null else session.admission,
                                outboundTransport = selectedTransport
                            ).also { candidate = it }
                        }
                        if (sessionProfile == null) {
                            // Ordinary P2P keeps its original timeout/cancellation behavior.
                            connectAndHandshake()
                        } else {
                            withTimeoutOrNull(remainingRecoveryMillis()) { connectAndHandshake() }
                                ?: throw P2pError.ConnectionFailed("Bounded reconnect window elapsed")
                        }
                    }
                    if (outcome.isFailure) {
                        candidate?.let { cleanupUnusedReconnectHandshake(it, "reconnect deadline/cancellation") }
                    }
                    if (sessionProfile != null) {
                        val permanent = when (outcome.exceptionOrNull()) {
                            is P2pError.AuthorizationRejected -> SessionFailureKind.Authorization
                            is P2pError.AuthenticationFailed, is P2pError.AuthenticatedIdentityMismatch,
                            is P2pError.SecurityConfigurationInvalid -> SessionFailureKind.Authentication
                            is P2pError.ProtocolError, is P2pError.VersionMismatch,
                            is P2pError.HandshakeRejected -> SessionFailureKind.Protocol
                            else -> null
                        }
                        if (permanent != null) {
                            session.markFailedAfterExhaustion(permanent)
                            return
                        }
                    }

                    val handshake = outcome.getOrElse { e ->
                        if (e is CancellationException || e is Error) throw e
                        logger.warn(
                            "reconnect: attempt=$attempt/${policy.maxAttempts} peer=$peerShort " +
                                "name=${expectedPeer.name} FAILED dialed=$dialedStr source=$source " +
                                "reason=${e::class.simpleName}: ${e.message ?: ""}"
                        )
                        if (protectedAttempt) {
                            // A later attempt or lease expiry must not turn uncertain cleanup or a
                            // failed authenticated handshake into permission for another route.
                            protection?.let { protectedRoutes.retire(it) }
                            val kind = when (e) {
                                is P2pError.AuthorizationRejected -> SessionFailureKind.Authorization
                                is P2pError.AuthenticationFailed, is P2pError.AuthenticatedIdentityMismatch,
                                is P2pError.SecurityConfigurationInvalid -> SessionFailureKind.Authentication
                                is P2pError.ProtocolError, is P2pError.VersionMismatch,
                                is P2pError.HandshakeRejected -> SessionFailureKind.Protocol
                                else -> SessionFailureKind.Transport
                            }
                            session.markFailedAfterExhaustion(kind)
                            return
                        }
                        null
                    } ?: continue

                    if (session.state.value != ConnectionState.Reconnecting) {
                        // Session terminated while we were dialling. Discard the
                        // fresh connection; the reader's collect will exit when
                        // we close it.
                        cleanupUnusedReconnectHandshake(
                            handshake,
                            "session left Reconnecting before rearm"
                        )
                        return
                    }

                    val rearmed = try {
                        session.rearmWith(
                            handshake.secureConnection,
                            handshake.events,
                            handshake.protocolState,
                            handshake.readerJob
                        )
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (failure: Throwable) {
                        logger.warn(
                            "reconnect: attempt=$attempt/${policy.maxAttempts} peer=$peerShort " +
                                "name=${expectedPeer.name} REARM_FAILED " +
                                "reason=${failure::class.simpleName}: ${failure.message ?: ""}"
                        )
                        if (session.state.value != ConnectionState.Reconnecting) return
                        if (protectedAttempt) {
                            protection?.let { protectedRoutes.retire(it) }
                            session.markFailedAfterExhaustion(SessionFailureKind.Transport)
                            return
                        }
                        continue
                    }
                    if (!rearmed) {
                        logger.info(
                            "reconnect: attempt=$attempt/${policy.maxAttempts} peer=$peerShort " +
                                "name=${expectedPeer.name} DISCARDED sessionState=${session.state.value}"
                        )
                        return
                    }
                    protection?.recovered(recovery, handshake.outboundRoute)
                    logger.info(
                        "reconnect: attempt=$attempt/${policy.maxAttempts} peer=$peerShort " +
                            "name=${expectedPeer.name} SUCCEEDED dialed=$dialedStr source=$source"
                    )
                    return
                }
                session.markFailedAfterExhaustion()
            } finally {
                withContext(NonCancellable) {
                    periodicRefreshJob?.cancelAndJoin()
                }
            }
        }

        private fun remainingRecoveryMillis(): Long = sessionProfile?.reconnect?.let {
            (it.windowMillis - (monotonicClock() - recoveryStartedAt)).coerceAtLeast(0)
        } ?: Long.MAX_VALUE

        /**
         * V0.5-PERIODIC-REFRESH: background coroutine that refires
         * [refreshDiscovery] every ~3s (with jitter) while the session is in
         * `Reconnecting`. Started by [onConnectionLost] right after the
         * initial one-shot refresh; cancelled in that function's `finally` so
         * every exit path — rearm success, attempt exhaustion, state change
         * to `Failed`/`Closed`, or scope cancellation — also stops the loop.
         *
         * Self-stops as a defensive belt-and-suspenders if it ever observes
         * the session leaving `Reconnecting` between ticks; the outer
         * `cancel()` is authoritative, this is just to log a more specific
         * reason than "cancelled" when the state-transition path runs first.
         *
         * Launched as a child of the reconnect handler. This makes the refresh
         * loop part of the session's structured lifetime; the outer `finally`
         * cancels and joins it before the handler can finish.
         */
        private fun launchPeriodicRefresh(
            ownerScope: CoroutineScope,
            session: P2pSessionImpl,
            peerShort: String
        ): Job {
            val periodMs = 3000L
            val jitterMs = 400L
            return ownerScope.launch {
                var tick = 0
                var stopReason = "cancelled"
                logger.info(
                    "reconnect: periodic refresh started peer=$peerShort " +
                        "name=${expectedPeer.name} periodMs=$periodMs jitterMs=±$jitterMs"
                )
                try {
                    while (true) {
                        val nextDelay = ((periodMs - jitterMs)..(periodMs + jitterMs)).random()
                        delay(nextDelay)
                        if (session.state.value != ConnectionState.Reconnecting) {
                            stopReason = "stateChange:${session.state.value}"
                            break
                        }
                        tick++
                        logger.info(
                            "reconnect: periodic refresh tick=$tick peer=$peerShort " +
                                "name=${expectedPeer.name} delayMs=$nextDelay"
                        )
                        runDiscoveryRefresh(peerShort, "periodic tick=$tick")
                    }
                } finally {
                    logger.info(
                        "reconnect: periodic refresh stopped peer=$peerShort " +
                            "name=${expectedPeer.name} ticks=$tick reason=$stopReason"
                    )
                }
            }
        }

        /**
         * Executes an application/transport-controlled refresh behind an
         * independent deadline. A callback that ignores cancellation may
         * retain one worker, but [discoveryRefreshGate] prevents repeated
         * reconnect ticks from accumulating detached refresh operations.
         */
        private suspend fun runDiscoveryRefresh(peerShort: String, phase: String) {
            val (owner, shared) = refreshCoalesceLock.withLock {
                val existing = inFlightRefresh
                if (existing != null) {
                    false to existing
                } else {
                    val created = CompletableDeferred<BoundedOperationResult<Unit>>()
                    inFlightRefresh = created
                    true to created
                }
            }
            val result = if (owner) {
                var outcome: BoundedOperationResult<Unit> = BoundedOperationResult.TimedOut(
                    discoveryRefreshTimeoutMillis,
                    IllegalStateException("discovery refresh cancelled before completion")
                )
                try {
                    outcome = runBoundedIndependentOperation(
                        timeoutMillis = discoveryRefreshTimeoutMillis,
                        // A transport callback can throw CancellationException
                        // without cancelling this reconnect job. Treat that as a
                        // refresh failure; genuine caller cancellation is still
                        // detected from the awaiting coroutine's inactive Job.
                        preserveCancellation = false,
                        operationGate = discoveryRefreshGate,
                        operation = refreshDiscovery
                    )
                    outcome
                } finally {
                    withContext(NonCancellable) {
                        refreshCoalesceLock.withLock {
                            if (inFlightRefresh === shared) inFlightRefresh = null
                        }
                        shared.complete(outcome)
                    }
                }
            } else {
                withTimeoutOrNull(discoveryRefreshTimeoutMillis) { shared.await() }
                    ?: BoundedOperationResult.TimedOut(
                        discoveryRefreshTimeoutMillis,
                        IllegalStateException("coalesced discovery refresh timed out")
                    )
            }
            when (result) {
                is BoundedOperationResult.Success -> logger.info(
                    "reconnect: refresh complete phase=$phase peer=$peerShort " +
                        "name=${expectedPeer.name}"
                )
                is BoundedOperationResult.Failure -> logger.warn(
                    "reconnect: refresh failed phase=$phase peer=$peerShort " +
                        "name=${expectedPeer.name} reason=${result.cause::class.simpleName}: " +
                        (result.cause.message ?: "")
                )
                is BoundedOperationResult.TimedOut -> logger.warn(
                    "reconnect: refresh timed out phase=$phase peer=$peerShort " +
                        "name=${expectedPeer.name} timeoutMs=${result.timeoutMillis}"
                )
            }
        }

        private suspend fun cleanupUnusedReconnectHandshake(
            handshake: HandshakeOutputs,
            reason: String
        ) {
            withContext(NonCancellable) {
                handshake.readerJob.cancel()
                if (sessionProfile != null) handshake.events.cancel()
                val issues = mutableListOf<CleanupIssue>()
                captureCleanupIssue(
                    resource = "unused reconnect connection ($reason)",
                    timeoutMillis = HANDSHAKE_CLEANUP_TIMEOUT_MS,
                    preserveCancellation = false
                ) {
                    handshake.secureConnection.close()
                }?.let(issues::add)
                captureCleanupIssue(
                    resource = "unused reconnect reader ($reason)",
                    timeoutMillis = HANDSHAKE_CLEANUP_TIMEOUT_MS,
                    preserveCancellation = false
                ) {
                    handshake.readerJob.join()
                }?.let(issues::add)
                logCleanupIssues(logger, "reconnect cleanup", issues)
            }
        }

        private fun renderHints(hints: List<dev.p2pkit.core.transport.TransportHint>): String =
            if (hints.isEmpty()) "—" else hints.joinToString(",") { h ->
                "${h.type}:${h.host ?: "?"}:${h.port ?: "?"}"
            }
    }
}

/** Bounds a discovery refresh callback without constraining reconnect itself. */
internal const val DEFAULT_DISCOVERY_REFRESH_TIMEOUT_MS: Long = 6_000
