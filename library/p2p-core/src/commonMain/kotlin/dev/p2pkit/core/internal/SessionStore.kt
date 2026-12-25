package dev.p2pkit.core.internal

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.P2pSessionProfile
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerId
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Single source of truth for [SessionManager]'s session bookkeeping.
 *
 * Consolidates three pieces of state that previously lived as separate
 * fields on SessionManager:
 *   - [byPeer] — the active session per peer id (used for connect
 *     idempotency and simultaneous-open arbitration)
 *   - [pending] — in-flight connect attempts per peer id (used to coalesce
 *     concurrent `connect(peer)` calls onto one transport.connect)
 *   - the published [sessions] StateFlow (mirrored to `P2pKit.sessions`)
 *
 * Every mutation method takes [mutex] and mutates all three fields inside
 * the same locked block. The mutex guards in-memory state and StateFlow
 * publication only — no network I/O, no coroutine startup, and no
 * session-lifecycle calls happen under the lock. Callers act on the
 * returned [ConnectDecision] / [RegisterOutcome] outside the lock.
 *
 * This replaces the previous "active map + _sessions StateFlow updated in
 * tandem by convention" model: every fix in that area (commits b6ffb31,
 * cc4e557) was a missed dual-update. The "always update both" rule is now
 * structural — there is one class, one lock, one set of methods, and no
 * way to mutate one field without mutating the other.
 */
internal class SessionStore(
    private val logger: P2pLogger,
    /**
     * When `true`, a detected [checkInvariants] violation throws
     * [IllegalStateException] instead of logging a warning. Test-only:
     * the unit/integration suites run with a NoOp/quiet logger, so the
     * production warn path would let a bookkeeping regression pass every
     * test silently (#19). Production keeps the default `false` —
     * log-don't-crash (see [checkInvariants]).
     */
    private val strictInvariants: Boolean = false,
    /**
     * AUDIT-2026-07 (SEC-1, decision #9a): upper bound on total concurrently
     * active sessions, enforced in [tryRegister] for NET-NEW incoming
     * registrations only. Internal admission-control policy, not public API;
     * defaults to [MAX_TOTAL_ACTIVE_SESSIONS]. Parameterized only so store
     * unit tests can exercise the boundary without 64 fixtures if ever
     * needed — production always uses the default.
     */
    private val maxTotalActiveSessions: Int = MAX_TOTAL_ACTIVE_SESSIONS,
    private val profile: P2pSessionProfile? = null
) {

    private val mutex = Mutex()
    private val byPeer: MutableMap<PeerId, P2pSession> = mutableMapOf()
    private val directionByPeer: MutableMap<PeerId, SessionDirection> = mutableMapOf()
    private val pending: MutableMap<PeerId, CompletableDeferred<P2pSession>> = mutableMapOf()

    /** Immutable publications used by lock-free O(1) diagnostic lookups. */
    private val registrationSnapshot =
        MutableStateFlow<Map<PeerId, P2pSession>>(immutableMapSnapshot(emptyMap()))
    private val visibleByIdSnapshot =
        MutableStateFlow<Map<String, P2pSession>>(immutableMapSnapshot(emptyMap()))

    private val _sessions =
        MutableStateFlow<List<P2pSession>>(immutableListSnapshot(emptyList()))
    val sessions: StateFlow<List<P2pSession>> = _sessions.asStateFlow()

    /**
     * Atomic decision under the mutex for an outgoing `connect(peer)` call.
     * Returns one of three outcomes; the caller acts on it outside the lock:
     *
     *  - [ConnectDecision.Existing] — an active, non-terminal session for
     *    this peer already exists. Return it as-is.
     *  - [ConnectDecision.JoinPending] — another caller has an in-flight
     *    connect for this peer. Await their deferred.
     *  - [ConnectDecision.BecomeConnector] — no active session and no
     *    in-flight connect; this caller becomes the connector. The store
     *    has registered the returned deferred under [pending]; the caller
     *    MUST eventually call [endPending] (success or failure).
     *
     * If an existing entry is in a terminal state, it is evicted from both
     * [byPeer] and [sessions] atomically before the in-flight check.
     * Preserves the "terminal existing — remove from BOTH" behaviour
     * introduced in commit b6ffb31.
     */
    suspend fun startOrJoin(peerId: PeerId): ConnectDecision = mutex.withLock {
        val existing = byPeer[peerId]
        if (existing != null && existing.state.value in ACTIVE_STATES) {
            return@withLock ConnectDecision.Existing(existing)
        }
        if (existing != null) {
            byPeer.remove(peerId)
            directionByPeer.remove(peerId)
            publishSessions(_sessions.value.filter { it !== existing })
            publishRegistrationSnapshotLocked()
        }
        val inFlight = pending[peerId]
        val decision = if (inFlight != null) {
            ConnectDecision.JoinPending(inFlight)
        } else {
            val fresh = CompletableDeferred<P2pSession>()
            pending[peerId] = fresh
            ConnectDecision.BecomeConnector(fresh)
        }
        checkInvariants("startOrJoin")
        decision
    }

    /**
     * Remove the in-flight pending entry for [peerId]. Identity-checked so
     * a late call cannot remove a fresh deferred that has since taken the
     * slot. Idempotent — repeated calls are a no-op.
     */
    suspend fun endPending(
        peerId: PeerId,
        expected: CompletableDeferred<P2pSession>
    ): Unit = mutex.withLock {
        if (pending[peerId] === expected) pending.remove(peerId)
        checkInvariants("endPending")
    }

    /**
     * Register a freshly-handshaked session, arbitrating simultaneous opens.
     *
     * If two peers `connect()` each other at the same instant each side ends
     * up with two `P2pSession` candidates — one outgoing, one incoming. To
     * keep the public contract of "one session per peer in `kit.sessions`"
     * honest, both sides apply the same deterministic tie-break:
     *
     *  - **The smaller-id peer keeps its OUTGOING session** (closes its incoming).
     *  - **The larger-id peer keeps its INCOMING session** (closes its outgoing).
     *
     * Both sides keep the same physical TCP connection (the one initiated by
     * the smaller-id peer). The other connection is closed on both ends.
     *
     * Returns the [RegisterOutcome] so the caller can route the winner back
     * to the connecting deferred (outgoing) or to `P2pKit.incomingSessions`
     * (incoming), and close the loser outside the lock. Closing the loser
     * is the caller's responsibility — this method does NOT touch session
     * lifecycles.
     */
    suspend fun tryRegister(
        peerId: PeerId,
        session: P2pSession,
        isIncoming: Boolean,
        localPeerIdValue: String
    ): RegisterOutcome = mutex.withLock {
        val existing = byPeer[peerId]
        val existingState = existing?.state?.value
        val outcome: RegisterOutcome = if (existing != null && existingState in ACTIVE_STATES) {
            val newDirection = SessionDirection.from(isIncoming)
            val existingDirection = checkNotNull(directionByPeer[peerId]) {
                "Active session is missing direction for ${peerId.value}"
            }
            if (existingDirection == newDirection) {
                // Simultaneous-open arbitration applies only to opposite
                // directions. A repeated inbound (or outbound) candidate
                // never churns a healthy session of the same direction.
                RegisterOutcome.Rejected(winner = existing, loser = session)
            } else {
                val newWinsLocally = if (localPeerIdValue < peerId.value) {
                    // We're the smaller-id side — keep our outgoing, reject our incoming.
                    !isIncoming
                } else {
                    // We're the larger-id side (or equal, which is impossible
                    // by construction) — keep our incoming, reject our outgoing.
                    isIncoming
                }
                if (newWinsLocally && !profileHasCapacity(session, replacing = existing)) {
                    RegisterOutcome.RefusedAtCapacity(session)
                } else if (newWinsLocally) {
                    byPeer[peerId] = session
                    directionByPeer[peerId] = newDirection
                    publishSessions(_sessions.value.filter { it !== existing } + session)
                    RegisterOutcome.Replaced(winner = session, loser = existing)
                } else {
                    RegisterOutcome.Rejected(winner = existing, loser = session)
                }
            }
        } else if (
            // AUDIT-2026-07 (SEC-1, decision #9a): total-session admission
            // bound — applies ONLY to net-new INCOMING registrations (this
            // branch: no active session for the peer). Outgoing registrations
            // are app-initiated and never refused here, and simultaneous-open
            // arbitration (the branch above) replaces/rejects with no net
            // session growth, so it is exempt by construction. Only ACTIVE
            // sessions count: a terminal-but-not-yet-evicted entry must not
            // block admission of a live peer.
            if (profile != null) !profileHasCapacity(session) else isIncoming &&
                byPeer.values.count { it.state.value in ACTIVE_STATES } >= maxTotalActiveSessions
        ) {
            RegisterOutcome.RefusedAtCapacity(session = session)
        } else {
            // Existing may be `null` OR in a terminal state (Closed / Failed /
            // Closing / Idle). In the terminal case the per-session terminal
            // watcher is either pending or mid-run and the existing session
            // may still be in [_sessions]. Filter it out atomically with the
            // add so the public list never has both the dead and the fresh
            // session for the same peer for any observable window — the iOS
            // sample's PeerRow ↔ session matching iterates by peerId and
            // would otherwise see two rows for the same peer.
            byPeer[peerId] = session
            directionByPeer[peerId] = SessionDirection.from(isIncoming)
            publishSessions(if (existing != null) {
                _sessions.value.filter { it !== existing } + session
            } else {
                _sessions.value + session
            })
            RegisterOutcome.Accepted(session = session)
        }
        publishRegistrationSnapshotLocked()
        checkInvariants("tryRegister")
        outcome
    }

    /** Restricted profiles count both directions and separate quarantined from trusted peers. */
    private fun profileHasCapacity(candidate: P2pSession, replacing: P2pSession? = null): Boolean {
        val policy = profile ?: return true
        val admission = (candidate as? P2pSessionImpl)?.admittedAs ?: return false
        if (policy.decide(candidate.peerIdentity) != admission || admission == PeerAdmission.Rejected) return false
        val count = byPeer.values.count {
            it !== replacing && it.state.value in ACTIVE_STATES &&
                (it as? P2pSessionImpl)?.admittedAs == admission
        }
        return count < when (admission) {
            PeerAdmission.Trusted -> policy.maxTrustedSessions
            PeerAdmission.EnrollmentOnly -> policy.maxEnrollmentSessions
            PeerAdmission.Rejected -> 0
        }
    }

    /**
     * Remove [session] from both stores. The [byPeer] entry is removed only
     * if it is still this exact session instance (`===`); [sessions] is
     * filtered unconditionally. Called by SessionManager's per-session
     * terminal watcher when the session reaches [ConnectionState.Closed]
     * or [ConnectionState.Failed].
     */
    suspend fun removeIfMatches(peerId: PeerId, session: P2pSession): Unit = mutex.withLock {
        if (byPeer[peerId] === session) {
            byPeer.remove(peerId)
            directionByPeer.remove(peerId)
        }
        publishSessions(_sessions.value.filter { it !== session })
        publishRegistrationSnapshotLocked()
        checkInvariants("removeIfMatches")
    }

    /**
     * Snapshot of currently-active session instances. Used by
     * `closeAllSessions` and the `Unsatisfied` path in
     * `SessionManager.applyPathChange` to iterate sessions outside the lock.
     */
    suspend fun activeSnapshot(): List<P2pSession> = mutex.withLock {
        byPeer.values.toList()
    }

    /**
     * Atomically detach every public/active session and pending connector
     * before kit shutdown cancels terminal watchers. Resource close and
     * deferred completion happen outside [mutex] in [SessionManager].
     */
    suspend fun drainForShutdown(): SessionShutdownSnapshot = mutex.withLock {
        val sessionsToClose = mutableListOf<P2pSession>()
        fun addByIdentity(candidate: P2pSession) {
            if (sessionsToClose.none { it === candidate }) sessionsToClose += candidate
        }
        _sessions.value.forEach(::addByIdentity)
        byPeer.values.forEach(::addByIdentity)
        val pendingToFail = pending.values.toList()
        byPeer.clear()
        directionByPeer.clear()
        pending.clear()
        publishSessions(emptyList())
        publishRegistrationSnapshotLocked()
        checkInvariants("drainForShutdown")
        SessionShutdownSnapshot(sessionsToClose, pendingToFail)
    }

    /**
     * Lock-free lookup of a session's most recently published registration. Read by
     * [P2pSessionImpl.routeEvents] before each `Message` emit to detect
     * zombie emissions — sessions still pumping messages into the public
     * incoming flow after they've been evicted/replaced in the store.
     *
     * It does NOT take [mutex]. It reads an immutable map
     * published under the same mutex as every [byPeer] mutation, so the
     * snapshot may be briefly stale but can never race a mutable-map write.
     * [P2pSessionImpl] does not enforce the result until registration has
     * committed, eliminating the false detached classification window for a
     * newly constructed session.
     */
    fun registrationOf(session: P2pSession): SessionRegistration {
        val current = registrationSnapshot.value[session.peer.id]
        val visible = visibleByIdSnapshot.value[session.id] === session
        return SessionRegistration(
            activeSessionId = current?.id,
            isInPublicList = visible
        )
    }

    /**
     * Structural-invariant check run at the end of every mutation method
     * while [mutex] is still held. A violation means the store has reached
     * a state the design considers impossible — in production
     * ([strictInvariants] `false`) it is surfaced as a loud `logger.warn`,
     * NOT a `check()` crash: a published library must not bring down the
     * host app's process over a bookkeeping inconsistency (see the
     * log-don't-crash comment in the body). Test harnesses opt into
     * [strictInvariants] `true`, which turns a detected violation into an
     * [IllegalStateException] so regressions fail loudly instead of
     * vanishing into a NoOp logger (#19).
     * AUDIT-2026-06: this KDoc previously demanded an unconditional crash,
     * contradicting the deliberate log-only production implementation below.
     *
     * Invariants (all evaluated under [mutex], so the state is stable):
     *
     *  - **I-store-membership**: every active byPeer entry appears in the
     *    published sessions list. The reverse is not required — a session
     *    in the list but not in byPeer is a terminal session whose
     *    per-session terminal watcher has not yet run `removeIfMatches`.
     *  - **I-store-uniqueness**: no duplicate session *instance* in the
     *    published sessions list. (Per-peer uniqueness is NOT asserted
     *    here — a brief window may legitimately contain one terminal and
     *    one fresh session for the same peer, evicted within the same
     *    mutation; the filter-then-add pattern in [tryRegister] removes
     *    both staleness windows the public list ever exhibited.)
     *
     * [ASSERT_INVARIANTS] remains enabled in shipped builds. A warning
     * requires investigation of the mutation ordering or invariant, not
     * disabling the check (see the companion constant's KDoc).
     */
    private fun checkInvariants(site: String) {
        if (!ASSERT_INVARIANTS) return
        val visible = _sessions.value
        val visibleById = HashMap<String, P2pSession>(visible.size * 2)
        for (entry in visible) visibleById[entry.id] = entry
        if (!byPeer.values.all { entry -> visibleById[entry.id] === entry }) {
            reportViolation(
                "SessionStore[$site] INVARIANT: active byPeer entry missing from published sessions list. " +
                    "byPeer.size=${byPeer.size} visible.size=${visible.size}"
            )
        }
        if (directionByPeer.keys != byPeer.keys) {
            reportViolation(
                "SessionStore[$site] INVARIANT: direction keys differ from active session keys. " +
                    "directions=${directionByPeer.size} byPeer=${byPeer.size}"
            )
        }
        val seenById = HashMap<String, P2pSession>(visible.size * 2)
        var duplicateInstances = 0
        for (s in visible) {
            val prev = seenById.put(s.id, s)
            if (prev === s) {
                duplicateInstances++
            } else if (prev != null && visible.count { it === s } > 1) {
                duplicateInstances++
            }
        }
        if (duplicateInstances != 0) {
            reportViolation(
                "SessionStore[$site] INVARIANT: duplicate session instance in published list (size=${visible.size})"
            )
        }
    }

    /**
     * Dispatch for a detected invariant violation.
     *
     * Log-don't-crash in production: an invariant violation is a serious
     * bug, but a published library must not bring down the host app's
     * process over a bookkeeping inconsistency. We surface it loudly via
     * the logger so it is caught in testing/diagnostics without an
     * in-the-field crash. Under [strictInvariants] (test suites, #19) the
     * same message throws instead, so a regression cannot pass silently
     * through a NoOp logger.
     */
    private fun reportViolation(message: String) {
        if (strictInvariants) error(message)
        logger.warn(message)
    }

    /**
     * TEST-ONLY seam (#19) — never call from production code.
     *
     * The public mutators are designed to *maintain* the invariants, so a
     * genuine violation cannot be manufactured through them. This method
     * forces a known-bad state — an active [byPeer] entry deliberately left
     * out of the published [sessions] list (violates **I-store-membership**)
     * — and then runs [checkInvariants], letting tests assert the
     * enforcement itself: throw under [strictInvariants], warn otherwise.
     */
    internal suspend fun forceInvariantViolationForTest(session: P2pSession): Unit = mutex.withLock {
        byPeer[session.peer.id] = session
        directionByPeer[session.peer.id] = SessionDirection.Outgoing
        publishRegistrationSnapshotLocked()
        // Deliberately NOT added to _sessions — that is the violation.
        checkInvariants("forceInvariantViolationForTest")
    }

    private fun publishRegistrationSnapshotLocked() {
        registrationSnapshot.value = immutableMapSnapshot(byPeer)
    }

    private fun publishSessions(sessions: Iterable<P2pSession>) {
        val list = immutableListSnapshot(sessions)
        _sessions.value = list
        val byId = LinkedHashMap<String, P2pSession>(list.size)
        for (session in list) byId[session.id] = session
        visibleByIdSnapshot.value = immutableMapSnapshot(byId)
    }

    companion object {
        val ACTIVE_STATES: Set<ConnectionState> = setOf(
            ConnectionState.Connecting,
            ConnectionState.Handshaking,
            ConnectionState.Connected,
            ConnectionState.Reconnecting
        )

        /**
         * Keep structural checks enabled in every build: they diagnose
         * publication/ownership divergence that otherwise appears as a
         * missing or duplicate session. A reported benign ordering needs
         * evidence and a corrected invariant or mutation, not a disabled
         * safety check. This is not a temporary release-milestone gate.
         *
         * [strictInvariants] changes violation handling (throw instead of
         * warn), never whether the invariant is evaluated.
         */
        private const val ASSERT_INVARIANTS = true
    }
}

private enum class SessionDirection {
    Incoming,
    Outgoing;

    companion object {
        fun from(isIncoming: Boolean): SessionDirection = if (isIncoming) Incoming else Outgoing
    }
}

/** Outcome of [SessionStore.startOrJoin]; drives the outgoing `connect()` flow. */
internal sealed class ConnectDecision {
    data class Existing(val session: P2pSession) : ConnectDecision()
    data class JoinPending(val deferred: CompletableDeferred<P2pSession>) : ConnectDecision()
    data class BecomeConnector(val deferred: CompletableDeferred<P2pSession>) : ConnectDecision()
}

/** Outcome of [SessionStore.tryRegister]; drives the post-registration routing. */
internal sealed class RegisterOutcome {
    data class Accepted(val session: P2pSession) : RegisterOutcome()
    data class Replaced(val winner: P2pSession, val loser: P2pSession) : RegisterOutcome()
    data class Rejected(val winner: P2pSession, val loser: P2pSession) : RegisterOutcome()

    /**
     * AUDIT-2026-07 (SEC-1, decision #9a): a net-new INCOMING session was
     * refused because the total-active-session bound is reached. [session]
     * was never added to the store; the caller closes it and does not
     * surface it on `incomingSessions`.
     */
    data class RefusedAtCapacity(val session: P2pSession) : RegisterOutcome()
}

internal data class SessionShutdownSnapshot(
    val sessions: List<P2pSession>,
    val pending: List<CompletableDeferred<P2pSession>>
)
