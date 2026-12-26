package dev.p2pkit.core.internal

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.FileTransferFailureKind
import dev.p2pkit.core.FileTransferPhase
import dev.p2pkit.core.KeepAliveConfig
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.P2pSessionProfile
import dev.p2pkit.core.PayloadLease
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.core.ProtectedRouteStatus
import dev.p2pkit.core.Retryability
import dev.p2pkit.core.SessionConnectionInfo
import dev.p2pkit.core.SessionFailure
import dev.p2pkit.core.SessionFailureKind
import dev.p2pkit.core.internal.security.ReconnectTransportRetirement
import dev.p2pkit.core.internal.security.SecureTerminalFailureSource
import dev.p2pkit.core.protocol.P2pProtocol
import dev.p2pkit.core.protocol.ProtocolEvent
import dev.p2pkit.core.protocol.ProtocolSessionState
import dev.p2pkit.core.transfer.FileTransferConfig
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import dev.p2pkit.core.transfer.PreparedFileSource
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.RawSource
import kotlin.random.Random

/**
 * Hook into [P2pSessionImpl] that drives reconnect attempts when the
 * underlying connection dies. Wired by [SessionManager] for outgoing sessions
 * when [dev.p2pkit.core.ReconnectPolicy.Enabled] is configured.
 *
 * Implementations run their retry loop on the session's coroutine scope, so
 * `session.close()` and `kit.stop()` cancel the loop automatically.
 */
internal interface ReconnectHandler {
    suspend fun onConnectionLost(session: P2pSessionImpl)

    /**
     * Called synchronously before publishing `Reconnecting`, under the
     * connection lock and before the retry loop is launched. Snapshot any
     * "wake early on network recovery" baseline before state observers can
     * trigger recovery; they do not acquire this lock. A path-Satisfied signal
     * delivered after publication must remain pending even if the async retry
     * loop has not started. Default: no-op.
     */
    fun onWillReconnect() {}
}

/**
 * SessionStore-side view of "is this session still the one we publish?"
 * Used by [P2pSessionImpl.routeEvents] to detect zombie emissions —
 * messages emitted to the public `incoming` flow while [SessionStore] has
 * already evicted or replaced this session in its byPeer map / published
 * sessions StateFlow.
 *
 * Read from immutable snapshots published by [SessionStore]. The caller
 * only enforces this result after its own registration transaction commits;
 * before that point the session is intentionally absent from the store.
 */
internal data class SessionRegistration(
    /**
     * Session id currently in SessionStore's byPeer map for this peer, or
     * `null` if there is no entry. Equal to the calling session's `id`
     * when this session is the registered one.
     */
    val activeSessionId: String?,
    /** True iff this exact session instance is still in SessionStore's published sessions list. */
    val isInPublicList: Boolean
)

/**
 * Concrete [P2pSession] backed by a [RawConnection]. The connection can be
 * swapped via [rearmWith] when a [ReconnectHandler] re-establishes the link
 * after a transient failure — the public [P2pSession] identity (and any flows
 * the app subscribed to) survives the swap.
 *
 * The session serializes outbound writes through a [Mutex] (concurrent `send`
 * calls never produce interleaved frames). Inbound events arrive on the
 * current epoch's [events] channel — DATA → [incoming], PING → reply with
 * PONG, PONG → reset keep-alive deadline, CLOSE → clean close (no retry),
 * ERROR → connection-lost (eligible for retry).
 */
internal class P2pSessionImpl(
    override val id: String,
    override val peer: Peer,
    override val peerIdentity: PeerIdentity = PeerIdentity(peer.id),
    initialConnection: RawConnection,
    initialEvents: ReceiveChannel<ProtocolEvent>,
    initialReaderJob: Job? = null,
    initialProtocolState: ProtocolSessionState = ProtocolSessionState.legacy(),
    private val protocol: P2pProtocol,
    private val parentScope: CoroutineScope,
    private val keepAlive: KeepAliveConfig,
    private val clock: () -> Long,
    private val monotonicClock: () -> Long = clock,
    private val logger: P2pLogger,
    private val fileTransferConfig: FileTransferConfig = FileTransferConfig(),
    private val random: Random = Random.Default,
    /**
     * Optional best-effort lookup of this session's registration state in
     * the owning SessionManager. Wired by SessionManager itself; `null`
     * for stand-alone tests that don't go through a SessionManager. When
     * present, [routeEvents] consults it before every `Message` emit after
     * registration commits and drops the message if this session is no
     * longer published. Before commit, absence from the store is expected
     * and must not be mistaken for detachment.
     */
    private val lookupRegistration: ((P2pSession) -> SessionRegistration)? = null,
    private val beforeApplicationMessageEmitForTest: (suspend (P2pMessage) -> Unit)? = null,
    private val afterTerminalClaimForTest: (suspend () -> Unit)? = null,
    private val afterTerminalStatePublishedForTest: (suspend () -> Unit)? = null,
    private val applicationDeliveryCloseTimeoutMillis: Long = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
    private val afterApplicationDeliveryDrainForTest: (suspend () -> Unit)? = null,
    private val beforeRearmRawCloseForTest: (suspend () -> Unit)? = null,
    private val cleanupClock: () -> Long = ::monotonicTimeMillis,
    private val cleanupOperationDispatcher: CoroutineDispatcher = blockingCleanupDispatcher(),
    private val cleanupDeadlineDispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val sessionProfile: P2pSessionProfile? = null,
    internal val admittedAs: PeerAdmission = PeerAdmission.Trusted
) : P2pSession {

    init {
        require(applicationDeliveryCloseTimeoutMillis > 0L) {
            "applicationDeliveryCloseTimeoutMillis must be > 0"
        }
    }

    internal val usesAuthenticatedFileTransfer: Boolean
        get() = protocolState.secure

    private val sessionJob = SupervisorJob(parent = parentScope.coroutineContext[Job])
    private val scope = CoroutineScope(parentScope.coroutineContext + sessionJob)

    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()

    private val _connectionInfo = MutableStateFlow(SessionConnectionInfo(1))
    override val connectionInfo: StateFlow<SessionConnectionInfo> = _connectionInfo.asStateFlow()

    internal fun recordFailure(kind: SessionFailureKind, retryable: Boolean = false) {
        while (true) {
            val previous = _connectionInfo.value
            if (_connectionInfo.compareAndSet(previous, previous.copy(lastFailure = SessionFailure(kind, retryable)))) {
                return
            }
        }
    }

    override val admission: PeerAdmission get() = admittedAs

    @kotlin.concurrent.Volatile
    internal var protectedRoute: ProtectedRouteLease? = null

    @kotlin.concurrent.Volatile
    internal var unprotectedRouteStatus: ProtectedRouteStatus = ProtectedRouteStatus.Unsupported

    @kotlin.concurrent.Volatile
    internal var retireProtectedRoute: (() -> Unit)? = null

    override val protectedRouteStatus: ProtectedRouteStatus
        get() = protectedRoute?.status ?: unprotectedRouteStatus

    private fun requireLiveAdmission() {
        val current = sessionProfile?.decide(peerIdentity) ?: return
        // Approval may be delivered over the OLD quarantined channel. Its captured admission and
        // 4 KiB binary-only limit do not change; normal traffic still requires fresh authentication.
        if (current == PeerAdmission.Rejected ||
            (admittedAs == PeerAdmission.Trusted && current != PeerAdmission.Trusted)
        ) {
            throw P2pError.AuthorizationRejected("Live admission changed; a new authenticated session is required")
        }
    }

    private val _incoming = MutableSharedFlow<P2pMessage>(replay = 0)
    override val incoming: SharedFlow<P2pMessage> = _incoming.asSharedFlow()

    /* Protocol control never waits for an application collector. */
    private val applicationMessages = ApplicationMessageQueue(
        maxMessages = sessionProfile?.maxQueuedMessagesPerSession ?: MAX_QUEUED_APPLICATION_MESSAGES,
        maxBytes = sessionProfile?.maxQueuedBytesPerSession ?: MAX_QUEUED_APPLICATION_BYTES
    )
    private val applicationMessageQueueLock = Mutex()
    private val applicationEmissionMutex = Mutex()
    private var applicationDeliveryJob: Job? = null
    private val registrationCommitted = MutableStateFlow(false)

    private val sendMutex = Mutex()
    private val lastPongAt = MutableStateFlow(monotonicClock())

    /**
     * Lock guarding [connection], [events], [readerJob], [epochJob], [epochToken],
     * [reconnectEpisode], and the [_state] transitions driven by connection loss. Held briefly during
     * [rearmWith] and the `onConnectionLost` decision.
     */
    private val connectionLock = Mutex()

    /** The one diagnostic timer for the current reconnect episode; guarded by [connectionLock]. */
    private var reconnectEpisode: ReconnectEpisode? = null

    /**
     * Non-null while one terminal transition owns the interval between its
     * final epoch/state decision and terminal-state publication. Guarded by
     * [connectionLock]. Reconnect, local close, and new public writes must not
     * mutate or use the epoch once a terminal owner has claimed it.
     */
    private var terminalTransitionClaim: Any? = null

    /**
     * Retained owners, guarded by [connectionLock]. Followers reuse the original
     * budget and result even after terminal-state publication. A follower's
     * pending observation never completes or replaces the owner's result.
     */
    private var localCloseOwner: SessionCloseOwner? = null
    private var terminalCleanupOwner: SessionCloseOwner? = null

    private var connection: RawConnection = initialConnection
    private var events: ReceiveChannel<ProtocolEvent> = initialEvents
    private var readerJob: Job? = initialReaderJob
    private var protocolState: ProtocolSessionState = initialProtocolState
    private var epochToken: ConnectionEpochToken = ConnectionEpochToken()

    /**
     * Job that owns this epoch's [routeEvents] and [keepAliveLoop]. Cancelled
     * on rearm so the new epoch starts cleanly; cancelled on close so the
     * loops exit when the session is torn down.
     */
    private var epochJob: CompletableJob? = null

    /** Serializes reconnect adoption without holding [connectionLock] across cleanup. */
    private val rearmLock = Mutex()

    /**
     * Wired by [SessionManager] for outgoing sessions when
     * [dev.p2pkit.core.ReconnectPolicy.Enabled] is configured. Null for
     * incoming sessions or when the policy is `Disabled`.
     */
    internal var reconnectHandler: ReconnectHandler? = null

    private val fileTransferDispatcherLazy = lazy {
        FileTransferDispatcher(
            sessionId = id,
            remotePeer = peer,
            protocol = protocol,
            getConnection = { connection },
            getProtocolState = { protocolState },
            sendMutex = sendMutex,
            config = fileTransferConfig,
            scope = scope,
            random = random,
            logger = logger,
            monotonicClock = cleanupClock
        )
    }
    private val fileTransferDispatcher: FileTransferDispatcher get() = fileTransferDispatcherLazy.value

    @Deprecated("Observe pendingFileOffers")
    override val incomingFiles: SharedFlow<P2pFileOffer>
        get() = fileTransferDispatcher.incomingFiles

    override val pendingFileOffers: StateFlow<List<P2pFileOffer>>
        get() = fileTransferDispatcher.pendingFileOffers

    fun start() {
        check(applicationDeliveryJob == null) { "Session $id was already started" }
        // Establish file-transfer admission before any protocol event or
        // terminal transition can run. A terminal owner can then always seal
        // this dispatcher; no late lazy initialization can escape closeAll.
        fileTransferDispatcherLazy.value
        applicationDeliveryJob = scope.launch { deliverApplicationMessages() }
        startEpoch()
    }

    internal fun markRegistrationCommitted() {
        registrationCommitted.value = true
    }

    private fun startEpoch() {
        val job = SupervisorJob(parent = sessionJob)
        epochJob = job
        val epochScope = CoroutineScope(scope.coroutineContext + job)
        // Capture the current connection ref once so all epoch-bound loops act on
        // the same epoch's connection. Rearm replaces `connection` and
        // cancels the epoch; new loops then see the new ref.
        val epochConnection = connection
        val epoch = ConnectionEpoch(epochConnection, readerJob, job, epochToken)
        lastPongAt.value = monotonicClock()
        epochScope.launch { routeEvents(events, epoch) }.invokeOnCompletion {
            epoch.epochToken.eventsFinished.complete(Unit)
        }
        epochScope.launch { keepAliveLoop(epochConnection, epoch) }
        // Keep liveness enforcement independent of outbound writes. A peer
        // that stops draining its socket can park another holder of
        // sendMutex; the PONG deadline must still be evaluated while that
        // writer is suspended.
        epochScope.launch { pongDeadlineWatchdog(epoch) }
        epochScope.launch { observeSecureTerminalFailure(epochConnection, epoch) }
        epochScope.launch { observeRawState(epochConnection, epoch) }
    }

    private suspend fun observeSecureTerminalFailure(
        epochConnection: RawConnection,
        epoch: ConnectionEpoch
    ) {
        val source = epochConnection as? SecureTerminalFailureSource ?: return
        val failure = source.terminalFailure.first { it != null } ?: return
        transitionForSecureFailure(failure, epoch)
    }

    private suspend fun transitionForSecureFailure(
        failure: P2pError,
        epoch: ConnectionEpoch
    ) {
        val (kind, reason) = when (failure) {
            is P2pError.AuthenticationFailed ->
                FileTransferFailureKind.AUTHENTICATION to failure.reason
            is P2pError.ProtocolError ->
                FileTransferFailureKind.TRANSFER_PROTOCOL to failure.reason
            else -> error("Unsupported secure terminal failure: ${failure::class.simpleName}")
        }
        transitionToTerminal(
            target = ConnectionState.Failed,
            cause = reason,
            fileFailureKind = kind,
            fileRetryability = Retryability.NOT_RETRYABLE,
            expectedEpoch = epoch,
            sessionFailure = if (kind == FileTransferFailureKind.AUTHENTICATION) {
                SessionFailureKind.Authentication
            } else SessionFailureKind.Protocol
        )
    }

    /**
     * Watches the underlying [RawConnection.state] and triggers
     * [onConnectionLost] the moment it transitions to `Closed` or `Failed`
     * while our session is still `Connected`. Before this loop existed the
     * session's authoritative source for "connection died" was either:
     *   (a) the read flow ending (which fires from `routeEvents` when the
     *       protocol's event channel closes — depends on the OS surfacing
     *       a receive error, which can lag a real outage), or
     *   (b) the keep-alive PING send failing or PONG timing out (worst
     *       case one full `pingIntervalMillis` after the break).
     *
     * On iOS specifically, an `nw_connection_send` error sets `closed=true`
     * + `_state = Closed` synchronously in the send completion handler.
     * Without this observer, `session.state` would still report Connected
     * for up to a ping interval; users see "messages sent successfully" in
     * the UI logic but the bytes never reach the wire.
     *
     * Once raw goes to a terminal state we only act if our own state is
     * still `Connected`. If we're already `Closing`, `Reconnecting`, or
     * a terminal state, [onConnectionLost] short-circuits inside its mutex.
     *
     * AUDIT-2026-07 (SES-1): before classifying on the raw state alone, this
     * observer defers for a bounded window so [routeEvents] can classify from
     * the protocol events that are already buffered. The transports collapse
     * remote EOF and a read failure into the same signature (read flow
     * completes normally, raw state flips to `Closed`), so the raw state by
     * itself cannot distinguish a clean goodbye from an abrupt loss — but
     * ordering can: a CLOSE frame is parsed and buffered into the events
     * channel strictly *before* the read flow completes, so by the time the
     * raw state flips, any CLOSE that will ever arrive is already queued
     * ahead of the channel close. Within the window, [routeEvents] latches
     * the deterministic outcome (CLOSE frame → clean `Closed` via
     * [markCleanlyClosed]; completion without CLOSE → [onConnectionLost]).
     * The raw-only fallback after the window stays load-bearing for
     * send-side-only failures where the read side lags (e.g. an iOS send
     * error flips the raw state synchronously) — the case this observer was
     * built for.
     */
    private suspend fun observeRawState(
        epochConnection: RawConnection,
        epoch: ConnectionEpoch
    ) {
        epochConnection.state.collect { rawState ->
            when (rawState) {
                ConnectionState.Closed, ConnectionState.Failed -> {
                    if (_state.value == ConnectionState.Connected) {
                        val secureFailure =
                            (epochConnection as? SecureTerminalFailureSource)
                                ?.terminalFailure?.value
                        if (secureFailure != null) {
                            transitionForSecureFailure(secureFailure, epoch)
                            return@collect
                        }
                        // AUDIT-2026-07 (SES-1): bounded deferral to the
                        // protocol-event classification (see KDoc above).
                        // withTimeoutOrNull swallows only its own timeout;
                        // a real CancellationException still propagates.
                        withTimeoutOrNull(RAW_TERMINAL_CLASSIFICATION_GRACE_MS) {
                            _state.first { it != ConnectionState.Connected }
                        }
                        if (_state.value == ConnectionState.Connected && epoch.readerJob?.isCompleted == true) {
                            // The reader already finished emitting any buffered CLOSE frame and closed
                            // the events channel; give routeEvents bounded time to drain it under load
                            // so a busy dispatcher cannot turn a received CLOSE into terminal Failed.
                            withTimeoutOrNull(SESSION_RESOURCE_CLOSE_TIMEOUT_MS) {
                                _state.first { it != ConnectionState.Connected }
                            }
                        }
                        if (_state.value == ConnectionState.Connected) {
                            val delayedSecureFailure =
                                (epochConnection as? SecureTerminalFailureSource)
                                    ?.terminalFailure?.value
                            if (delayedSecureFailure != null) {
                                transitionForSecureFailure(delayedSecureFailure, epoch)
                            } else {
                                onConnectionLost("raw connection -> $rawState", expectedEpoch = epoch)
                            }
                        }
                    }
                }
                else -> { /* Connecting / Connected / Handshaking — wait */ }
            }
        }
    }

    /**
     * AUDIT-2026-07 (API-2, decision #12a): typed-error contract at the
     * public [send]/[sendFile] boundary. [CancellationException] and
     * already-typed [P2pError]s pass through as-is; any other [Throwable] —
     * raw platform write failures (JVM/Android `IOException` including the
     * 30 s write-watchdog timeout, iOS `nw_connection` failure shapes),
     * internal state exceptions, argument-validation errors — is wrapped in
     * [P2pError.ConnectionFailed] with the original exception preserved as
     * the error's `cause`.
     *
     * The wrap lives here, at the public boundary, and NOT in
     * `DefaultP2pProtocol.writeFrame`: internal callers (keep-alive
     * PING/PONG, the file-transfer dispatcher, the best-effort CLOSE sender)
     * keep seeing the raw exceptions their classification logic expects.
     * Because this is commonMain, the contract is identical on JVM, Android,
     * and iOS.
     */
    private inline fun <T> typedSendBoundary(operation: String, block: () -> T): T =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: P2pError) {
            throw e
        } catch (e: Throwable) {
            throw P2pError.ConnectionFailed(
                "$operation failed on session $id: ${e.message ?: e::class.simpleName}"
            ).also { it.underlying = e }
        }

    private inline fun <T> typedFileTransferBoundary(block: () -> T): T =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: P2pError) {
            throw e
        } catch (e: Throwable) {
            val invalidMetadata = e is IllegalArgumentException
            throw P2pError.FileTransferFailed(
                kind = if (invalidMetadata) {
                    FileTransferFailureKind.INVALID_METADATA
                } else {
                    FileTransferFailureKind.TRANSPORT
                },
                phase = FileTransferPhase.OFFER,
                retryability = if (invalidMetadata) {
                    Retryability.NOT_RETRYABLE
                } else {
                    Retryability.RETRY_NEW_SESSION
                },
                transferId = null,
                reason = (
                    "sendFile failed on session $id: " +
                        (e.message ?: e::class.simpleName ?: "unknown failure")
                            .take(MAX_TRANSFER_FAILURE_REASON_CHARS)
                    ).take(MAX_TRANSFER_FAILURE_REASON_CHARS)
            ).also { it.underlying = e }
        }

    override suspend fun send(message: P2pMessage) {
        sendOnGeneration(message, expectedGeneration = null)
    }

    override suspend fun sendAtGeneration(message: P2pMessage, generation: Long) {
        if (generation <= 0) throw P2pError.ConnectionFailed("An observed positive generation is required")
        sendOnGeneration(message, generation)
    }

    private suspend fun sendOnGeneration(message: P2pMessage, expectedGeneration: Long?) {
        requireLiveAdmission()
        val target = connectedProtocolTarget("send", expectedGeneration)
        // AUDIT-2026-07 (API-2): see [typedSendBoundary].
        typedSendBoundary("send") {
            sendMutex.withLock {
                ensureProtocolTargetActive(target, "send")
                requireLiveAdmission() // A revoked profile may have waited behind another write.
                protocol.sendMessage(target.connection, message, target.protocolState)
            }
        }
    }

    private suspend fun connectedProtocolTarget(
        operation: String, expectedGeneration: Long? = null,
    ): ProtocolTarget = connectionLock.withLock {
        if (_state.value != ConnectionState.Connected || terminalTransitionClaim != null) {
            throw P2pError.ConnectionFailed("Session $id is ${_state.value}; cannot $operation")
        }
        if (expectedGeneration != null && _connectionInfo.value.generation != expectedGeneration) {
            throw P2pError.ConnectionFailed("Session $id changed connection generation before $operation")
        }
        ProtocolTarget(connection, protocolState, epochToken)
    }

    private suspend fun ensureProtocolTargetActive(target: ProtocolTarget, operation: String) {
        connectionLock.withLock {
            if (
                _state.value != ConnectionState.Connected ||
                terminalTransitionClaim != null ||
                epochToken !== target.epochToken
            ) {
                throw P2pError.ConnectionFailed(
                    "Session $id changed connection epoch before $operation could write"
                )
            }
        }
    }

    @Deprecated(
        "Legacy protocol-v1 transfer only; use sendFile(name, mimeType, PreparedFileSource)"
    )
    override suspend fun sendFile(
        name: String,
        sizeBytes: Long,
        mimeType: String?,
        source: RawSource
    ): P2pFileTransfer {
        ensureFileTransferCanStart()
        // Ownership-on-throw
        // contract is documented on [P2pSession.sendFile]: local validation
        // refusals leave [source] caller-owned and open; once the dispatcher
        // starts its registration transaction, throws close it via the
        // handle's terminal transition (FIL-1 close-once guard).
        return typedFileTransferBoundary {
            fileTransferDispatcher.sendFile(name, sizeBytes, mimeType, source)
        }
    }

    override suspend fun sendFile(
        name: String,
        mimeType: String?,
        source: PreparedFileSource
    ): P2pFileTransfer {
        ensureFileTransferCanStart()
        return typedFileTransferBoundary {
            fileTransferDispatcher.sendPreparedFile(name, mimeType, source)
        }
    }

    private suspend fun ensureFileTransferCanStart() {
        if (sessionProfile != null) {
            throw P2pError.FileTransferFailed(
                kind = FileTransferFailureKind.UNSUPPORTED_FEATURE,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = null,
                reason = "File transfer is disabled by the restricted session profile"
            )
        }
        val unavailable = connectionLock.withLock {
            if (_state.value == ConnectionState.Connected && terminalTransitionClaim == null) {
                null
            } else {
                _state.value
            }
        }
        if (unavailable != null) {
            throw P2pError.FileTransferFailed(
                kind = FileTransferFailureKind.REMOTE_DISCONNECTED,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.RETRY_NEW_SESSION,
                transferId = null,
                reason = "Session $id is $unavailable or terminating; cannot send file"
            )
        }
    }

    override suspend fun close() {
        // Account time before lock admission, but only the winning owner may
        // latch this budget. Later calls never receive a fresh close deadline.
        val candidate = SessionCloseOwner(newCleanupBudget())
        var ownsLocalClose = false
        var joiningRemoteTerminal = false
        var localCloseEpoch: ConnectionEpoch? = null
        var reconnectWatchdogToCancel: Job? = null
        val owner = connectionLock.withLock {
            localCloseOwner ?: terminalCleanupOwner?.also {
                joiningRemoteTerminal = true
            } ?: candidate.also {
                check(terminalTransitionClaim == null) { "Terminal claim has no cleanup owner" }
                reconnectWatchdogToCancel = detachReconnectWatchdogLocked()
                _state.value = ConnectionState.Closing
                localCloseEpoch = ConnectionEpoch(connection, readerJob, epochJob, epochToken)
                localCloseOwner = it
                ownsLocalClose = true
            }
        }
        if (ownsLocalClose) retireProtectedRoute?.invoke()
        reconnectWatchdogToCancel?.cancel()
        if (!ownsLocalClose) {
            val observed = owner.budget.await(owner.completion, SESSION_CLOSE_BUDGET_MS)
            val issues = when (observed) {
                is BoundedOperationResult.Success -> observed.value.toMutableList()
                else -> mutableListOf(checkNotNull(observed.sessionCleanupIssue("session $id close transaction")))
            }
            if (joiningRemoteTerminal && observed is BoundedOperationResult.Success) {
                // The remote owner runs in a session child: it must not join
                // its own runtime. Public observers may join after its retained
                // terminal result, using only that same budget's remainder.
                owner.budget.join(sessionJob, SESSION_RUNTIME_CLOSE_TIMEOUT_MS)
                    .sessionCleanupIssue("session $id runtime")?.let(issues::add)
            }
            if (issues.isNotEmpty()) throw cleanupError("session $id close", issues)
            return
        }

        var cleanupIssues: List<CleanupIssue> = emptyList()
        withContext(NonCancellable) {
            try {
                // Preserve the immediate best-effort CLOSE opportunity. It
                // cannot be preempted while a host callback blocks inline;
                // once suspended, only the wait consumes a bounded allowance.
                // Rearm retirement ends that opportunity for this exact epoch.
                val closingEpoch = checkNotNull(localCloseEpoch)
                val rawCloseStarted = closingEpoch.epochToken.rawCloseStarted
                val closeSend = if (rawCloseStarted.isCompleted) {
                    null
                } else {
                    scope.launch(start = CoroutineStart.UNDISPATCHED) {
                        runCatching {
                            sendMutex.withLock {
                                if (!rawCloseStarted.isCompleted) {
                                    protocol.sendClose(closingEpoch.connection)
                                }
                            }
                        }
                    }
                }
                if (closeSend != null) {
                    owner.budget.waitFor(
                        CLOSE_FRAME_TIMEOUT_MS,
                        { closeSend.isCompleted || rawCloseStarted.isCompleted }
                    ) {
                        select<Unit> {
                            closeSend.onJoin { }
                            rawCloseStarted.onAwait { }
                        }
                    }
                }

                val issues = transitionToTerminal(
                    ConnectionState.Closed,
                    "user close()",
                    fileFailureKind = FileTransferFailureKind.TRANSPORT,
                    fileRetryability = Retryability.NOT_RETRYABLE,
                    allowFromClosing = true,
                    cleanupBudget = owner.budget
                ).toMutableList()
                closeSend?.cancel()

                // Cancellation is mandatory even when no join allowance is
                // left. No independent worker is needed merely to observe a job.
                sessionJob.cancel()
                owner.budget.join(sessionJob, SESSION_RUNTIME_CLOSE_TIMEOUT_MS)
                    .sessionCleanupIssue("session $id runtime")?.let(issues::add)
                cleanupIssues = issues
                logCleanupIssues(logger, "session $id close", issues)
                owner.completion.complete(issues)
            } catch (failure: Throwable) {
                owner.completion.completeExceptionally(failure)
                throw failure
            }
        }

        // Committed teardown cannot strand Closing, but cancellation of its
        // initiating caller still propagates unchanged after the transaction.
        currentCoroutineContext().ensureActive()
        if (cleanupIssues.isNotEmpty()) throw cleanupError("session $id close", cleanupIssues)
    }

    private fun newCleanupBudget(timeoutMillis: Long = SESSION_CLOSE_BUDGET_MS): SessionCleanupBudget =
        SessionCleanupBudget(timeoutMillis, cleanupClock, cleanupDeadlineDispatcher)

    /**
     * Retire the lost transport before the production reconnect driver dials.
     * Preserve and drain the old secure/protocol input so a buffered CLOSE or
     * authentication failure wins over retry. No new stream is installed here.
     * Local retirement does not acknowledge the remote store's EOF processing.
     */
    internal suspend fun retireLostEpochBeforeReconnect(): Boolean {
        val captured = connectionLock.withLock {
            if (terminalTransitionClaim != null || _state.value != ConnectionState.Reconnecting) {
                null
            } else {
                ConnectionEpoch(connection, readerJob, epochJob, epochToken)
            }
        } ?: return false
        val budget = newCleanupBudget(SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
        val issue = withContext(NonCancellable) {
            retireOwnedEpochTransport(captured, budget)
                ?: captured.readerJob?.let { reader ->
                    budget.join(reader, SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
                        .sessionCleanupIssue("session $id lost protocol reader")
                }
                ?: budget.await(captured.epochToken.eventsFinished, SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
                    .sessionCleanupIssue("session $id lost protocol events")
        }
        if (issue != null) {
            logCleanupIssues(logger, "session $id reconnect retirement", listOf(issue))
            failRearmCleanupIfCurrent(captured, listOf(issue))
            throw cleanupError("session $id reconnect retirement", listOf(issue))
        }
        currentCoroutineContext().ensureActive()
        return connectionLock.withLock {
            terminalTransitionClaim == null && _state.value == ConnectionState.Reconnecting &&
                epochToken === captured.epochToken && connection === captured.connection &&
                readerJob === captured.readerJob && epochJob === captured.runtimeJob
        }
    }

    private suspend fun retireOwnedEpochTransport(
        epoch: ConnectionEpoch,
        budget: SessionCleanupBudget
    ): CleanupIssue? {
        val secure = epoch.connection as? ReconnectTransportRetirement
            ?: return closeOwnedEpochConnection(epoch, "session $id lost raw connection", budget)
        val token = epoch.epochToken
        val cleanup = token.rawCloseLock.withLock {
            token.transportRetirementCleanup ?: RetainedSessionCleanup(
                operationDispatcher = cleanupOperationDispatcher,
                onFailure = { logger.warn("Retained session $id transport retirement failed", it) }
            ) {
                secure.retireTransportForReconnect()
            }.also {
                token.transportRetirementCleanup = it
                token.rawCloseStarted.complete(Unit)
            }
        }
        cleanup.start()
        return budget.awaitResult(cleanup.completion, SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
            .sessionCleanupIssue("session $id lost secure transport")
    }

    /**
     * Replace the underlying connection after a successful reconnect. The
     * old epoch, protocol reader, transfers, raw stream, and outbound write
     * gate are settled before the new epoch starts. State transitions to
     * [ConnectionState.Connected].
     *
     * No-op if the session was closed concurrently while the caller was
     * dialling the new connection — in that case the freshly-dialled
     * connection is closed and we leave the terminal state alone.
     * Reusing the installed [RawConnection] instance is rejected and fails
     * the session closed because ownership cannot be transferred safely.
     *
     * @return `true` only when this method installed and started the
     *   replacement epoch; `false` when a terminal/concurrent transition won.
     */
    internal suspend fun rearmWith(
        newConnection: RawConnection,
        newEvents: ReceiveChannel<ProtocolEvent>,
        newProtocolState: ProtocolSessionState = ProtocolSessionState.legacy(),
        newReaderJob: Job? = null
    ): Boolean {
        // The reconnect handler is normally single-owner, but make accidental
        // concurrent adoption fail closed without suspending before this method
        // assumes ownership of the replacement connection and reader.
        if (!rearmLock.tryLock()) {
            if (sessionProfile != null) newEvents.cancel()
            closeDetachedEpoch(newConnection, newReaderJob, "concurrent reconnect replacement")
            return false
        }
        var replacementAccepted = false
        var replacementSharesCurrentEpoch = false
        var sendGateAcquired = false
        var reconnectWatchdogToCancel: Job? = null
        try {
            val captured = connectionLock.withLock {
                val s = _state.value
                if (
                    terminalTransitionClaim != null ||
                    s == ConnectionState.Closing ||
                    s == ConnectionState.Closed ||
                    s == ConnectionState.Failed
                ) {
                    null
                } else {
                    ConnectionEpoch(connection, readerJob, epochJob, epochToken)
                }
            } ?: return false

            if (newConnection === captured.connection) {
                replacementSharesCurrentEpoch = true
                val issue = CleanupIssue(
                    resource = "session $id reconnect replacement",
                    cause = IllegalArgumentException(
                        "Reconnect must provide a new RawConnection instance"
                    )
                )
                logCleanupIssues(logger, "session $id reconnect cleanup", listOf(issue))
                failRearmCleanupIfCurrent(captured, listOf(issue))
                throw cleanupError("session $id reconnect cleanup", listOf(issue))
            }

            sessionProfile?.let { profile ->
                val expectedApplicationBytes = if (admittedAs == PeerAdmission.EnrollmentOnly) {
                    4_096
                } else {
                    profile.maxApplicationBytes
                }
                if (newProtocolState.restrictedApplicationBytes != expectedApplicationBytes) {
                    // The manager checks admission before creating the replacement reader. Keep
                    // adoption fail closed too, without retiring the valid current epoch. The
                    // same-raw guard above retains ownership of an invalid aliased replacement.
                    throw P2pError.AuthorizationRejected("Reconnect cannot change the captured application limit")
                }
            }

            // Cleanup happens outside connectionLock. A cancellation-ignoring
            // epoch, protocol reader, or host destination must not prevent a
            // concurrent close() from committing Closing and taking ownership.
            val cleanupIssues = withContext(NonCancellable) {
                val issues = mutableListOf<CleanupIssue>()
                var transferJobs: List<Job>? = null
                var transferTerminalizationSucceeded = true
                captured.runtimeJob?.cancel()
                captured.readerJob?.cancel()
                if (fileTransferDispatcherLazy.isInitialized()) {
                    val beginIssue = captureCleanupIssue(
                        resource = "session $id reconnect file-transfer terminalization",
                        timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                        preserveCancellation = false
                    ) {
                        transferJobs = fileTransferDispatcher.beginCloseAll(
                            "reconnect: connection replaced"
                        )
                    }
                    beginIssue?.let {
                        transferTerminalizationSucceeded = false
                        issues += it
                    }
                }
                beforeRearmRawCloseForTest?.invoke()
                closeOwnedEpochConnection(
                    captured,
                    "session $id replaced raw connection"
                )?.let(issues::add)
                transferJobs.takeIf { transferTerminalizationSucceeded }?.let { jobs ->
                    captureCleanupIssue(
                        resource = "session $id reconnect file-transfer jobs",
                        timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                        preserveCancellation = false
                    ) {
                        fileTransferDispatcher.awaitCloseAll(jobs)
                    }?.let(issues::add)
                }
                captured.runtimeJob?.let { runtime ->
                    captureCleanupIssue(
                        resource = "session $id replaced epoch runtime",
                        timeoutMillis = SESSION_RUNTIME_CLOSE_TIMEOUT_MS,
                        preserveCancellation = false
                    ) {
                        runtime.join()
                    }?.let(issues::add)
                }
                captured.readerJob?.let { reader ->
                    captureCleanupIssue(
                        resource = "session $id replaced protocol reader",
                        timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                        preserveCancellation = false
                    ) {
                        reader.join()
                    }?.let(issues::add)
                }
                issues
            }
            if (cleanupIssues.isNotEmpty()) {
                logCleanupIssues(logger, "session $id reconnect cleanup", cleanupIssues)
                failRearmCleanupIfCurrent(captured, cleanupIssues)
                throw cleanupError("session $id reconnect cleanup", cleanupIssues)
            }

            // A caller cancellation that arrived during committed cleanup is
            // rethrown before a replacement can become observable.
            currentCoroutineContext().ensureActive()

            val sendGateIssue = acquireRearmSendGate()
            if (sendGateIssue != null) {
                logCleanupIssues(logger, "session $id reconnect cleanup", listOf(sendGateIssue))
                failRearmCleanupIfCurrent(captured, listOf(sendGateIssue))
                throw cleanupError("session $id reconnect cleanup", listOf(sendGateIssue))
            }
            sendGateAcquired = true
            // The non-cancellable acquisition above may have outlived its
            // caller. Never publish the replacement for a cancelled attempt.
            currentCoroutineContext().ensureActive()

            val committed = connectionLock.withLock {
                val stateAllowsRearm = _state.value == ConnectionState.Reconnecting ||
                    _state.value == ConnectionState.Connected
                if (terminalTransitionClaim != null ||
                    !stateAllowsRearm ||
                    epochToken !== captured.epochToken ||
                    connection !== captured.connection ||
                    readerJob !== captured.readerJob ||
                    epochJob !== captured.runtimeJob
                ) {
                    false
                } else {
                    connection = newConnection
                    events = newEvents
                    readerJob = newReaderJob
                    protocolState = newProtocolState
                    epochToken = ConnectionEpochToken()
                    // closeAll latches the dispatcher closed. Reopen only in
                    // the same commit that installs a live replacement.
                    if (fileTransferDispatcherLazy.isInitialized()) {
                        fileTransferDispatcher.reopen()
                    }
                    // V0.5.1-RECONNECT-RACE (issue #15): flip to Connected BEFORE
                    // launching the new epoch. `keepAliveLoop` gates its outer
                    // `while` on `_state.value == Connected`; on a multi-thread
                    // dispatcher the launched coroutine can read the field on
                    // another worker before this thread reaches the assignment,
                    // see Reconnecting, exit immediately, and leave the rearmed
                    // session with no liveness watchdog. Next disconnect goes
                    // undetected (Android stuck in Connected).
                    reconnectWatchdogToCancel = detachReconnectWatchdogLocked()
                    _connectionInfo.value = SessionConnectionInfo(_connectionInfo.value.generation + 1)
                    _state.value = ConnectionState.Connected
                    startEpoch()
                    true
                }
            }
            if (!committed) return false
            replacementAccepted = true
        } finally {
            if (sendGateAcquired) sendMutex.unlock()
            if (!replacementAccepted) {
                if (sessionProfile != null) newEvents.cancel()
                if (replacementSharesCurrentEpoch) {
                    closeDetachedReader(newReaderJob, "invalid reconnect replacement")
                } else {
                    closeDetachedEpoch(newConnection, newReaderJob, "discarded reconnect replacement")
                }
            }
            rearmLock.unlock()
            reconnectWatchdogToCancel?.cancel()
        }
        return true
    }

    /**
     * Waits for every outbound operation admitted by the old epoch to leave
     * [sendMutex]. The old raw stream is already closed, so shipped transports
     * unblock their bounded writers. Holding this gate across the swap makes
     * queued old-epoch operations observe the new token and fail before write.
     */
    private suspend fun acquireRearmSendGate(): CleanupIssue? {
        // Mask caller cancellation until ownership of the mutex is known;
        // otherwise prompt-cancellation delivery could acquire the mutex and
        // throw before the caller records that it must unlock it.
        val acquired = withContext(NonCancellable + Dispatchers.Default) {
            sendMutex.acquireWithin(SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
        }
        if (acquired) return null
        return CleanupIssue(
            resource = "session $id replaced outbound writer",
            cause = IllegalStateException(
                "old epoch writer did not release within ${SESSION_RESOURCE_CLOSE_TIMEOUT_MS}ms"
            )
        )
    }

    private suspend fun failRearmCleanupIfCurrent(
        captured: ConnectionEpoch,
        issues: List<CleanupIssue>
    ) {
        transitionToTerminal(
            ConnectionState.Failed,
            "reconnect cleanup incomplete (${issues.size} resource failure(s))",
            expectedEpoch = captured
        )
    }

    private suspend fun closeDetachedEpoch(
        connection: RawConnection,
        readerJob: Job?,
        label: String
    ) {
        withContext(NonCancellable) {
            readerJob?.cancel()
            closeDetachedConnection(connection, label)
            closeDetachedReader(readerJob, label)
        }
    }

    private suspend fun closeDetachedReader(readerJob: Job?, label: String) {
        withContext(NonCancellable) {
            readerJob?.cancel()
            readerJob?.let { reader ->
                captureCleanupIssue(
                    resource = "session $id $label protocol reader",
                    timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                    preserveCancellation = false
                ) {
                    reader.join()
                }?.let { issue ->
                    logCleanupIssues(logger, "session $id reconnect cleanup", listOf(issue))
                }
            }
        }
    }

    /**
     * Close the raw stream at most once for this installed epoch. Reconnect
     * cleanup and terminal cleanup may race after each independently captures
     * the same epoch; the token transfers the single close result between
     * them instead of requiring third-party transports to tolerate duplicates.
     */
    private suspend fun closeOwnedEpochConnection(
        epoch: ConnectionEpoch,
        resource: String,
        budget: SessionCleanupBudget = newCleanupBudget(SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
    ): CleanupIssue? {
        val token = epoch.epochToken
        val cleanup = token.rawCloseLock.withLock {
            token.rawCloseCleanup ?: RetainedSessionCleanup(
                operationDispatcher = cleanupOperationDispatcher,
                onFailure = { logger.warn("Retained $resource cleanup failed", it) }
            ) {
                epoch.connection.close()
            }.also {
                token.rawCloseCleanup = it
                // Commit retirement before any worker or observer can see it.
                // Actual native settlement is a different, retained result.
                token.rawCloseStarted.complete(Unit)
            }
        }
        // Never execute/await native close under the epoch ownership lock.
        // Starting remains mandatory at zero remaining observation allowance.
        cleanup.start()
        val observed = budget.waitFor(
            SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
            { token.rawCloseObservation.isCompleted || cleanup.completion.isCompleted }
        ) {
            select<CleanupIssue?> {
                token.rawCloseObservation.onAwait { it }
                cleanup.completion.onAwait { it.sessionCleanupIssue(resource) }
            }
        }
        val issue = when (observed) {
            is BoundedOperationResult.Success -> observed.value
            else -> observed.sessionCleanupIssue(resource)
        }
        // Only latch an actually settled observation into the shared deferred;
        // a caller-specific budget expiry must not poison sibling observers
        // that still have remaining allowance to observe settlement.
        if (observed is BoundedOperationResult.Success) {
            token.rawCloseObservation.complete(issue)
            return token.rawCloseObservation.await()
        }
        return issue
    }

    private suspend fun closeDetachedConnection(connection: RawConnection, label: String) {
        val issue = withContext(NonCancellable) {
            captureCleanupIssue(
                resource = "session $id $label",
                timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                preserveCancellation = false
            ) {
                connection.close()
            }
        }
        if (issue != null) logCleanupIssues(logger, "session $id reconnect cleanup", listOf(issue))
    }

    /**
     * The single, canonical path to a terminal state. Every transition into
     * [ConnectionState.Closed] or [ConnectionState.Failed] goes through this
     * method, regardless of trigger (user `close()`, remote hangup, PING
     * timeout, reconnect exhaustion, path-loss without a handler). Centralising
     * the transition converts what used to be a 4-way convention — "if you
     * set `_state.value = Failed`, remember to also cancel the epoch, close
     * the connection, and tear down file transfers" — into a structural
     * guarantee: the cleanup happens iff the state flip happens, atomically
     * and in the same place.
     *
     * **Behaviour:**
     *   1. Atomic decision under [connectionLock]: if another terminal owner
     *      or an incompatible state/epoch already won, this call is a no-op.
     *      Otherwise claim the current epoch, cancel application delivery,
     *      and use [applicationEmissionMutex] as the no-post-terminal-message
     *      linearization point before publishing `_state = target`.
     *   2. The cleanup transaction runs in [NonCancellable] context. This matters
     *      because the most common caller path is `onConnectionLost` triggered
     *      by `observeRawState`, whose coroutine runs inside the epoch we're
     *      about to cancel — without [NonCancellable] the cleanup itself
     *      would be cancelled at the first suspension point, leaking the
     *      raw connection and the file-transfer dispatcher.
     *      Resource workers retain ownership independently of the runtime.
     *      Observations share one elapsed budget; an expiry reports pending
     *      work, not cancellation or successful native release.
     *   3. Cleanup order: seal and terminalize file transfers; cancel the
     *      epoch and protocol reader (stops `routeEvents` from emitting to
     *      `_incoming` — guarantees contract C1: no incoming after terminal);
     *      close the raw connection to unblock stalled writers; then join the
     *      cancelled transfer jobs and protocol reader.
     *   4. The runtime invariants at the end aren't paranoia — they document
     *      the post-condition and crash early if a future refactor breaks it.
     *
     * **What this method does NOT do:**
     *   - It does not send a CLOSE frame on the wire. Only `close()` does
     *     that, before calling this method.
     *
     * @param target [ConnectionState.Closed] or [ConnectionState.Failed]
     * @param cause one-line diagnostic string ("user close", "PING timeout",
     *   "reconnect exhausted", "raw connection -> failed", …)
     */
    private suspend fun transitionToTerminal(
        target: ConnectionState,
        cause: String,
        fileFailureKind: FileTransferFailureKind = FileTransferFailureKind.REMOTE_DISCONNECTED,
        fileRetryability: Retryability = Retryability.RETRY_NEW_SESSION,
        allowFromClosing: Boolean = false,
        requiredState: ConnectionState? = null,
        expectedEpoch: ConnectionEpoch? = null,
        cleanupBudget: SessionCleanupBudget? = null,
        sessionFailure: SessionFailureKind? = null
    ): List<CleanupIssue> {
        check(target == ConnectionState.Closed || target == ConnectionState.Failed) {
            "transitionToTerminal: target must be Closed or Failed, got $target"
        }
        val owner = SessionCloseOwner(cleanupBudget ?: newCleanupBudget())
        val claim = Any()
        var terminalEpoch: ConnectionEpoch? = null
        var reconnectWatchdogToCancel: Job? = null
        val claimed = connectionLock.withLock {
            val current = _state.value
            val expectedStillCurrent = expectedEpoch == null ||
                (
                    epochToken === expectedEpoch.epochToken &&
                        connection === expectedEpoch.connection &&
                        readerJob === expectedEpoch.readerJob &&
                        epochJob === expectedEpoch.runtimeJob
                    )
            if (
                terminalTransitionClaim != null ||
                !expectedStillCurrent ||
                (requiredState != null && current != requiredState)
            ) {
                false
            } else if (
                current == ConnectionState.Closed ||
                current == ConnectionState.Failed ||
                (current == ConnectionState.Closing && !allowFromClosing)
            ) {
                false
            } else {
                terminalEpoch = ConnectionEpoch(connection, readerJob, epochJob, epochToken)
                terminalTransitionClaim = claim
                terminalCleanupOwner = owner
                reconnectWatchdogToCancel = detachReconnectWatchdogLocked()
                true
            }
        }
        if (!claimed) return emptyList()
        retireProtectedRoute?.invoke()
        reconnectWatchdogToCancel?.cancel()

        // Once the epoch is claimed, no competing close/rearm/terminal path
        // may mutate it. State publication, resource cleanup, invariant
        // checks, and runtime cancellation form one non-cancellable
        // transaction: a cancellation delivered at any internal boundary
        // cannot leave a terminal public state backed by live resources.
        return withContext(NonCancellable) {
            try {
                afterTerminalClaimForTest?.invoke()
                applicationMessages.close()
                applicationDeliveryJob?.cancel()
                applicationEmissionMutex.withLock {
                    connectionLock.withLock {
                        check(terminalTransitionClaim === claim) {
                            "Terminal transition claim was replaced for session $id"
                        }
                        if (sessionFailure != null) recordFailure(sessionFailure)
                        if (target == ConnectionState.Failed && _connectionInfo.value.lastFailure == null) {
                            recordFailure(
                                when (fileFailureKind) {
                                    FileTransferFailureKind.AUTHENTICATION -> SessionFailureKind.Authentication
                                    FileTransferFailureKind.TRANSFER_PROTOCOL -> SessionFailureKind.Protocol
                                    else -> SessionFailureKind.Transport
                                }
                            )
                        }
                        _state.value = target
                        terminalTransitionClaim = null
                    }
                }
                afterTerminalStatePublishedForTest?.invoke()
                logger.debug("Session $id: terminal → ${target.name} ($cause)")

                val issues = mutableListOf<CleanupIssue>()
                val ownedEpoch = checkNotNull(terminalEpoch)
                // One independent owner keeps both beginCloseAll's late result and
                // its returned jobs. Observation expiry must not orphan either.
                val files = if (fileTransferDispatcherLazy.isInitialized()) {
                    startTerminalFileCleanup(ownedEpoch, target, cause, fileFailureKind, fileRetryability)
                } else {
                    null
                }
                val beginResult = files?.let {
                    owner.budget.awaitResult(it.began, SESSION_RESOURCE_CLOSE_TIMEOUT_MS).also { result ->
                        result.sessionCleanupIssue("session $id file-transfer terminalization")?.let(issues::add)
                    }
                }
                // Cancellation and ownership commitment are mandatory at zero
                // allowance; only observation can be skipped. Closing raw unblocks
                // old writers even when file terminalization is still pending.
                ownedEpoch.runtimeJob?.cancel()
                ownedEpoch.readerJob?.cancel()
                if (sessionProfile != null) events.cancel()
                closeOwnedEpochConnection(ownedEpoch, "session $id raw connection", owner.budget)?.let(issues::add)
                if (files != null && beginResult !is BoundedOperationResult.Failure) {
                    owner.budget.awaitResult(files.cleanup.completion, SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
                        .sessionCleanupIssue("session $id file-transfer jobs")?.let(issues::add)
                }
                ownedEpoch.readerJob?.let { reader ->
                    owner.budget.join(reader, SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
                        .sessionCleanupIssue("session $id protocol reader")?.let(issues::add)
                }
                applicationDeliveryJob?.let { delivery ->
                    owner.budget.join(delivery, applicationDeliveryCloseTimeoutMillis)
                        .sessionCleanupIssue("session $id application delivery")?.let(issues::add)
                }
                drainQueuedApplicationMessages()
                afterApplicationDeliveryDrainForTest?.invoke()
                logCleanupIssues(logger, "session $id terminal cleanup", issues)

                // Hard invariants. check() throws on violation; that's intentional
                // — if any of these fail, the SDK is in a state where downstream
                // behaviour is undefined and we'd rather crash on the developer's
                // machine than ship a silent corruption.
                check(_state.value == target) {
                    "I-terminal-state: expected ${target.name} after transition, got ${_state.value.name}"
                }
                val ej = epochJob
                check(ej == null || ej.isCancelled) {
                    "I-terminal-epoch: epochJob still alive after transition to ${target.name}"
                }

                // This is deliberately last. Remote failure paths run inside a
                // child of sessionJob, so cancelling earlier would interrupt their
                // own resource cleanup. The completed post-conditions above remain
                // observable before this transaction exits.
                sessionJob.cancel(CancellationException("Session $id reached ${target.name}: $cause"))
                owner.completion.complete(issues)
                issues
            } catch (failure: Throwable) {
                owner.completion.completeExceptionally(failure)
                throw failure
            }
        }
    }

    private fun startTerminalFileCleanup(
        epoch: ConnectionEpoch,
        target: ConnectionState,
        cause: String,
        failureKind: FileTransferFailureKind,
        retryability: Retryability
    ): TerminalFileCleanup {
        val began = CompletableDeferred<BoundedOperationResult<Unit>>()
        val cleanup = RetainedSessionCleanup(
            operationDispatcher = cleanupOperationDispatcher,
            onFailure = { logger.warn("Retained session $id file-transfer cleanup failed", it) }
        ) {
            val jobs = try {
                fileTransferDispatcher.beginCloseAll(
                    reason = "session $id ${target.name}: $cause",
                    failureKind = failureKind,
                    retryability = retryability
                ).also { began.complete(BoundedOperationResult.Success(Unit)) }
            } catch (failure: Throwable) {
                began.complete(BoundedOperationResult.Failure(failure))
                throw failure
            }
            // Await the request, not successful physical close. A raw callback
            // that never settles must not retain otherwise-finished transfers.
            epoch.epochToken.rawCloseStarted.await()
            fileTransferDispatcher.awaitCloseAll(jobs)
        }
        cleanup.start()
        return TerminalFileCleanup(began, cleanup)
    }

    private suspend fun enqueueApplicationMessage(message: P2pMessage, lease: PayloadLease? = null): Boolean {
        return applicationMessageQueueLock.withLock {
            applicationMessages.trySend(message, message.retainedSizeBytes(), lease)
        }
    }

    private suspend fun deliverApplicationMessages() {
        for (queued in applicationMessages) {
            try {
                beforeApplicationMessageEmitForTest?.invoke(queued.message)
                applicationEmissionMutex.withLock {
                    currentCoroutineContext().ensureActive()
                    _incoming.emit(queued.message)
                }
            } finally {
                queued.release()
            }
        }
    }

    private fun drainQueuedApplicationMessages() {
        applicationMessages.drain()
    }

    /**
     * Conservative retention-policy charge, not an exact platform heap measurement.
     * Strings cost two bytes per UTF-16 code unit even on compact-string runtimes;
     * fixed allowances account for message/queue containers and metadata entries.
     * No payload or string is copied/encoded to measure it. Work is independent of
     * payload length and O(metadata entries), bounded at 64 by protocol validation;
     * the immutable metadata snapshot's small iterator may still allocate.
     */
    private fun P2pMessage.retainedSizeBytes(): Long {
        val payloadBytes = when (this) {
            is P2pMessage.Text -> value.length.toLong() * RETENTION_BYTES_PER_CODE_UNIT
            is P2pMessage.Binary -> payloadSizeBytes.toLong()
        }
        val metadata = when (this) {
            is P2pMessage.Text -> metadata
            is P2pMessage.Binary -> metadata
        }
        return metadata.entries.fold(
            APPLICATION_MESSAGE_RETENTION_ALLOWANCE_BYTES + payloadBytes
        ) { total, (key, value) ->
            total + METADATA_ENTRY_RETENTION_ALLOWANCE_BYTES +
                (key.length.toLong() + value.length.toLong()) * RETENTION_BYTES_PER_CODE_UNIT
        }
    }

    internal val runtimeJobIsActiveForTest: Boolean
        get() = sessionJob.isActive

    internal suspend fun applicationBacklogForTest(): Pair<Int, Long> = applicationMessages.backlog

    /** Wait until every child owned by this session has terminated. */
    internal suspend fun awaitRuntimeTermination() {
        sessionJob.join()
    }

    /**
     * Final transition when the reconnect handler exhausts its retry budget.
     * No-op if the session is already in a terminal state (e.g., the user
     * called [close] while we were retrying — close wins).
     *
     * Symmetric with the no-handler branch of [onConnectionLost]: once we
     * flip to Failed without ever rearming, the epoch coroutines from the
     * last attempt — `routeEvents`, `keepAliveLoop`, and especially
     * `observeRawState` (which parks on `raw.state.collect` because the
     * StateFlow stabilises at Closed and never re-emits) — would otherwise
     * outlive the session's public lifetime. Without the cancel,
     * `routeEvents` can keep pumping inbound `_incoming.emit(...)` calls
     * **after** SessionStore has already evicted us from byPeer / the
     * published sessions list. That is the hypothesis-B1 leak: messages
     * reach the Swift collector (still subscribed to the shared flow)
     * while the UI — which reads `kit.sessions.value` — shows "not
     * connected." Cancel the epoch and close the raw so the session
     * footprint is fully torn down before SessionManager's
     * `watchForTerminal` finishes its store cleanup.
     */
    internal suspend fun markFailedAfterExhaustion(
        kind: SessionFailureKind = SessionFailureKind.ReconnectExhausted
    ) {
        // The source-state condition is checked in the same critical section
        // as the terminal claim. A stale exhaustion call must not fail a
        // connection that rearmed between a best-effort state read and claim.
        transitionToTerminal(
            ConnectionState.Failed,
            "reconnect exhausted",
            requiredState = ConnectionState.Reconnecting,
            sessionFailure = kind
        )
    }

    private suspend fun routeEvents(channel: ReceiveChannel<ProtocolEvent>, epoch: ConnectionEpoch) {
        try {
            for (event in channel) {
                var messageTransferred = false
                try {
                    when (event) {
                        is ProtocolEvent.Message -> {
                            requireLiveAdmission()
                            // Detached-session protection. If we're about to push
                            // a message into the public `incoming` flow but SessionManager
                            // no longer treats us as the registered session for
                            // this peer (either evicted or replaced), the public
                            // session-list view is desynced from the live
                            // message stream — the failure mode described in the
                            // architecture review's hypothesis B1. Before this
                            // session's registration commits, absence from the
                            // store is normal and the check is deliberately idle.
                            val reg = lookupRegistration
                                ?.takeIf { registrationCommitted.value }
                                ?.let { lookup ->
                                    runCatching { lookup(this@P2pSessionImpl) }.getOrNull()
                                }
                            if (reg != null) {
                                val differentActive = reg.activeSessionId != null &&
                                    reg.activeSessionId != id
                                if (!reg.isInPublicList || differentActive) {
                                    logger.warn(
                                        "Detached session dropped Message: " +
                                            "sessionId=$id " +
                                            "peerId=${peer.id.value.take(8)} " +
                                            "state=${_state.value.name} " +
                                            "activeSessionId=${reg.activeSessionId ?: "(none)"} " +
                                            "inPublicList=${reg.isInPublicList}"
                                    )
                                    continue
                                }
                            }
                            if (!enqueueApplicationMessage(event.message, event.lease)) {
                                logger.warn(
                                    "Session $id: application receive backlog exceeded " +
                                        "$MAX_QUEUED_APPLICATION_MESSAGES messages / " +
                                        "$MAX_QUEUED_APPLICATION_BYTES bytes"
                                )
                                transitionToTerminal(
                                    ConnectionState.Failed,
                                    "application receive backlog exceeded",
                                    expectedEpoch = epoch,
                                    sessionFailure = SessionFailureKind.Capacity
                                )
                                return
                            }
                            messageTransferred = true
                        }
                        is ProtocolEvent.Ping -> {
                            sendMutex.withLock {
                                if (!epoch.epochToken.rawCloseStarted.isCompleted) {
                                    protocol.sendPong(epoch.connection)
                                }
                            }
                        }
                        is ProtocolEvent.Pong -> lastPongAt.value = monotonicClock()
                        is ProtocolEvent.Hello -> {
                            logger.debug("Session $id: ignoring late HELLO")
                        }
                        is ProtocolEvent.Ack -> {
                            // Parsed for wire compatibility; no retransmission or
                            // application-delivery acknowledgement is implemented.
                        }
                        is ProtocolEvent.Close -> {
                            // Clean close from peer — never retry. The received
                            // CLOSE frame is the single remote-side clean-close
                            // authority (AUDIT-2026-07 SES-1); see
                            // [markCleanlyClosed].
                            markCleanlyClosed(epoch)
                            return
                        }
                        is ProtocolEvent.PeerError -> {
                            logger.warn("Session $id: peer error: ${event.reason}")
                            onConnectionLost("peer error: ${event.reason}", expectedEpoch = epoch)
                            if (_state.value != ConnectionState.Reconnecting) return
                        }
                        is ProtocolEvent.FileOffer -> fileTransferDispatcher.onFileOffer(
                            event.transferId,
                            event.payload,
                            event.secureOffer
                        )
                        is ProtocolEvent.FileAccept -> fileTransferDispatcher.onFileAccept(event.transferId)
                        is ProtocolEvent.FileReject -> fileTransferDispatcher.onFileReject(
                            event.transferId,
                            event.reason
                        )
                        is ProtocolEvent.FileData -> fileTransferDispatcher.onFileData(event.frame)
                        is ProtocolEvent.FileDone -> fileTransferDispatcher.onFileDone(event.transferId)
                        is ProtocolEvent.FileFinish -> fileTransferDispatcher.onFileFinish(event.payload)
                        is ProtocolEvent.FileCommit -> fileTransferDispatcher.onFileCommit(event.payload)
                        is ProtocolEvent.FileResult -> fileTransferDispatcher.onFileResult(event.payload)
                        is ProtocolEvent.FileCancel -> fileTransferDispatcher.onFileCancel(
                            event.transferId,
                            event.reason
                        )
                    }
                } catch (failure: Throwable) {
                    if (event is ProtocolEvent.Ping &&
                        failure !is CancellationException &&
                        failure !is P2pError &&
                        reconnectHandler == null &&
                        drainBufferedClose(channel, epoch.readerJob)
                    ) {
                        markCleanlyClosed(epoch)
                        return
                    }
                    handleRouteFailure(failure, epoch, pongFailure = event is ProtocolEvent.Ping)
                    if (_state.value != ConnectionState.Reconnecting) return
                    // A retryable event-handler failure does not consume the
                    // remaining channel. In particular CLOSE must still win.
                } finally {
                    if (!messageTransferred) event.release()
                }
            }
            // AUDIT-2026-07 (SES-1): the events channel completed without a
            // CLOSE frame (a received CLOSE returns from the loop above and
            // never reaches this line). Every shipped transport surfaces both
            // remote EOF and a read failure as this same normal completion,
            // so "the wire ended with no CLOSE" is the one reliable signal
            // that the peer did NOT close cleanly. Route it through
            // [onConnectionLost]: outgoing sessions with a reconnect handler
            // deterministically enter Reconnecting; sessions without one
            // (incoming, or ReconnectPolicy.Disabled) deterministically reach
            // Failed. Never the clean-Closed outcome — "clean closes never
            // retry" requires the inverse too: a hangup without CLOSE is not
            // a clean close. (Pre-2026-07 this branch called
            // markCleanlyClosed(), racing [observeRawState] for the terminal
            // outcome on every remote loss.)
            onConnectionLost("remote hangup without CLOSE frame", expectedEpoch = epoch)
        } catch (failure: Throwable) {
            handleRouteFailure(failure, epoch)
        } finally {
            if (sessionProfile != null) channel.cancel()
        }
    }

    private suspend fun drainBufferedClose(
        channel: ReceiveChannel<ProtocolEvent>,
        readerJob: Job?
    ): Boolean {
        if (readerJob == null) {
            while (true) {
                val remaining = channel.tryReceive().getOrNull() ?: return false
                try {
                    if (remaining is ProtocolEvent.Close) return true
                } finally {
                    remaining.release()
                }
            }
        }
        val waitMs = if (readerJob.isCompleted) {
            SESSION_RESOURCE_CLOSE_TIMEOUT_MS
        } else {
            RAW_TERMINAL_CLASSIFICATION_GRACE_MS
        }
        return runCatching {
            withTimeoutOrNull(waitMs) {
                for (remaining in channel) {
                    try {
                        if (remaining is ProtocolEvent.Close) return@withTimeoutOrNull true
                    } finally {
                        remaining.release()
                    }
                }
                false
            } == true
        }.getOrElse { failure ->
            if (failure is CancellationException) throw failure
            false
        }
    }

    private suspend fun handleRouteFailure(e: Throwable, epoch: ConnectionEpoch, pongFailure: Boolean = false) {
        // Record failures ONLY inside a matching epoch's transition. A retired reader must not
        // contaminate the new generation's retained failure or terminalize its replacement.
        when (e) {
            is CancellationException -> throw e
            is P2pError.AuthorizationRejected -> {
                transitionToTerminal(
                    ConnectionState.Failed, "Live authorization rejected", expectedEpoch = epoch,
                    sessionFailure = SessionFailureKind.Authorization
                )
            }
            is ClosedReceiveChannelException -> {
                onConnectionLost("remote hangup without CLOSE frame (receive on closed channel)", expectedEpoch = epoch)
            }
            is P2pError.FileTransferFailed -> {
                if (e.kind == FileTransferFailureKind.TRANSFER_PROTOCOL) {
                    logger.warn("Session $id: structural file-transfer protocol violation", e)
                    transitionToTerminal(
                        target = ConnectionState.Failed,
                        cause = e.reason,
                        fileFailureKind = FileTransferFailureKind.TRANSFER_PROTOCOL,
                        fileRetryability = Retryability.NOT_RETRYABLE,
                        expectedEpoch = epoch,
                        sessionFailure = SessionFailureKind.Protocol
                    )
                } else {
                    logger.warn("Session $id: routeEvents file-transfer failure", e)
                    onConnectionLost("routeEvents threw: ${e.message ?: e::class.simpleName}", expectedEpoch = epoch)
                }
            }
            is P2pError.ProtocolError -> {
                logger.warn("Session $id: authenticated protocol violation", e)
                transitionToTerminal(
                    target = ConnectionState.Failed,
                    cause = e.reason,
                    fileFailureKind = FileTransferFailureKind.TRANSFER_PROTOCOL,
                    fileRetryability = Retryability.NOT_RETRYABLE,
                    expectedEpoch = epoch,
                    sessionFailure = SessionFailureKind.Protocol
                )
            }
            is P2pError.AuthenticatedIdentityMismatch -> {
                logger.warn("Session $id: authenticated envelope identity mismatch", e)
                transitionToTerminal(
                    target = ConnectionState.Failed,
                    cause = e.reason,
                    fileFailureKind = FileTransferFailureKind.AUTHENTICATION,
                    fileRetryability = Retryability.NOT_RETRYABLE,
                    expectedEpoch = epoch,
                    sessionFailure = SessionFailureKind.Authentication
                )
            }
            is P2pError.VersionMismatch -> {
                logger.warn("Session $id: protocol version mismatch", e)
                transitionToTerminal(
                    target = ConnectionState.Failed,
                    cause = e.message ?: "Protocol version mismatch",
                    fileFailureKind = FileTransferFailureKind.TRANSFER_PROTOCOL,
                    fileRetryability = Retryability.NOT_RETRYABLE,
                    expectedEpoch = epoch,
                    sessionFailure = SessionFailureKind.Protocol
                )
            }
            is P2pError.AuthenticationFailed -> {
                logger.warn("Session $id: authenticated transport failure", e)
                transitionToTerminal(
                    target = ConnectionState.Failed,
                    cause = e.reason,
                    fileFailureKind = FileTransferFailureKind.AUTHENTICATION,
                    fileRetryability = Retryability.NOT_RETRYABLE,
                    expectedEpoch = epoch,
                    sessionFailure = SessionFailureKind.Authentication
                )
            }
            else -> {
                // Local close claims Closing before sending CLOSE/cancelling the
                // epoch. Buffered failures can therefore arrive while its reader
                // is still active. Admit diagnostics only for the matching live
                // epoch under the same lock as close/rearm/terminal claims.
                // Typed security/protocol failures above keep their classification.
                val liveEpoch = connectionLock.withLock {
                    currentCoroutineContext().ensureActive()
                    terminalTransitionClaim == null && epochToken === epoch.epochToken &&
                        _state.value == ConnectionState.Connected
                }
                if (!liveEpoch) return
                if (!pongFailure) {
                    logger.warn("Session $id: routeEvents failed", e)
                    onConnectionLost("routeEvents threw: ${e.message ?: e::class.simpleName}", expectedEpoch = epoch)
                } else if (!epoch.epochToken.rawCloseStarted.isCompleted) {
                    logger.warn("Session $id: failed to send PONG", e)
                    onConnectionLost("PONG send failed: ${e.message ?: e::class.simpleName}", expectedEpoch = epoch)
                }
                // Retirement-induced PONG write failure is retryable, but
                // cannot hide typed terminal failures or abandon queued CLOSE.
            }
        }
    }

    private suspend fun keepAliveLoop(epochConnection: RawConnection, epoch: ConnectionEpoch) {
        while (scope.isActive && _state.value == ConnectionState.Connected) {
            delay(keepAlive.pingIntervalMillis)
            if (!scope.isActive || _state.value != ConnectionState.Connected) return
            // Avoid starting another PING once the independent deadline
            // watchdog has already observed an expired PONG deadline. This
            // check is only an optimization; it must not be the sole
            // liveness check because the send below may suspend indefinitely.
            val sincePongBeforeSend = monotonicClock() - lastPongAt.value
            if (sincePongBeforeSend >= keepAlive.timeoutMillis) {
                logger.warn(
                    "Session $id: no PONG received for $sincePongBeforeSend ms " +
                        "(timeout=${keepAlive.timeoutMillis} ms; checked before PING send)"
                )
                onConnectionLost("keep-alive timeout", expectedEpoch = epoch)
                return
            }
            try {
                sendMutex.withLock {
                    if (epoch.epochToken.rawCloseStarted.isCompleted) return
                    protocol.sendPing(epochConnection)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (epoch.epochToken.rawCloseStarted.isCompleted) return
                logger.warn("Session $id: failed to send PING", e)
                onConnectionLost(
                    "PING send failed: ${e.message ?: e::class.simpleName}",
                    expectedEpoch = epoch
                )
                return
            }
            val sinceLastPong = monotonicClock() - lastPongAt.value
            if (sinceLastPong >= keepAlive.timeoutMillis) {
                logger.warn(
                    "Session $id: no PONG received for $sinceLastPong ms " +
                        "(timeout=${keepAlive.timeoutMillis} ms)"
                )
                onConnectionLost("keep-alive timeout", expectedEpoch = epoch)
                return
            }
        }
    }

    /**
     * Enforces the PONG deadline without touching [sendMutex]. The ping loop
     * also checks the deadline, but its outbound write can be parked behind an
     * application or file-transfer send. This coroutine remains able to wake,
     * observe [lastPongAt], and transition the session while that happens.
     *
     * The delay is bounded by the current deadline rather than a fixed tick;
     * a PONG arriving during the delay is observed when the old deadline is
     * reached, then the next delay is calculated from the refreshed timestamp.
     * The coroutine is a child of the epoch job, so rearm and terminal cleanup
     * cancel it with the rest of that epoch.
     */
    private suspend fun pongDeadlineWatchdog(epoch: ConnectionEpoch) {
        while (scope.isActive && _state.value == ConnectionState.Connected) {
            val sinceLastPong = monotonicClock() - lastPongAt.value
            if (sinceLastPong >= keepAlive.timeoutMillis) {
                logger.warn(
                    "Session $id: no PONG received for $sinceLastPong ms " +
                        "(timeout=${keepAlive.timeoutMillis} ms; deadline watchdog)"
                )
                onConnectionLost("keep-alive timeout", expectedEpoch = epoch)
                return
            }
            delay(keepAlive.timeoutMillis - sinceLastPong)
        }
    }

    /**
     * Latch the clean-`Closed` outcome for a CLOSE frame received from the
     * peer. AUDIT-2026-07 (SES-1): since the remote-termination determinism
     * fix, this is only reachable from [routeEvents]' `ProtocolEvent.Close`
     * branch — a wire that ends *without* a CLOSE frame routes through
     * [onConnectionLost] instead, so a received CLOSE is the single
     * remote-side classification that yields `Closed`.
     *
     * Proceeds from `Connected` AND from `Reconnecting`: the CLOSE frame is
     * authoritative over a concurrent raw-terminal classification. The frame
     * always enters the event pipeline before the read flow completes, so a
     * session that raced into `Reconnecting` off the raw-state flip (the
     * [observeRawState] deferral window elapsed under load) is corrected to
     * the spec-mandated `Closed` as soon as the buffered CLOSE is processed;
     * the reconnect retry loop re-checks state before every dial, and
     * [rearmWith] refuses adoption once the session is terminal.
     *
     * [rearmWith] snapshots the old epoch under [connectionLock], then cancels
     * and joins its runtime (including [routeEvents]) outside that lock.
     * Cleanup failure, including a join timeout, aborts rearm.
     * `rearmLock.tryLock()` rejects concurrent adoption. Only after successful
     * cleanup does the commit re-acquire [connectionLock], validate the captured
     * epoch, install the replacement, publish `Connected`, and start the new
     * epoch. Thus an old [routeEvents] cannot process a CLOSE after a replacement
     * is successfully installed.
     *
     * Terminal states still win: [transitionToTerminal] re-checks state under
     * [connectionLock] and, with its default `allowFromClosing = false`, never
     * overrides a local `Closing` or a prior `Closed` / `Failed` outcome.
     */
    private suspend fun markCleanlyClosed(epoch: ConnectionEpoch) {
        val proceed = connectionLock.withLock {
            epochToken === epoch.epochToken && (
                _state.value == ConnectionState.Connected ||
                    _state.value == ConnectionState.Reconnecting
                )
        }
        if (proceed) {
            transitionToTerminal(
                ConnectionState.Closed,
                "remote CLOSE frame (clean close)",
                expectedEpoch = epoch
            )
        }
    }

    /**
     * Called by [SessionManager.applyPathChange] when the host device's
     * network path transitions to [dev.p2pkit.core.NetworkPathStatus.Unsatisfied].
     * Routes through [onConnectionLost] so the existing
     * Connected→Reconnecting (or Connected→Failed when no reconnect
     * handler is wired) gate runs untouched. The mutex inside
     * [onConnectionLost] makes this safe to call concurrently with PING
     * failures or with [observeRawState] reacting to the same network drop.
     */
    internal suspend fun notifyPathLost() {
        onConnectionLost("network path unsatisfied")
    }

    /**
     * Single entry point for "this epoch's connection died". Decides whether
     * to retry (transition to [ConnectionState.Reconnecting] and invoke the
     * handler) or fail terminally (transition to [ConnectionState.Failed]).
     *
     * Holds [connectionLock] only long enough to make the decision so the
     * retry coroutine, which itself takes the lock inside [rearmWith], does
     * not deadlock.
     */
    private suspend fun onConnectionLost(cause: String, expectedEpoch: ConnectionEpoch? = null) {
        // Decide under the lock:
        //   - shouldFail = "transition to Failed via transitionToTerminal"
        //   - handler    = "kick off a reconnect attempt"
        // Only one is true; both can be false (already terminal / Reconnecting).
        var shouldFail = false
        var reconnectWatchdogToStart: Job? = null
        val handler: ReconnectHandler? = connectionLock.withLock {
            if (terminalTransitionClaim != null || (expectedEpoch != null && epochToken !== expectedEpoch.epochToken)) {
                null
            } else when (_state.value) {
                ConnectionState.Connected -> {
                    if (_connectionInfo.value.lastFailure == null) {
                        recordFailure(SessionFailureKind.Transport, retryable = true)
                    }
                    val h = reconnectHandler
                    if (h == null) {
                        shouldFail = true  // hand off to transitionToTerminal below
                        null
                    } else {
                        // Register before the handler can run: an immediate
                        // rearm must be able to cancel even a not-yet-started timer.
                        val token = Any()
                        val watchdog = scope.launch(start = CoroutineStart.LAZY) {
                            watchReconnectEpisode(token, cause)
                        }
                        reconnectEpisode = ReconnectEpisode(token, watchdog)
                        reconnectWatchdogToStart = watchdog
                        // The independent path collector and public state
                        // observers do not take connectionLock. Capture the
                        // baseline before publication lets them deliver a wake.
                        h.onWillReconnect()
                        _state.value = ConnectionState.Reconnecting
                        h
                    }
                }
                else -> null  // already Reconnecting / Closing / Closed / Failed — leave it
            }
        }
        if (handler != null) {
            logger.debug("Session $id: connection lost ($cause), starting reconnect")
            // Run on the session scope so close() / kit.stop() cancel it.
            scope.launch {
                try {
                    handler.onConnectionLost(this@P2pSessionImpl)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Throwable) {
                    logger.warn("Session $id: reconnect handler failed", failure)
                    transitionToTerminal(
                        ConnectionState.Failed,
                        "reconnect handler failed: " +
                            (failure.message ?: failure::class.simpleName),
                        requiredState = ConnectionState.Reconnecting
                    )
                }
            }
            // Starting a timer already cancelled by rearm/close is a no-op.
            checkNotNull(reconnectWatchdogToStart).start()
        } else if (shouldFail) {
            // No reconnect handler (incoming session, or outgoing with
            // Disabled). Centralised terminal path handles state flip,
            // epoch cancel, file-transfer teardown, and raw close in one
            // place.
            transitionToTerminal(ConnectionState.Failed, cause, expectedEpoch = expectedEpoch)
        }
    }

    /** Detach under [connectionLock]; cancellation and callbacks run only after releasing it. */
    private fun detachReconnectWatchdogLocked(): Job? {
        val watchdog = reconnectEpisode?.watchdog
        reconnectEpisode = null
        return watchdog
    }

    private suspend fun watchReconnectEpisode(token: Any, cause: String) {
        delay(STUCK_RECONNECTING_THRESHOLD_MS)
        val stillReconnecting = connectionLock.withLock {
            reconnectEpisode?.token === token &&
                terminalTransitionClaim == null &&
                _state.value == ConnectionState.Reconnecting
        }
        // The diagnostic describes the checked boundary. A later transition
        // must not wait for a potentially slow host logger under the lock.
        if (stillReconnecting) {
            logger.warn(
                "Session $id: STUCK in Reconnecting for >${STUCK_RECONNECTING_THRESHOLD_MS}ms " +
                    "(cause=$cause). Investigate: stale internalPeer, lost path signal, " +
                    "or deadlocked SessionReconnectHandler."
            )
        }
    }

    private companion object {
        private const val MAX_TRANSFER_FAILURE_REASON_CHARS: Int = 512

        /**
         * How long [close] waits for the best-effort CLOSE frame to reach the
         * wire before proceeding with teardown. Bounds only the wait — the
         * send job itself is left to be unblocked by the connection close
         * inside [transitionToTerminal] (see the comment in [close]).
         */
        const val CLOSE_FRAME_TIMEOUT_MS: Long = 2_000

        /**
         * Aggregate elapsed allowance for local/remote terminal controlled
         * waits, including followers. Leaves nominal headroom within the
         * manager's 10 s observation. Locks, scheduling and inline callbacks
         * are accounted but not preempted; this is not a hard API latency SLA.
         */
        private const val SESSION_CLOSE_BUDGET_MS: Long = 8_000

        /** Per-phase caps, further limited by the terminal aggregate budget. */
        const val SESSION_RESOURCE_CLOSE_TIMEOUT_MS: Long = 2_000
        const val SESSION_RUNTIME_CLOSE_TIMEOUT_MS: Long = 2_000

        const val MAX_QUEUED_APPLICATION_MESSAGES: Int = 64

        /** Approximate retention-policy budget for queued and in-flight application messages, not wire/total heap. */
        const val MAX_QUEUED_APPLICATION_BYTES: Long = 8L * 1024L * 1024L

        // Policy allowances, not portable object-layout measurements. Keep these properties explicitly private.
        private const val APPLICATION_MESSAGE_RETENTION_ALLOWANCE_BYTES: Long = 512L
        private const val METADATA_ENTRY_RETENTION_ALLOWANCE_BYTES: Long = 256L
        private const val RETENTION_BYTES_PER_CODE_UNIT: Long = 2L

        /**
         * Warn once when one uninterrupted reconnect episode exceeds this
         * diagnostic interval. This is not a reconnect deadline: a caller's
         * retry policy may legitimately take longer to finish.
         */
        const val STUCK_RECONNECTING_THRESHOLD_MS: Long = 30_000

        /**
         * AUDIT-2026-07 (SES-1): how long [observeRawState] waits for the
         * protocol-event pipeline to classify a remote termination before
         * classifying on the raw state alone. A CLOSE frame is buffered into
         * the events channel strictly before the read flow completes (which
         * is what flips the raw state), so when a clean goodbye is in flight,
         * [routeEvents] latches it well within this window on anything but a
         * fully starved dispatcher. Kept small because the window also delays
         * the send-side-only failure path (raw state terminal while the read
         * side lags — the prompt-detection case [observeRawState] was built
         * for) by at most this much.
         */
        const val RAW_TERMINAL_CLASSIFICATION_GRACE_MS: Long = 250
    }
}

private data class ProtocolTarget(
    val connection: RawConnection,
    val protocolState: ProtocolSessionState,
    val epochToken: ConnectionEpochToken
)

private data class ConnectionEpoch(
    val connection: RawConnection,
    val readerJob: Job?,
    val runtimeJob: CompletableJob?,
    val epochToken: ConnectionEpochToken
)

/** Referential generation marker and single-close owner; unlike a counter it cannot wrap. */
private class ConnectionEpochToken {
    val rawCloseLock: Mutex = Mutex()
    // Thread-safe retirement signal for this epoch only. Completion commits
    // one raw-close attempt; it does not claim that a platform worker exited
    // or that the underlying socket has already finished closing.
    val rawCloseStarted: CompletableDeferred<Unit> = CompletableDeferred()
    var rawCloseCleanup: RetainedSessionCleanup<Unit>? = null
    val rawCloseObservation: CompletableDeferred<CleanupIssue?> = CompletableDeferred()
    var transportRetirementCleanup: RetainedSessionCleanup<Unit>? = null
    val eventsFinished: CompletableDeferred<Unit> = CompletableDeferred()
}

/** Referential episode identity keeps an old timer from diagnosing a newer reconnect. */
private class ReconnectEpisode(val token: Any, val watchdog: Job)

private class SessionCloseOwner(val budget: SessionCleanupBudget) {
    val completion = CompletableDeferred<List<CleanupIssue>>()
}

private class TerminalFileCleanup(
    val began: CompletableDeferred<BoundedOperationResult<Unit>>,
    val cleanup: RetainedSessionCleanup<Unit>
)
