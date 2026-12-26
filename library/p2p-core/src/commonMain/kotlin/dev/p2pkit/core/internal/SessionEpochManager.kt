package dev.p2pkit.core.internal

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.FileTransferFailureKind
import dev.p2pkit.core.FileTransferPhase
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pSessionProfile
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.Retryability
import dev.p2pkit.core.SessionConnectionInfo
import dev.p2pkit.core.SessionFailureKind
import dev.p2pkit.core.internal.security.ReconnectTransportRetirement
import dev.p2pkit.core.protocol.P2pProtocol
import dev.p2pkit.core.protocol.ProtocolEvent
import dev.p2pkit.core.protocol.ProtocolSessionState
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
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Owns the connection-epoch state, reconnect adoption, and terminal cleanup
 * state machine for [P2pSessionImpl].
 */
internal class SessionEpochManager(
    private val session: P2pSessionImpl,
    private val sessionId: String,
    private val sessionJob: CompletableJob,
    private val scope: CoroutineScope,
    initialConnection: RawConnection,
    initialEvents: ReceiveChannel<ProtocolEvent>,
    initialReaderJob: Job?,
    initialProtocolState: ProtocolSessionState,
    private val state: MutableStateFlow<ConnectionState>,
    private val connectionInfo: MutableStateFlow<SessionConnectionInfo>,
    private val protocol: P2pProtocol,
    private val sendMutex: Mutex,
    private val applicationMessages: ApplicationMessageQueue,
    private val applicationEmissionMutex: Mutex,
    private val getApplicationDeliveryJob: () -> Job?,
    private val drainQueuedApplicationMessages: () -> Unit,
    private val getFileTransferDispatcherIfInitialized: () -> FileTransferDispatcher?,
    private val keepAlive: SessionKeepAlive,
    private val routeEvents: suspend (ReceiveChannel<ProtocolEvent>, ConnectionEpoch) -> Unit,
    private val cleanupClock: () -> Long,
    private val cleanupOperationDispatcher: CoroutineDispatcher,
    private val cleanupDeadlineDispatcher: CoroutineDispatcher,
    private val applicationDeliveryCloseTimeoutMillis: Long,
    private val sessionProfile: P2pSessionProfile?,
    private val admittedAs: PeerAdmission,
    private val logger: P2pLogger,
    private val afterTerminalClaimForTest: (suspend () -> Unit)? = null,
    private val afterTerminalStatePublishedForTest: (suspend () -> Unit)? = null,
    private val afterApplicationDeliveryDrainForTest: (suspend () -> Unit)? = null,
    private val beforeRearmRawCloseForTest: (suspend () -> Unit)? = null
) {
    /**
     * Lock guarding [connection], [events], [readerJob], [epochJob], [epochToken],
     * [reconnectEpisode], and the [state] transitions driven by connection loss. Held briefly during
     * [rearmWith] and the [onConnectionLost] decision.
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

    @kotlin.concurrent.Volatile
    private var connection: RawConnection = initialConnection
    private var events: ReceiveChannel<ProtocolEvent> = initialEvents
    private var readerJob: Job? = initialReaderJob
    @kotlin.concurrent.Volatile
    private var protocolState: ProtocolSessionState = initialProtocolState
    private var epochToken: ConnectionEpochToken = ConnectionEpochToken()

    /**
     * Job that owns this epoch's [routeEvents] and keep-alive monitors. Cancelled
     * on rearm so the new epoch starts cleanly; cancelled on close so the
     * loops exit when the session is torn down.
     */
    private var epochJob: CompletableJob? = null

    /** Serializes reconnect adoption without holding [connectionLock] across cleanup. */
    private val rearmLock = Mutex()

    internal fun currentConnection(): RawConnection = connection

    internal fun currentProtocolState(): ProtocolSessionState = protocolState

    internal fun startEpoch() {
        val job = SupervisorJob(parent = sessionJob)
        epochJob = job
        val epochScope = CoroutineScope(scope.coroutineContext + job)
        // Capture the current connection ref once so all epoch-bound loops act on
        // the same epoch's connection. Rearm replaces `connection` and
        // cancels the epoch; new loops then see the new ref.
        val epochConnection = connection
        val epoch = ConnectionEpoch(epochConnection, readerJob, job, epochToken)
        keepAlive.resetForNewEpoch()
        epochScope.launch { routeEvents(events, epoch) }.invokeOnCompletion {
            epoch.epochToken.eventsFinished.complete(Unit)
        }
        keepAlive.launchForEpoch(epochScope, epoch)
    }

    internal suspend fun connectedProtocolTarget(
        operation: String,
        expectedGeneration: Long? = null
    ): ProtocolTarget = connectionLock.withLock {
        if (state.value != ConnectionState.Connected || terminalTransitionClaim != null) {
            throw P2pError.ConnectionFailed("Session $sessionId is ${state.value}; cannot $operation")
        }
        if (expectedGeneration != null && connectionInfo.value.generation != expectedGeneration) {
            throw P2pError.ConnectionFailed("Session $sessionId changed connection generation before $operation")
        }
        ProtocolTarget(connection, protocolState, epochToken)
    }

    internal suspend fun ensureProtocolTargetActive(target: ProtocolTarget, operation: String) {
        connectionLock.withLock {
            if (
                state.value != ConnectionState.Connected ||
                terminalTransitionClaim != null ||
                epochToken !== target.epochToken
            ) {
                throw P2pError.ConnectionFailed(
                    "Session $sessionId changed connection epoch before $operation could write"
                )
            }
        }
    }

    internal suspend fun requireConnectedForFileTransfer() {
        val unavailable = connectionLock.withLock {
            if (state.value == ConnectionState.Connected && terminalTransitionClaim == null) {
                null
            } else {
                state.value
            }
        }
        if (unavailable != null) {
            throw P2pError.FileTransferFailed(
                kind = FileTransferFailureKind.REMOTE_DISCONNECTED,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.RETRY_NEW_SESSION,
                transferId = null,
                reason = "Session $sessionId is $unavailable or terminating; cannot send file"
            )
        }
    }

    internal suspend fun isLiveConnectedEpoch(epoch: ConnectionEpoch): Boolean =
        connectionLock.withLock {
            currentCoroutineContext().ensureActive()
            terminalTransitionClaim == null && epochToken === epoch.epochToken &&
                state.value == ConnectionState.Connected
        }

    internal suspend fun transitionForSecureFailure(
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

    internal suspend fun close() {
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
                state.value = ConnectionState.Closing
                localCloseEpoch = ConnectionEpoch(connection, readerJob, epochJob, epochToken)
                localCloseOwner = it
                ownsLocalClose = true
            }
        }
        if (ownsLocalClose) session.retireProtectedRoute?.invoke()
        reconnectWatchdogToCancel?.cancel()
        if (!ownsLocalClose) {
            val observed = owner.budget.await(owner.completion, SESSION_CLOSE_BUDGET_MS)
            val issues = when (observed) {
                is BoundedOperationResult.Success -> observed.value.toMutableList()
                else -> mutableListOf(
                    checkNotNull(observed.sessionCleanupIssue("session $sessionId close transaction"))
                )
            }
            if (joiningRemoteTerminal && observed is BoundedOperationResult.Success) {
                // The remote owner runs in a session child: it must not join
                // its own runtime. Public observers may join after its retained
                // terminal result, using only that same budget's remainder.
                owner.budget.join(sessionJob, SESSION_RUNTIME_CLOSE_TIMEOUT_MS)
                    .sessionCleanupIssue("session $sessionId runtime")?.let(issues::add)
            }
            if (issues.isNotEmpty()) throw cleanupError("session $sessionId close", issues)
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
                    .sessionCleanupIssue("session $sessionId runtime")?.let(issues::add)
                cleanupIssues = issues
                logCleanupIssues(logger, "session $sessionId close", issues)
                owner.completion.complete(issues)
            } catch (failure: Throwable) {
                owner.completion.completeExceptionally(failure)
                throw failure
            }
        }

        // Committed teardown cannot strand Closing, but cancellation of its
        // initiating caller still propagates unchanged after the transaction.
        currentCoroutineContext().ensureActive()
        if (cleanupIssues.isNotEmpty()) throw cleanupError("session $sessionId close", cleanupIssues)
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
            if (terminalTransitionClaim != null || state.value != ConnectionState.Reconnecting) {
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
                        .sessionCleanupIssue("session $sessionId lost protocol reader")
                }
                ?: budget.await(captured.epochToken.eventsFinished, SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
                    .sessionCleanupIssue("session $sessionId lost protocol events")
        }
        if (issue != null) {
            logCleanupIssues(logger, "session $sessionId reconnect retirement", listOf(issue))
            failRearmCleanupIfCurrent(captured, listOf(issue))
            throw cleanupError("session $sessionId reconnect retirement", listOf(issue))
        }
        currentCoroutineContext().ensureActive()
        return connectionLock.withLock {
            terminalTransitionClaim == null && state.value == ConnectionState.Reconnecting &&
                epochToken === captured.epochToken && connection === captured.connection &&
                readerJob === captured.readerJob && epochJob === captured.runtimeJob
        }
    }

    private suspend fun retireOwnedEpochTransport(
        epoch: ConnectionEpoch,
        budget: SessionCleanupBudget
    ): CleanupIssue? {
        val secure = epoch.connection as? ReconnectTransportRetirement
            ?: return closeOwnedEpochConnection(epoch, "session $sessionId lost raw connection", budget)
        val token = epoch.epochToken
        val cleanup = token.rawCloseLock.withLock {
            token.transportRetirementCleanup ?: RetainedSessionCleanup(
                operationDispatcher = cleanupOperationDispatcher,
                onFailure = { logger.warn("Retained session $sessionId transport retirement failed", it) }
            ) {
                secure.retireTransportForReconnect()
            }.also {
                token.transportRetirementCleanup = it
                token.rawCloseStarted.complete(Unit)
            }
        }
        cleanup.start()
        return budget.awaitResult(cleanup.completion, SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
            .sessionCleanupIssue("session $sessionId lost secure transport")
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
                val s = state.value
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
                    resource = "session $sessionId reconnect replacement",
                    cause = IllegalArgumentException(
                        "Reconnect must provide a new RawConnection instance"
                    )
                )
                logCleanupIssues(logger, "session $sessionId reconnect cleanup", listOf(issue))
                failRearmCleanupIfCurrent(captured, listOf(issue))
                throw cleanupError("session $sessionId reconnect cleanup", listOf(issue))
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
                val dispatcher = getFileTransferDispatcherIfInitialized()
                if (dispatcher != null) {
                    val beginIssue = captureCleanupIssue(
                        resource = "session $sessionId reconnect file-transfer terminalization",
                        timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                        preserveCancellation = false
                    ) {
                        transferJobs = dispatcher.beginCloseAll(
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
                    "session $sessionId replaced raw connection"
                )?.let(issues::add)
                if (dispatcher != null) {
                    transferJobs.takeIf { transferTerminalizationSucceeded }?.let { jobs ->
                        captureCleanupIssue(
                            resource = "session $sessionId reconnect file-transfer jobs",
                            timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                            preserveCancellation = false
                        ) {
                            dispatcher.awaitCloseAll(jobs)
                        }?.let(issues::add)
                    }
                }
                captured.runtimeJob?.let { runtime ->
                    captureCleanupIssue(
                        resource = "session $sessionId replaced epoch runtime",
                        timeoutMillis = SESSION_RUNTIME_CLOSE_TIMEOUT_MS,
                        preserveCancellation = false
                    ) {
                        runtime.join()
                    }?.let(issues::add)
                }
                captured.readerJob?.let { reader ->
                    captureCleanupIssue(
                        resource = "session $sessionId replaced protocol reader",
                        timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                        preserveCancellation = false
                    ) {
                        reader.join()
                    }?.let(issues::add)
                }
                issues
            }
            if (cleanupIssues.isNotEmpty()) {
                logCleanupIssues(logger, "session $sessionId reconnect cleanup", cleanupIssues)
                failRearmCleanupIfCurrent(captured, cleanupIssues)
                throw cleanupError("session $sessionId reconnect cleanup", cleanupIssues)
            }

            // A caller cancellation that arrived during committed cleanup is
            // rethrown before a replacement can become observable.
            currentCoroutineContext().ensureActive()

            val sendGateIssue = acquireRearmSendGate()
            if (sendGateIssue != null) {
                logCleanupIssues(logger, "session $sessionId reconnect cleanup", listOf(sendGateIssue))
                failRearmCleanupIfCurrent(captured, listOf(sendGateIssue))
                throw cleanupError("session $sessionId reconnect cleanup", listOf(sendGateIssue))
            }
            sendGateAcquired = true
            // The non-cancellable acquisition above may have outlived its
            // caller. Never publish the replacement for a cancelled attempt.
            currentCoroutineContext().ensureActive()

            val committed = connectionLock.withLock {
                val stateAllowsRearm = state.value == ConnectionState.Reconnecting ||
                    state.value == ConnectionState.Connected
                if (terminalTransitionClaim != null ||
                    !stateAllowsRearm ||
                    epochToken !== captured.epochToken ||
                    connection !== captured.connection ||
                    readerJob !== captured.readerJob ||
                    epochJob !== captured.runtimeJob
                ) {
                    false
                } else {
                    // closeAll latches the dispatcher closed. Reopen only in
                    // the same commit that installs a live replacement, and
                    // complete this suspension BEFORE mutating epoch fields so
                    // cancellation or failure leaves the captured epoch intact
                    // and avoids double-closing newConnection.
                    getFileTransferDispatcherIfInitialized()?.reopen()
                    connection = newConnection
                    events = newEvents
                    readerJob = newReaderJob
                    protocolState = newProtocolState
                    epochToken = ConnectionEpochToken()
                    // V0.5.1-RECONNECT-RACE (issue #15): flip to Connected BEFORE
                    // launching the new epoch. `keepAliveLoop` gates its outer
                    // `while` on `_state.value == Connected`; on a multi-thread
                    // dispatcher the launched coroutine can read the field on
                    // another worker before this thread reaches the assignment,
                    // see Reconnecting, exit immediately, and leave the rearmed
                    // session with no liveness watchdog. Next disconnect goes
                    // undetected (Android stuck in Connected).
                    reconnectWatchdogToCancel = detachReconnectWatchdogLocked()
                    connectionInfo.value = SessionConnectionInfo(connectionInfo.value.generation + 1)
                    state.value = ConnectionState.Connected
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
            resource = "session $sessionId replaced outbound writer",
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
                    resource = "session $sessionId $label protocol reader",
                    timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                    preserveCancellation = false
                ) {
                    reader.join()
                }?.let { issue ->
                    logCleanupIssues(logger, "session $sessionId reconnect cleanup", listOf(issue))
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
                resource = "session $sessionId $label",
                timeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
                preserveCancellation = false
            ) {
                connection.close()
            }
        }
        if (issue != null) logCleanupIssues(logger, "session $sessionId reconnect cleanup", listOf(issue))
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
     *      linearization point before publishing `state = target`.
     *   2. The cleanup transaction runs in [NonCancellable] context. This matters
     *      because the most common caller path is [onConnectionLost] triggered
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
     *   - It does not send a CLOSE frame on the wire. Only [close] does
     *     that, before calling this method.
     *
     * @param target [ConnectionState.Closed] or [ConnectionState.Failed]
     * @param cause one-line diagnostic string ("user close", "PING timeout",
     *   "reconnect exhausted", "raw connection -> failed", …)
     */
    internal suspend fun transitionToTerminal(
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
            val current = state.value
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
        session.retireProtectedRoute?.invoke()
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
                val deliveryJob = getApplicationDeliveryJob()
                deliveryJob?.cancel()
                applicationEmissionMutex.withLock {
                    connectionLock.withLock {
                        check(terminalTransitionClaim === claim) {
                            "Terminal transition claim was replaced for session $sessionId"
                        }
                        if (sessionFailure != null) session.recordFailure(sessionFailure)
                        if (target == ConnectionState.Failed && connectionInfo.value.lastFailure == null) {
                            session.recordFailure(
                                when (fileFailureKind) {
                                    FileTransferFailureKind.AUTHENTICATION -> SessionFailureKind.Authentication
                                    FileTransferFailureKind.TRANSFER_PROTOCOL -> SessionFailureKind.Protocol
                                    else -> SessionFailureKind.Transport
                                }
                            )
                        }
                        state.value = target
                        terminalTransitionClaim = null
                    }
                }
                afterTerminalStatePublishedForTest?.invoke()
                logger.debug("Session $sessionId: terminal → ${target.name} ($cause)")

                val issues = mutableListOf<CleanupIssue>()
                val ownedEpoch = checkNotNull(terminalEpoch)
                // One independent owner keeps both beginCloseAll's late result and
                // its returned jobs. Observation expiry must not orphan either.
                val files = getFileTransferDispatcherIfInitialized()?.let { dispatcher ->
                    startTerminalFileCleanup(
                        dispatcher,
                        ownedEpoch,
                        target,
                        cause,
                        fileFailureKind,
                        fileRetryability
                    )
                }
                val beginResult = files?.let {
                    owner.budget.awaitResult(it.began, SESSION_RESOURCE_CLOSE_TIMEOUT_MS).also { result ->
                        result.sessionCleanupIssue("session $sessionId file-transfer terminalization")?.let(issues::add)
                    }
                }
                // Cancellation and ownership commitment are mandatory at zero
                // allowance; only observation can be skipped. Closing raw unblocks
                // old writers even when file terminalization is still pending.
                ownedEpoch.runtimeJob?.cancel()
                ownedEpoch.readerJob?.cancel()
                if (sessionProfile != null) events.cancel()
                closeOwnedEpochConnection(ownedEpoch, "session $sessionId raw connection", owner.budget)
                    ?.let(issues::add)
                if (files != null && beginResult !is BoundedOperationResult.Failure) {
                    owner.budget.awaitResult(files.cleanup.completion, SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
                        .sessionCleanupIssue("session $sessionId file-transfer jobs")?.let(issues::add)
                }
                ownedEpoch.readerJob?.let { reader ->
                    owner.budget.join(reader, SESSION_RESOURCE_CLOSE_TIMEOUT_MS)
                        .sessionCleanupIssue("session $sessionId protocol reader")?.let(issues::add)
                }
                deliveryJob?.let { delivery ->
                    owner.budget.join(delivery, applicationDeliveryCloseTimeoutMillis)
                        .sessionCleanupIssue("session $sessionId application delivery")?.let(issues::add)
                }
                drainQueuedApplicationMessages()
                afterApplicationDeliveryDrainForTest?.invoke()
                logCleanupIssues(logger, "session $sessionId terminal cleanup", issues)

                // Hard invariants. check() throws on violation; that's intentional
                // — if any of these fail, the SDK is in a state where downstream
                // behaviour is undefined and we'd rather crash on the developer's
                // machine than ship a silent corruption.
                check(state.value == target) {
                    "I-terminal-state: expected ${target.name} after transition, got ${state.value.name}"
                }
                val ej = epochJob
                check(ej == null || ej.isCancelled) {
                    "I-terminal-epoch: epochJob still alive after transition to ${target.name}"
                }

                // This is deliberately last. Remote failure paths run inside a
                // child of sessionJob, so cancelling earlier would interrupt their
                // own resource cleanup. The completed post-conditions above remain
                // observable before this transaction exits.
                sessionJob.cancel(CancellationException("Session $sessionId reached ${target.name}: $cause"))
                owner.completion.complete(issues)
                issues
            } catch (failure: Throwable) {
                owner.completion.completeExceptionally(failure)
                throw failure
            }
        }
    }

    private fun startTerminalFileCleanup(
        dispatcher: FileTransferDispatcher,
        epoch: ConnectionEpoch,
        target: ConnectionState,
        cause: String,
        failureKind: FileTransferFailureKind,
        retryability: Retryability
    ): TerminalFileCleanup {
        val began = CompletableDeferred<BoundedOperationResult<Unit>>()
        val cleanup = RetainedSessionCleanup(
            operationDispatcher = cleanupOperationDispatcher,
            onFailure = { logger.warn("Retained session $sessionId file-transfer cleanup failed", it) }
        ) {
            val jobs = try {
                dispatcher.beginCloseAll(
                    reason = "session $sessionId ${target.name}: $cause",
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
            dispatcher.awaitCloseAll(jobs)
        }
        cleanup.start()
        return TerminalFileCleanup(began, cleanup)
    }

    /**
     * Latch the clean-`Closed` outcome for a CLOSE frame received from the
     * peer. AUDIT-2026-07 (SES-1): since the remote-termination determinism
     * fix, this is only reachable from `routeEvents`' `ProtocolEvent.Close`
     * branch — a wire that ends *without* a CLOSE frame routes through
     * [onConnectionLost] instead, so a received CLOSE is the single
     * remote-side classification that yields `Closed`.
     *
     * Proceeds from `Connected` AND from `Reconnecting`: the CLOSE frame is
     * authoritative over a concurrent raw-terminal classification. The frame
     * always enters the event pipeline before the read flow completes, so a
     * session that raced into `Reconnecting` off the raw-state flip (the
     * `observeRawState` deferral window elapsed under load) is corrected to
     * the spec-mandated `Closed` as soon as the buffered CLOSE is processed;
     * the reconnect retry loop re-checks state before every dial, and
     * [rearmWith] refuses adoption once the session is terminal.
     *
     * [rearmWith] snapshots the old epoch under [connectionLock], then cancels
     * and joins its runtime (including `routeEvents`) outside that lock.
     * Cleanup failure, including a join timeout, aborts rearm.
     * `rearmLock.tryLock()` rejects concurrent adoption. Only after successful
     * cleanup does the commit re-acquire [connectionLock], validate the captured
     * epoch, install the replacement, publish `Connected`, and start the new
     * epoch. Thus an old `routeEvents` cannot process a CLOSE after a replacement
     * is successfully installed.
     *
     * Terminal states still win: [transitionToTerminal] re-checks state under
     * [connectionLock] and, with its default `allowFromClosing = false`, never
     * overrides a local `Closing` or a prior `Closed` / `Failed` outcome.
     */
    internal suspend fun markCleanlyClosed(epoch: ConnectionEpoch) {
        val proceed = connectionLock.withLock {
            epochToken === epoch.epochToken && (
                state.value == ConnectionState.Connected ||
                    state.value == ConnectionState.Reconnecting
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

    /**
     * Single entry point for "this epoch's connection died". Decides whether
     * to retry (transition to [ConnectionState.Reconnecting] and invoke the
     * handler) or fail terminally (transition to [ConnectionState.Failed]).
     *
     * Holds [connectionLock] only long enough to make the decision so the
     * retry coroutine, which itself takes the lock inside [rearmWith], does
     * not deadlock.
     */
    internal suspend fun onConnectionLost(cause: String, expectedEpoch: ConnectionEpoch? = null) {
        // Decide under the lock:
        //   - shouldFail = "transition to Failed via transitionToTerminal"
        //   - handler    = "kick off a reconnect attempt"
        // Only one is true; both can be false (already terminal / Reconnecting).
        var shouldFail = false
        var reconnectWatchdogToStart: Job? = null
        val handler: ReconnectHandler? = connectionLock.withLock {
            if (terminalTransitionClaim != null || (expectedEpoch != null && epochToken !== expectedEpoch.epochToken)) {
                null
            } else when (state.value) {
                ConnectionState.Connected -> {
                    if (connectionInfo.value.lastFailure == null) {
                        session.recordFailure(SessionFailureKind.Transport, retryable = true)
                    }
                    val h = session.reconnectHandler
                    if (h == null) {
                        shouldFail = true  // hand off to transitionToTerminal below
                        null
                    } else {
                        // Register before the handler can run: an immediate
                        // rearm must be able to cancel even a not-yet-started timer.
                        val token = Any()
                        val watchdog = scope.launch(start = CoroutineStart.LAZY) {
                            keepAlive.watchReconnectEpisode(token, cause) { observedToken ->
                                connectionLock.withLock {
                                    reconnectEpisode?.token === observedToken &&
                                        terminalTransitionClaim == null &&
                                        state.value == ConnectionState.Reconnecting
                                }
                            }
                        }
                        reconnectEpisode = ReconnectEpisode(token, watchdog)
                        reconnectWatchdogToStart = watchdog
                        // The independent path collector and public state
                        // observers do not take connectionLock. Capture the
                        // baseline before publication lets them deliver a wake.
                        h.onWillReconnect()
                        state.value = ConnectionState.Reconnecting
                        h
                    }
                }
                else -> null  // already Reconnecting / Closing / Closed / Failed — leave it
            }
        }
        if (handler != null) {
            logger.debug("Session $sessionId: connection lost ($cause), starting reconnect")
            // Run on the session scope so close() / kit.stop() cancel it.
            scope.launch {
                try {
                    handler.onConnectionLost(session)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Throwable) {
                    logger.warn("Session $sessionId: reconnect handler failed", failure)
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
}

/**
 * How long `close()` waits for the best-effort CLOSE frame to reach the
 * wire before proceeding with teardown. Bounds only the wait — the
 * send job itself is left to be unblocked by the connection close
 * inside `transitionToTerminal` (see the comment in `close()`).
 */
internal const val CLOSE_FRAME_TIMEOUT_MS: Long = 2_000

/**
 * Aggregate elapsed allowance for local/remote terminal controlled
 * waits, including followers. Leaves nominal headroom within the
 * manager's 10 s observation. Locks, scheduling and inline callbacks
 * are accounted but not preempted; this is not a hard API latency SLA.
 */
internal const val SESSION_CLOSE_BUDGET_MS: Long = 8_000

/** Per-phase caps, further limited by the terminal aggregate budget. */
internal const val SESSION_RESOURCE_CLOSE_TIMEOUT_MS: Long = 2_000
internal const val SESSION_RUNTIME_CLOSE_TIMEOUT_MS: Long = 2_000

internal data class ProtocolTarget(
    val connection: RawConnection,
    val protocolState: ProtocolSessionState,
    val epochToken: ConnectionEpochToken
)

internal data class ConnectionEpoch(
    val connection: RawConnection,
    val readerJob: Job?,
    val runtimeJob: CompletableJob?,
    val epochToken: ConnectionEpochToken
)

/** Referential generation marker and single-close owner; unlike a counter it cannot wrap. */
internal class ConnectionEpochToken {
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
internal class ReconnectEpisode(val token: Any, val watchdog: Job)

internal class SessionCloseOwner(val budget: SessionCleanupBudget) {
    val completion = CompletableDeferred<List<CleanupIssue>>()
}

internal class TerminalFileCleanup(
    val began: CompletableDeferred<BoundedOperationResult<Unit>>,
    val cleanup: RetainedSessionCleanup<Unit>
)
