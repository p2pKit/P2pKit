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
import dev.p2pkit.core.protocol.P2pProtocol
import dev.p2pkit.core.protocol.ProtocolEvent
import dev.p2pkit.core.protocol.ProtocolSessionState
import dev.p2pkit.core.security.PlatformSecureRandom
import dev.p2pkit.core.transfer.FileTransferConfig
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import dev.p2pkit.core.transfer.PreparedFileSource
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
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
 * current epoch's events channel — DATA → [incoming], PING → reply with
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
    private val random: Random = PlatformSecureRandom,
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
        get() = epochManager.currentProtocolState().secure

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

    /**
     * Wired by [SessionManager] for outgoing sessions when
     * [dev.p2pkit.core.ReconnectPolicy.Enabled] is configured. Null for
     * incoming sessions or when the policy is `Disabled`.
     */
    internal var reconnectHandler: ReconnectHandler? = null

    private val keepAliveMonitor: SessionKeepAlive = SessionKeepAlive(
        sessionId = id,
        scope = scope,
        state = state,
        protocol = protocol,
        sendMutex = sendMutex,
        keepAlive = keepAlive,
        monotonicClock = monotonicClock,
        logger = logger,
        onConnectionLost = { cause, epoch -> epochManager.onConnectionLost(cause, epoch) },
        onSecureTerminalFailure = { failure, epoch -> epochManager.transitionForSecureFailure(failure, epoch) }
    )

    private val epochManager: SessionEpochManager = SessionEpochManager(
        session = this,
        sessionId = id,
        sessionJob = sessionJob,
        scope = scope,
        initialConnection = initialConnection,
        initialEvents = initialEvents,
        initialReaderJob = initialReaderJob,
        initialProtocolState = initialProtocolState,
        state = _state,
        connectionInfo = _connectionInfo,
        protocol = protocol,
        sendMutex = sendMutex,
        applicationMessages = applicationMessages,
        applicationEmissionMutex = applicationEmissionMutex,
        getApplicationDeliveryJob = { applicationDeliveryJob },
        drainQueuedApplicationMessages = { drainQueuedApplicationMessages() },
        getFileTransferDispatcherIfInitialized = {
            if (fileTransferDispatcherLazy.isInitialized()) fileTransferDispatcherLazy.value else null
        },
        keepAlive = keepAliveMonitor,
        routeEvents = { channel, epoch -> routeEvents(channel, epoch) },
        cleanupClock = cleanupClock,
        cleanupOperationDispatcher = cleanupOperationDispatcher,
        cleanupDeadlineDispatcher = cleanupDeadlineDispatcher,
        applicationDeliveryCloseTimeoutMillis = applicationDeliveryCloseTimeoutMillis,
        sessionProfile = sessionProfile,
        admittedAs = admittedAs,
        logger = logger,
        afterTerminalClaimForTest = afterTerminalClaimForTest,
        afterTerminalStatePublishedForTest = afterTerminalStatePublishedForTest,
        afterApplicationDeliveryDrainForTest = afterApplicationDeliveryDrainForTest,
        beforeRearmRawCloseForTest = beforeRearmRawCloseForTest
    )

    private val fileTransferDispatcherLazy: Lazy<FileTransferDispatcher> = lazy {
        FileTransferDispatcher(
            sessionId = id,
            remotePeer = peer,
            protocol = protocol,
            getConnection = { epochManager.currentConnection() },
            getProtocolState = { epochManager.currentProtocolState() },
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
        epochManager.startEpoch()
    }

    internal fun markRegistrationCommitted() {
        registrationCommitted.value = true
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
        val target = epochManager.connectedProtocolTarget("send", expectedGeneration)
        // AUDIT-2026-07 (API-2): see [typedSendBoundary].
        typedSendBoundary("send") {
            sendMutex.withLock {
                epochManager.ensureProtocolTargetActive(target, "send")
                requireLiveAdmission() // A revoked profile may have waited behind another write.
                protocol.sendMessage(target.connection, message, target.protocolState)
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
        epochManager.requireConnectedForFileTransfer()
    }

    override suspend fun close() {
        epochManager.close()
    }

    internal suspend fun retireLostEpochBeforeReconnect(): Boolean =
        epochManager.retireLostEpochBeforeReconnect()

    internal suspend fun rearmWith(
        newConnection: RawConnection,
        newEvents: ReceiveChannel<ProtocolEvent>,
        newProtocolState: ProtocolSessionState = ProtocolSessionState.legacy(),
        newReaderJob: Job? = null
    ): Boolean = epochManager.rearmWith(
        newConnection = newConnection,
        newEvents = newEvents,
        newProtocolState = newProtocolState,
        newReaderJob = newReaderJob
    )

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

    internal suspend fun markFailedAfterExhaustion(
        kind: SessionFailureKind = SessionFailureKind.ReconnectExhausted
    ) {
        epochManager.markFailedAfterExhaustion(kind)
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
                                epochManager.transitionToTerminal(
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
                        is ProtocolEvent.Pong -> keepAliveMonitor.recordPong()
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
                            // `SessionEpochManager.markCleanlyClosed`.
                            epochManager.markCleanlyClosed(epoch)
                            return
                        }
                        is ProtocolEvent.PeerError -> {
                            logger.warn("Session $id: peer error: ${event.reason}")
                            epochManager.onConnectionLost("peer error: ${event.reason}", expectedEpoch = epoch)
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
                        epochManager.markCleanlyClosed(epoch)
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
            // `onConnectionLost`: outgoing sessions with a reconnect handler
            // deterministically enter Reconnecting; sessions without one
            // (incoming, or ReconnectPolicy.Disabled) deterministically reach
            // Failed. Never the clean-Closed outcome — "clean closes never
            // retry" requires the inverse too: a hangup without CLOSE is not
            // a clean close. (Pre-2026-07 this branch called
            // markCleanlyClosed(), racing `observeRawState` for the terminal
            // outcome on every remote loss.)
            epochManager.onConnectionLost("remote hangup without CLOSE frame", expectedEpoch = epoch)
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
                epochManager.transitionToTerminal(
                    ConnectionState.Failed, "Live authorization rejected", expectedEpoch = epoch,
                    sessionFailure = SessionFailureKind.Authorization
                )
            }
            is ClosedReceiveChannelException -> {
                epochManager.onConnectionLost(
                    "remote hangup without CLOSE frame (receive on closed channel)",
                    expectedEpoch = epoch
                )
            }
            is P2pError.FileTransferFailed -> {
                if (e.kind == FileTransferFailureKind.TRANSFER_PROTOCOL) {
                    logger.warn("Session $id: structural file-transfer protocol violation", e)
                    epochManager.transitionToTerminal(
                        target = ConnectionState.Failed,
                        cause = e.reason,
                        fileFailureKind = FileTransferFailureKind.TRANSFER_PROTOCOL,
                        fileRetryability = Retryability.NOT_RETRYABLE,
                        expectedEpoch = epoch,
                        sessionFailure = SessionFailureKind.Protocol
                    )
                } else {
                    logger.warn("Session $id: routeEvents file-transfer failure", e)
                    epochManager.onConnectionLost(
                        "routeEvents threw: ${e.message ?: e::class.simpleName}",
                        expectedEpoch = epoch
                    )
                }
            }
            is P2pError.ProtocolError -> {
                logger.warn("Session $id: authenticated protocol violation", e)
                epochManager.transitionToTerminal(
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
                epochManager.transitionToTerminal(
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
                epochManager.transitionToTerminal(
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
                epochManager.transitionToTerminal(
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
                if (!epochManager.isLiveConnectedEpoch(epoch)) return
                if (!pongFailure) {
                    logger.warn("Session $id: routeEvents failed", e)
                    epochManager.onConnectionLost(
                        "routeEvents threw: ${e.message ?: e::class.simpleName}",
                        expectedEpoch = epoch
                    )
                } else if (!epoch.epochToken.rawCloseStarted.isCompleted) {
                    logger.warn("Session $id: failed to send PONG", e)
                    epochManager.onConnectionLost(
                        "PONG send failed: ${e.message ?: e::class.simpleName}",
                        expectedEpoch = epoch
                    )
                }
                // Retirement-induced PONG write failure is retryable, but
                // cannot hide typed terminal failures or abandon queued CLOSE.
            }
        }
    }

    /**
     * Called by [SessionManager.applyPathChange] when the host device's
     * network path transitions to [dev.p2pkit.core.NetworkPathStatus.Unsatisfied].
     * Routes through `onConnectionLost` so the existing
     * Connected→Reconnecting (or Connected→Failed when no reconnect
     * handler is wired) gate runs untouched. The mutex inside
     * `onConnectionLost` makes this safe to call concurrently with PING
     * failures or with `observeRawState` reacting to the same network drop.
     */
    internal suspend fun notifyPathLost() {
        epochManager.onConnectionLost("network path unsatisfied")
    }

    private companion object {
        private const val MAX_TRANSFER_FAILURE_REASON_CHARS: Int = 512

        const val MAX_QUEUED_APPLICATION_MESSAGES: Int = 64

        /** Approximate retention-policy budget for queued and in-flight application messages, not wire/total heap. */
        const val MAX_QUEUED_APPLICATION_BYTES: Long = 8L * 1024L * 1024L

        // Policy allowances, not portable object-layout measurements. Keep these properties explicitly private.
        private const val APPLICATION_MESSAGE_RETENTION_ALLOWANCE_BYTES: Long = 512L
        private const val METADATA_ENTRY_RETENTION_ALLOWANCE_BYTES: Long = 256L
        private const val RETENTION_BYTES_PER_CODE_UNIT: Long = 2L
    }
}
