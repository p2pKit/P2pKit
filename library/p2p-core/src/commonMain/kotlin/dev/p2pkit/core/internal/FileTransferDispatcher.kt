package dev.p2pkit.core.internal

import dev.p2pkit.core.FileTransferFailureKind
import dev.p2pkit.core.FileTransferPhase
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.Peer
import dev.p2pkit.core.Retryability
import dev.p2pkit.core.internal.security.Sha256Hasher
import dev.p2pkit.core.protocol.DefaultP2pProtocol
import dev.p2pkit.core.protocol.FileOfferPayload
import dev.p2pkit.core.protocol.FileResultCode
import dev.p2pkit.core.protocol.Frame
import dev.p2pkit.core.protocol.FrameFlags
import dev.p2pkit.core.protocol.MessageId
import dev.p2pkit.core.protocol.P2pProtocol
import dev.p2pkit.core.protocol.PacketType
import dev.p2pkit.core.protocol.ProtocolFeatures
import dev.p2pkit.core.protocol.ProtocolSessionState
import dev.p2pkit.core.protocol.SecureFileCommit
import dev.p2pkit.core.protocol.SecureFileFinish
import dev.p2pkit.core.protocol.SecureFileOffer
import dev.p2pkit.core.protocol.SecureFileResult
import dev.p2pkit.core.protocol.streamFileDataDirect
import dev.p2pkit.core.transfer.FileTransferConfig
import dev.p2pkit.core.transfer.FileTransferDestination
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import dev.p2pkit.core.transfer.PreparedFileSource
import dev.p2pkit.core.transfer.PreparedSourceChangedException
import dev.p2pkit.core.transfer.StorageCapacityCheckingFileTransferDestination
import dev.p2pkit.core.transfer.acceptedIdleTimeoutMillis
import dev.p2pkit.core.transfer.commitTimeoutMillis
import dev.p2pkit.core.transfer.isTerminal
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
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
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import kotlin.concurrent.Volatile
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.random.Random

/**
 * Per-session file-transfer owner. The dispatcher mutex protects only map and
 * timer ownership. Application source/sink I/O is serialized by each transfer
 * and always runs after map ownership has been resolved.
 */
internal class FileTransferDispatcher(
    internal val sessionId: String,
    private val remotePeer: Peer,
    internal val protocol: P2pProtocol,
    internal val getConnection: () -> RawConnection,
    private val getProtocolState: () -> ProtocolSessionState = { ProtocolSessionState.legacy() },
    internal val sendMutex: Mutex,
    internal val config: FileTransferConfig,
    internal val scope: CoroutineScope,
    private val random: Random,
    internal val logger: P2pLogger,
    private val independentOperationDispatcher: CoroutineDispatcher = blockingIoDispatcher(),
    internal val independentCleanupDispatcher: CoroutineDispatcher =
        blockingApplicationCleanupDispatcher(),
    private val outgoingReadDispatcher: CoroutineDispatcher? = blockingFileReadDispatcher(),
    internal val protocolOperationDispatcher: CoroutineDispatcher = blockingProtocolDispatcher(),
    internal val operationDeadlineDispatcher: CoroutineDispatcher = Dispatchers.Default,
    internal val monotonicClock: () -> Long = ::monotonicTimeMillis
) {

    private val incomingOffers = MutableSharedFlow<P2pFileOffer>(
        replay = 0,
        extraBufferCapacity = MAX_INCOMING_OFFER_EVENT_BUFFER,
        onBufferOverflow = BufferOverflow.SUSPEND
    )
    val incomingFiles: SharedFlow<P2pFileOffer> = incomingOffers.asSharedFlow()

    private val _pendingFileOffers = MutableStateFlow<List<P2pFileOffer>>(emptyList())
    val pendingFileOffers: StateFlow<List<P2pFileOffer>> = _pendingFileOffers.asStateFlow()

    internal val outgoing: MutableMap<MessageId, OutgoingEntry> = mutableMapOf()
    internal val incoming: MutableMap<MessageId, IncomingEntry> = mutableMapOf()

    /**
     * Authenticated inbound transactions that reached a terminal outcome in
     * the current connection epoch. Entries are never evicted within an
     * epoch: evicting one would let a delayed/replayed FILE_OFFER publish a
     * second application offer and potentially commit the same transaction
     * twice. Admission reserves one ledger slot for every live secure offer,
     * so terminal registration can remain atomic with map removal.
     */
    internal val terminalIncoming: MutableMap<MessageId, TerminalIncomingTransaction> =
        mutableMapOf()
    internal val ambiguousIncomingTransferIds: MutableSet<MessageId> = mutableSetOf()
    internal var ambiguousIncomingCapacityExhausted: Boolean = false
    internal val lock = Mutex()

    /**
     * Non-cooperative application callbacks and protocol writers run on
     * independent jobs so their callers retain a real deadline. Keep separate
     * admission gates: a wedged destination must not consume the capacity
     * needed to report its terminal result to the peer. A timed-out worker
     * retains its permit until it actually exits, bounding detached work even
     * when application/native code ignores cancellation indefinitely.
     */
    private val applicationOperationGate = Semaphore(MAX_CONCURRENT_FILE_OPERATIONS)
    internal val cleanupOperationGate = Semaphore(MAX_CONCURRENT_FILE_OPERATIONS)
    internal val protocolOperationGate = Semaphore(MAX_CONCURRENT_FILE_OPERATIONS)
    private val outgoingStreamGate = Semaphore(MAX_CONCURRENT_OUTGOING_STREAMS)

    @Volatile
    internal var closed: Boolean = false

    /**
     * Referential write generation. [reopen] replaces it while the session
     * owns [sendMutex] across its raw-connection swap. Every transfer entry
     * retains the generation in which it was admitted, so an application
     * coroutine queued before reconnect is rejected after acquiring the mutex
     * instead of resolving [getConnection] to the replacement stream.
     */
    @Volatile
    internal var writeEpoch: FileTransferWriteEpoch = FileTransferWriteEpoch()

    internal val wire: FileTransferWireHelpers = FileTransferWireHelpers(this)
    private val watchdogs: FileTransferWatchdogs = FileTransferWatchdogs(this)

    // ---- Outgoing API ----

    suspend fun sendFile(
        name: String,
        sizeBytes: Long,
        mimeType: String?,
        source: RawSource
    ): P2pFileTransfer {
        if (getProtocolState().secure) {
            throw fileFailure(
                kind = FileTransferFailureKind.UNSUPPORTED_FEATURE,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = null,
                reason = "Authenticated file transfer requires a PreparedFileSource"
            )
        }
        if (sizeBytes < 0L) {
            val cause = IllegalArgumentException("sizeBytes must be non-negative, got $sizeBytes")
            throw fileFailure(
                kind = FileTransferFailureKind.INVALID_METADATA,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = null,
                reason = cause.message ?: "sizeBytes must be non-negative",
                cause = cause
            )
        }
        if (sizeBytes > config.maxFileSizeBytes) {
            throw P2pError.PayloadTooLarge(config.maxFileSizeBytes, sizeBytes)
        }
        config.requireSupportedChunkCount(sizeBytes, secure = false)

        val payload = FileOfferPayload(name = name, sizeBytes = sizeBytes, mimeType = mimeType)
        try {
            FileOfferPayload.validate(payload)
        } catch (e: IllegalArgumentException) {
            throw fileFailure(
                kind = FileTransferFailureKind.INVALID_METADATA,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = null,
                reason = e.message ?: "Invalid file-offer metadata",
                cause = e
            )
        }

        val entry = try {
            lock.withLock {
                if (closed) {
                    throw fileFailure(
                        kind = FileTransferFailureKind.REMOTE_DISCONNECTED,
                        phase = FileTransferPhase.OFFER,
                        retryability = Retryability.RETRY_NEW_SESSION,
                        transferId = null,
                        reason = "Session $sessionId is closed; cannot start file transfer"
                    )
                }
                requireOutgoingCapacityLocked()
                val transferId = allocateTransferIdLocked()
                val handle = OutgoingFileTransferImpl(
                    peer = remotePeer,
                    name = name,
                    sizeBytes = sizeBytes,
                    mimeType = mimeType,
                    transferId = transferId,
                    source = source,
                    dispatcher = this
                )
                OutgoingEntry(handle, writeEpoch).also { outgoing[transferId] = it }
            }
        } catch (e: Throwable) {
            withContext(NonCancellable) {
                cleanupOutgoingSource(source, "failed outgoing registration")
            }
            throw e
        }

        val transferId = entry.handle.transferId
        var offerWritten = false
        try {
            wire.sendInitialOfferWithinDeadline(entry) { connection ->
                protocol.sendFileOffer(connection, transferId, payload)
            }
            offerWritten = true
            withContext(NonCancellable) { watchdogs.armOutgoingOfferWatchdog(entry) }
            currentCoroutineContext().ensureActive()
        } catch (e: CancellationException) {
            withContext(NonCancellable) {
                removeOutgoing(transferId, entry)?.cancelJobs()
                entry.handle.setState(
                    FileTransferState.Cancelled(
                        if (offerWritten) {
                            "sendFile cancelled after FILE_OFFER was written"
                        } else {
                            "sendFile cancelled before FILE_OFFER was written"
                        }
                    )
                )
                // A writer can put the complete offer on the wire and then
                // throw. An unknown FILE_CANCEL is harmless, whereas omitting
                // compensation can leave a remote retained offer alive.
                wire.sendCleanupBestEffort(
                    "cancelled registration FILE_CANCEL for $transferId",
                    entry.writeEpoch
                ) { connection ->
                    protocol.sendFileCancel(connection, transferId, "sendFile was cancelled")
                }
            }
            throw e
        } catch (e: Throwable) {
            val err = failureFromCause(
                kind = FileTransferFailureKind.TRANSPORT,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.RETRY_NEW_SESSION,
                transferId = transferId,
                prefix = "FILE_OFFER write failed",
                cause = e
            )
            withContext(NonCancellable) {
                removeOutgoing(transferId, entry)?.cancelJobs()
                entry.handle.markFailed(err)
                wire.sendCleanupBestEffort(
                    "failed registration FILE_CANCEL for $transferId",
                    entry.writeEpoch
                ) { connection ->
                    protocol.sendFileCancel(connection, transferId, "offer registration failed")
                }
            }
            currentCoroutineContext().ensureActive()
            throw err
        }
        return entry.handle
    }

    suspend fun sendPreparedFile(
        name: String,
        mimeType: String?,
        source: PreparedFileSource
    ): P2pFileTransfer {
        val state = getProtocolState()
        if (!state.secure || !state.supports(ProtocolFeatures.FILE_COMMIT_SHA256_V1)) {
            throw fileFailure(
                kind = FileTransferFailureKind.UNSUPPORTED_FEATURE,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = null,
                reason = "Peer did not negotiate ${ProtocolFeatures.FILE_COMMIT_SHA256_V1}"
            )
        }
        val sourceSnapshot = try {
            when (
                val result = runBoundedIndependentOperation(
                    timeoutMillis = config.offerTimeoutMillis,
                    preserveCancellation = false,
                    operationDispatcher = independentOperationDispatcher,
                    deadlineDispatcher = operationDeadlineDispatcher,
                    operationGate = applicationOperationGate
                ) {
                    PreparedSourceSnapshot(source.sizeBytes, source.sha256)
                }
            ) {
                is BoundedOperationResult.Success -> result.value
                is BoundedOperationResult.Failure -> throw classifyCallbackCancellation(
                    result.cause,
                    FileTransferFailureKind.SOURCE_IO,
                    FileTransferPhase.SOURCE_READ,
                    Retryability.RETRY_AFTER_USER_ACTION,
                    null,
                    "prepared source snapshot failed"
                )
                is BoundedOperationResult.TimedOut -> throw fileFailure(
                    kind = FileTransferFailureKind.TIMEOUT,
                    phase = FileTransferPhase.SOURCE_READ,
                    retryability = Retryability.RETRY_AFTER_USER_ACTION,
                    transferId = null,
                    reason = "prepared source snapshot did not finish within ${result.timeoutMillis}ms",
                    cause = result.cause
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            throw failureFromCause(
                kind = FileTransferFailureKind.SOURCE_IO,
                phase = FileTransferPhase.SOURCE_READ,
                retryability = Retryability.RETRY_AFTER_USER_ACTION,
                transferId = null,
                prefix = "prepared source snapshot failed",
                cause = e
            )
        }
        val sizeBytes = sourceSnapshot.sizeBytes
        val expectedDigest = sourceSnapshot.sha256
        if (sizeBytes < 0L) {
            throw fileFailure(
                kind = FileTransferFailureKind.INVALID_METADATA,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = null,
                reason = "Prepared source sizeBytes must be non-negative"
            )
        }
        if (sizeBytes > config.maxFileSizeBytes) {
            throw P2pError.PayloadTooLarge(config.maxFileSizeBytes, sizeBytes)
        }
        config.requireSupportedChunkCount(sizeBytes, secure = true)
        val base = FileOfferPayload(name, sizeBytes, mimeType)
        try {
            FileOfferPayload.validate(base)
        } catch (e: IllegalArgumentException) {
            throw fileFailure(
                kind = FileTransferFailureKind.INVALID_METADATA,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = null,
                reason = e.message ?: "Invalid file-offer metadata",
                cause = e
            )
        }

        val pair = lock.withLock {
            if (closed) {
                throw fileFailure(
                    kind = FileTransferFailureKind.REMOTE_DISCONNECTED,
                    phase = FileTransferPhase.OFFER,
                    retryability = Retryability.RETRY_NEW_SESSION,
                    transferId = null,
                    reason = "Session $sessionId is closed; cannot start file transfer"
                )
            }
            requireOutgoingCapacityLocked()
            val transferId = allocateTransferIdLocked()
            val secureOffer = SecureFileOffer.create(
                transferId, name, sizeBytes, mimeType, expectedDigest
            )
            val handle = OutgoingFileTransferImpl(
                peer = remotePeer,
                name = name,
                sizeBytes = sizeBytes,
                mimeType = mimeType,
                transferId = transferId,
                source = null,
                preparedSource = source,
                expectedDigest = expectedDigest,
                offerHash = secureOffer.offerHash,
                dispatcher = this
            )
            OutgoingEntry(handle, writeEpoch).also { outgoing[transferId] = it } to secureOffer
        }
        val entry = pair.first
        val secureOffer = pair.second
        var offerWritten = false
        try {
            wire.sendInitialOfferWithinDeadline(entry) { connection ->
                protocol.sendSecureFileOffer(connection, secureOffer)
            }
            offerWritten = true
            withContext(NonCancellable) { watchdogs.armOutgoingOfferWatchdog(entry) }
            currentCoroutineContext().ensureActive()
        } catch (e: CancellationException) {
            withContext(NonCancellable) {
                removeOutgoing(entry.handle.transferId, entry)?.cancelJobs()
                entry.handle.setState(
                    FileTransferState.Cancelled(
                        if (offerWritten) {
                            "sendFile cancelled after FILE_OFFER was written"
                        } else {
                            "sendFile cancelled before FILE_OFFER was written"
                        }
                    )
                )
                wire.sendCleanupBestEffort(
                    "cancelled registration FILE_CANCEL for ${entry.handle.transferId}",
                    entry.writeEpoch
                ) { connection ->
                    protocol.sendFileCancel(
                        connection,
                        entry.handle.transferId,
                        "sendFile was cancelled"
                    )
                }
            }
            throw e
        } catch (e: Throwable) {
            val error = failureFromCause(
                FileTransferFailureKind.TRANSPORT,
                FileTransferPhase.OFFER,
                Retryability.RETRY_NEW_SESSION,
                entry.handle.transferId,
                "FILE_OFFER write failed",
                e
            )
            withContext(NonCancellable) {
                removeOutgoing(entry.handle.transferId, entry)?.cancelJobs()
                entry.handle.markFailed(error)
                wire.sendCleanupBestEffort(
                    "failed registration FILE_CANCEL for ${entry.handle.transferId}",
                    entry.writeEpoch
                ) { connection ->
                    protocol.sendFileCancel(
                        connection,
                        entry.handle.transferId,
                        "offer registration failed"
                    )
                }
            }
            currentCoroutineContext().ensureActive()
            throw error
        }
        return entry.handle
    }

    suspend fun cancelOutgoing(handle: OutgoingFileTransferImpl, reason: String?) {
        val entry = lock.withLock {
            val current = outgoing[handle.transferId] ?: return
            if (current.handle !== handle) return
            outgoing.remove(handle.transferId)
            current
        }
        withContext(NonCancellable) {
            entry.cancelJobs()
            val changed = terminalizeOutgoing(
                entry,
                FileTransferState.Cancelled(reason),
                "cancelled outgoing transfer ${handle.transferId}"
            )
            if (changed) {
                wire.sendCleanupBestEffort(
                    "FILE_CANCEL for ${handle.transferId}",
                    entry.writeEpoch
                ) { connection ->
                    protocol.sendFileCancel(connection, handle.transferId, reason)
                }
            }
        }
        currentCoroutineContext().ensureActive()
    }

    // ---- Incoming API ----

    suspend fun acceptOffer(session: IncomingFileSession, sink: RawSink): P2pFileTransfer {
        if (session.secureOffer != null) {
            throw fileFailure(
                kind = FileTransferFailureKind.UNSUPPORTED_FEATURE,
                phase = FileTransferPhase.ACCEPT,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = session.transferId,
                reason = "Authenticated file transfer requires a FileTransferDestination"
            )
        }
        val entry = lock.withLock {
            val current = incoming[session.transferId]
                ?: throw IllegalStateException("Offer ${session.id} is no longer pending")
            if (current.session !== session) {
                throw IllegalStateException("Offer ${session.id} is no longer the current offer")
            }
            if (current.phase != IncomingPhase.OFFERED || session.state.value.isTerminal()) {
                throw IllegalStateException("Offer ${session.id} was already accepted or rejected")
            }
            current.phase = IncomingPhase.ACCEPTING
            current.offerTimer?.cancel()
            current.offerTimer = null
            current
        }

        val installed = try {
            session.installReceiver(sink)
        } catch (e: CancellationException) {
            val response = IncomingTerminalResponse.Cancel("receiver acceptance cancelled")
            withContext(NonCancellable) {
                val removed = removeIncoming(session.transferId, entry)
                removed?.cancelJobs()
                entry.acceptanceCommitted.complete(false)
                terminalizeIncoming(
                    entry,
                    FileTransferState.Cancelled("accept cancelled while installing receiver")
                )
                if (removed != null) {
                    wire.sendIncomingTerminalResponse(
                        session.transferId,
                        response,
                        entry.writeEpoch,
                        "cancelled receiver install"
                    )
                }
            }
            throw e
        } catch (e: Throwable) {
            val error = fileFailureFromCause(
                FileTransferFailureKind.STORAGE,
                FileTransferPhase.ACCEPT,
                Retryability.RETRY_AFTER_USER_ACTION,
                session.transferId,
                "receiver install failed",
                e
            )
            val response = IncomingTerminalResponse.Cancel("receiver install failed")
            withContext(NonCancellable) {
                val removed = removeIncoming(session.transferId, entry)
                removed?.cancelJobs()
                entry.acceptanceCommitted.complete(false)
                terminalizeIncoming(entry, FileTransferState.Failed(error))
                if (removed != null) {
                    wire.sendIncomingTerminalResponse(
                        session.transferId,
                        response,
                        entry.writeEpoch,
                        "failed receiver install"
                    )
                }
            }
            currentCoroutineContext().ensureActive()
            throw error
        }

        if (!installed) {
            val response = IncomingTerminalResponse.Cancel("receiver acceptance did not commit")
            withContext(NonCancellable) {
                val removed = removeIncoming(session.transferId, entry)
                removed?.cancelJobs()
                entry.acceptanceCommitted.complete(false)
                if (removed != null) {
                    wire.sendIncomingTerminalResponse(
                        session.transferId,
                        response,
                        entry.writeEpoch,
                        "terminal receiver install"
                    )
                }
            }
            currentCoroutineContext().ensureActive()
            throw IllegalStateException("Offer ${session.id} became terminal during acceptance")
        }

        wire.sendFileAcceptWithinDeadline(entry, secure = false)

        withContext(NonCancellable) {
            val committed = lock.withLock {
                val current = incoming[session.transferId]
                if (current === entry && current.phase == IncomingPhase.ACCEPTING) {
                    current.phase = IncomingPhase.ACCEPTED
                    removePendingOfferLocked(current.session)
                    true
                } else {
                    false
                }
            }
            entry.acceptanceCommitted.complete(committed)
            if (committed) watchdogs.armAcceptedDeadlines(entry)
        }
        return session
    }

    suspend fun acceptOffer(
        session: IncomingFileSession,
        destination: FileTransferDestination
    ): P2pFileTransfer {
        if (session.secureOffer == null) {
            throw fileFailure(
                kind = FileTransferFailureKind.UNSUPPORTED_FEATURE,
                phase = FileTransferPhase.ACCEPT,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = session.transferId,
                reason = "Legacy file transfer does not support durable destinations"
            )
        }
        val entry = lock.withLock {
            val current = incoming[session.transferId]
                ?: throw IllegalStateException("Offer ${session.id} is no longer pending")
            if (current.session !== session) {
                throw IllegalStateException("Offer ${session.id} is no longer the current offer")
            }
            if (current.phase != IncomingPhase.OFFERED || session.state.value.isTerminal()) {
                throw IllegalStateException("Offer ${session.id} was already accepted or rejected")
            }
            current.phase = IncomingPhase.ACCEPTING
            current.offerTimer?.cancel()
            current.offerTimer = null
            current
        }
        val sink = try {
            when (
                val result = runBoundedIndependentOperation(
                    timeoutMillis = config.offerTimeoutMillis,
                    preserveCancellation = false,
                    operationDispatcher = independentOperationDispatcher,
                    deadlineDispatcher = operationDeadlineDispatcher,
                    operationGate = applicationOperationGate,
                    onLateSuccess = {
                        wire.abortUnownedDestination(
                            destination,
                            cause = null,
                            label = "late destination open for ${session.transferId}"
                        )
                    }
                ) {
                    (destination as? StorageCapacityCheckingFileTransferDestination)
                        ?.requireAvailableStorage(session.sizeBytes)
                    destination.openSink()
                }
            ) {
                is BoundedOperationResult.Success -> result.value
                is BoundedOperationResult.Failure -> throw classifyCallbackCancellation(
                    result.cause,
                    FileTransferFailureKind.STORAGE,
                    FileTransferPhase.ACCEPT,
                    Retryability.RETRY_AFTER_USER_ACTION,
                    session.transferId,
                    "destination open failed"
                )
                is BoundedOperationResult.TimedOut -> throw fileFailure(
                    kind = FileTransferFailureKind.TIMEOUT,
                    phase = FileTransferPhase.ACCEPT,
                    retryability = Retryability.RETRY_AFTER_USER_ACTION,
                    session.transferId,
                    "destination open did not finish within ${result.timeoutMillis}ms",
                    result.cause
                )
            }
        } catch (e: CancellationException) {
            val response = IncomingTerminalResponse.Cancel("receiver acceptance cancelled")
            withContext(NonCancellable) {
                val removed = removeIncomingTerminal(session.transferId, entry, response)
                removed?.cancelJobs()
                wire.abortUnownedDestination(
                    destination,
                    cause = null,
                    label = "cancelled destination open for ${session.transferId}"
                )
                terminalizeIncoming(
                    entry,
                    FileTransferState.Cancelled("accept cancelled while opening destination")
                )
                if (removed != null) {
                    wire.sendIncomingTerminalResponse(
                        session.transferId,
                        response,
                        entry.writeEpoch,
                        "cancelled destination open"
                    )
                }
            }
            throw e
        } catch (e: Throwable) {
            val error = fileFailureFromCause(
                FileTransferFailureKind.STORAGE,
                FileTransferPhase.ACCEPT,
                Retryability.RETRY_AFTER_USER_ACTION,
                session.transferId,
                "destination open failed",
                e
            )
            wire.failDestinationSetup(entry, destination, error, "failed destination open")
        }
        val installed = try {
            session.installReceiver(sink, destination)
        } catch (e: CancellationException) {
            val response = IncomingTerminalResponse.Cancel("receiver acceptance cancelled")
            withContext(NonCancellable) {
                val removed = removeIncomingTerminal(session.transferId, entry, response)
                removed?.cancelJobs()
                wire.abortUnownedDestination(
                    destination,
                    cause = null,
                    label = "cancelled destination install for ${session.transferId}"
                )
                terminalizeIncoming(
                    entry,
                    FileTransferState.Cancelled("accept cancelled while installing destination")
                )
                if (removed != null) {
                    wire.sendIncomingTerminalResponse(
                        session.transferId,
                        response,
                        entry.writeEpoch,
                        "cancelled destination install"
                    )
                }
            }
            throw e
        } catch (e: Throwable) {
            val error = fileFailureFromCause(
                FileTransferFailureKind.STORAGE,
                FileTransferPhase.ACCEPT,
                Retryability.RETRY_AFTER_USER_ACTION,
                session.transferId,
                "destination install failed",
                e
            )
            wire.failDestinationSetup(entry, destination, error, "failed destination install")
        }
        if (!installed) {
            val response = IncomingTerminalResponse.Cancel("receiver acceptance did not commit")
            withContext(NonCancellable) {
                val removed = removeIncomingTerminal(session.transferId, entry, response)
                removed?.cancelJobs()
                wire.abortUnownedDestination(
                    destination,
                    cause = null,
                    label = "terminal destination install for ${session.transferId}"
                )
                if (removed != null) {
                    wire.sendIncomingTerminalResponse(
                        session.transferId,
                        response,
                        entry.writeEpoch,
                        "terminal destination install"
                    )
                }
            }
            currentCoroutineContext().ensureActive()
            throw IllegalStateException("Offer ${session.id} became terminal during acceptance")
        }
        wire.sendFileAcceptWithinDeadline(entry, secure = true)
        withContext(NonCancellable) {
            val committed = lock.withLock {
                val current = incoming[session.transferId]
                if (current === entry && current.phase == IncomingPhase.ACCEPTING) {
                    current.phase = IncomingPhase.ACCEPTED
                    removePendingOfferLocked(current.session)
                    true
                } else false
            }
            entry.acceptanceCommitted.complete(committed)
            if (committed) watchdogs.armAcceptedDeadlines(entry)
        }
        return session
    }

    suspend fun rejectOffer(session: IncomingFileSession, reason: String?) {
        val response = incomingRejectResponse(reason)
        val entry = lock.withLock {
            val current = incoming[session.transferId]
                ?: throw IllegalStateException("Offer ${session.id} is no longer pending")
            if (current.session !== session) {
                throw IllegalStateException("Offer ${session.id} is no longer the current offer")
            }
            if (current.phase != IncomingPhase.OFFERED || session.state.value.isTerminal()) {
                throw IllegalStateException("Offer ${session.id} was already accepted or rejected")
            }
            removeIncomingLocked(current, response)
        }
        withContext(NonCancellable) {
            entry.cancelJobs()
            terminalizeIncoming(entry, FileTransferState.Rejected(reason))
            wire.sendIncomingTerminalResponse(
                transferId = session.transferId,
                response = response,
                expectedEpoch = entry.writeEpoch,
                label = "FILE_REJECT"
            )
        }
        currentCoroutineContext().ensureActive()
    }

    suspend fun cancelIncoming(session: IncomingFileSession, reason: String?) {
        val (entry, response) = lock.withLock {
            val current = incoming[session.transferId] ?: return
            if (current.session !== session) return
            val accepted = current.phase != IncomingPhase.OFFERED
            val terminalResponse = if (accepted) {
                incomingCancelResponse(reason)
            } else {
                incomingRejectResponse(reason)
            }
            removeIncomingLocked(current, terminalResponse) to terminalResponse
        }
        withContext(NonCancellable) {
            entry.cancelJobs()
            val changed = terminalizeIncoming(entry, FileTransferState.Cancelled(reason))
            if (changed) {
                wire.sendIncomingTerminalResponse(
                    transferId = session.transferId,
                    response = response,
                    expectedEpoch = entry.writeEpoch,
                    label = "cancel"
                )
            }
        }
        currentCoroutineContext().ensureActive()
    }

    // ---- Inbound protocol events ----

    suspend fun onFileOffer(
        transferId: MessageId,
        payload: FileOfferPayload,
        secureOffer: SecureFileOffer? = null
    ) {
        if (closed) return
        val eventEpoch = writeEpoch
        val session = IncomingFileSession(
            peer = remotePeer,
            name = payload.name,
            sizeBytes = payload.sizeBytes,
            mimeType = payload.mimeType,
            transferId = transferId,
            secureOffer = secureOffer,
            dispatcher = this
        )
        val insertion = lock.withLock {
            val terminal = terminalIncoming[transferId]
            val existingIncoming = incoming[transferId]
            when {
                closed -> OfferInsertion.CLOSED
                terminal != null && terminal.offer == secureOffer ->
                    OfferInsertion.ReplayTerminal(terminal.response)
                terminal != null -> OfferInsertion.CONFLICT
                ambiguousIncomingCapacityExhausted -> OfferInsertion.Capacity(
                    "ambiguous transfer-id capacity exhausted; reconnect required"
                )
                transferId in ambiguousIncomingTransferIds -> OfferInsertion.RETIRED
                existingIncoming != null && existingIncoming.payload == payload &&
                    existingIncoming.secureOffer == secureOffer ->
                    OfferInsertion.EXACT_DUPLICATE
                existingIncoming != null -> OfferInsertion.CONFLICT
                outgoing.containsKey(transferId) -> OfferInsertion.CONFLICT
                payload.sizeBytes > config.maxFileSizeBytes -> OfferInsertion.Capacity(
                    "sizeBytes ${payload.sizeBytes} exceeds maxFileSizeBytes " +
                        config.maxFileSizeBytes
                )
                !config.hasSupportedChunkCount(payload.sizeBytes) -> OfferInsertion.Capacity(
                    "file requires more than ${Int.MAX_VALUE} chunks"
                )
                incoming.size >= MAX_ACTIVE_INCOMING_TRANSFERS -> OfferInsertion.Capacity(
                    "too many active incoming transfers"
                )
                !hasIncomingByteCapacityLocked(payload.sizeBytes) -> OfferInsertion.Capacity(
                    "aggregate incoming byte capacity " +
                        "${config.maxConcurrentIncomingBytes} would be exceeded"
                )
                secureOffer != null &&
                    secureIncomingTransactionCountLocked() >= MAX_TERMINAL_INCOMING_TRANSACTIONS ->
                    OfferInsertion.Capacity(
                        "authenticated transfer replay ledger capacity exhausted; reconnect required"
                    )
                else -> {
                    val entry = IncomingEntry(session, payload, secureOffer, eventEpoch)
                    incoming[transferId] = entry
                    _pendingFileOffers.value = immutableListSnapshot(
                        _pendingFileOffers.value + session
                    )
                    OfferInsertion.Inserted(entry)
                }
            }
        }
        when (insertion) {
            OfferInsertion.CLOSED -> return
            OfferInsertion.EXACT_DUPLICATE -> {
                logger.debug("Session $sessionId: repeated FILE_OFFER transferId $transferId; ignoring")
                return
            }
            is OfferInsertion.ReplayTerminal -> {
                logger.debug(
                    "Session $sessionId: replayed terminal FILE_OFFER transferId $transferId; " +
                        "replaying terminal response"
                )
                wire.sendIncomingTerminalResponse(
                    transferId = transferId,
                    response = insertion.response,
                    expectedEpoch = eventEpoch,
                    label = "replayed terminal response"
                )
                return
            }
            OfferInsertion.RETIRED -> {
                wire.sendBestEffort("retired-id FILE_CANCEL for $transferId", eventEpoch) { connection ->
                    protocol.sendFileCancel(connection, transferId, "transfer id is retired in this session")
                }
                return
            }
            OfferInsertion.CONFLICT -> throw fileFailure(
                kind = FileTransferFailureKind.TRANSFER_PROTOCOL,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.NOT_RETRYABLE,
                transferId = transferId,
                reason = "Conflicting FILE_OFFER reused transferId $transferId"
            )
            is OfferInsertion.Capacity -> {
                wire.sendBestEffort("capacity FILE_REJECT for $transferId", eventEpoch) { connection ->
                    protocol.sendFileReject(connection, transferId, insertion.reason)
                }
                return
            }
            is OfferInsertion.Inserted -> {
                watchdogs.armIncomingOfferTimer(insertion.entry)
                // This deprecated migration stream is deliberately
                // non-authoritative. Never create a suspending emission job:
                // a slow collector could otherwise retain an unowned child
                // after the offer was rejected or the session closed. Keep
                // admission/close ordering under the ownership lock and drop
                // the event if the bounded migration buffer is full.
                lock.withLock {
                    val entry = insertion.entry
                    if (!closed && incoming[transferId] === entry &&
                        entry.phase == IncomingPhase.OFFERED
                    ) {
                        incomingOffers.tryEmit(entry.session)
                    }
                }
            }
        }
    }

    suspend fun onFileAccept(transferId: MessageId) {
        val entry = lock.withLock {
            val current = outgoing[transferId] ?: return
            if (current.phase != OutgoingPhase.OFFERED) return
            current.phase = OutgoingPhase.STREAMING
            current.timer?.cancel()
            current.timer = null
            current
        }
        if (!entry.handle.setState(FileTransferState.Accepted)) return

        val sender = scope.launch(
            context = outgoingReadDispatcher ?: EmptyCoroutineContext,
            start = CoroutineStart.LAZY
        ) {
            var permitAcquired = false
            try {
                outgoingStreamGate.acquire()
                permitAcquired = true
                currentCoroutineContext().ensureActive()
                streamOutgoingPayload(entry)
            } finally {
                if (permitAcquired) outgoingStreamGate.release()
            }
        }
        val registered = lock.withLock {
            if (outgoing[transferId] === entry && entry.phase == OutgoingPhase.STREAMING) {
                entry.sender = sender
                true
            } else {
                false
            }
        }
        if (registered && watchdogs.armOutgoingOverallDeadline(entry)) {
            sender.start()
        } else {
            sender.cancel()
        }
    }

    suspend fun onFileReject(transferId: MessageId, reason: String?) {
        val result = lock.withLock {
            val current = outgoing[transferId] ?: return
            if (current.phase != OutgoingPhase.OFFERED) {
                RejectResult.InvalidTransition(current.handle.state.value)
            } else {
                outgoing.remove(transferId)
                RejectResult.Removed(current)
            }
        }
        when (result) {
            is RejectResult.InvalidTransition -> logger.warn(
                "Session $sessionId: FILE_REJECT for $transferId after acceptance " +
                    "in state ${result.state}; ignoring invalid transition"
            )
            is RejectResult.Removed -> withContext(NonCancellable) {
                result.entry.cancelJobs()
                terminalizeOutgoing(
                    result.entry,
                    FileTransferState.Rejected(reason),
                    "rejected outgoing transfer $transferId"
                )
            }
        }
    }

    suspend fun onFileData(frame: Frame) {
        val entry = lock.withLock { incoming[frame.messageId] }
        if (entry == null) {
            logger.debug("Session $sessionId: FILE_DATA for unknown transfer ${frame.messageId}; ignoring")
            return
        }
        when (entry.phase) {
            IncomingPhase.OFFERED -> {
                logger.warn(
                    "Session $sessionId: FILE_DATA for ${frame.messageId} arrived before accept; dropping"
                )
                return
            }
            IncomingPhase.FINALIZING -> {
                logger.warn(
                    "Session $sessionId: FILE_DATA for ${frame.messageId} arrived after finalization began; " +
                        "dropping"
                )
                return
            }
            IncomingPhase.ACCEPTING,
            IncomingPhase.ACCEPTED -> Unit
        }
        try {
            val worker = lock.withLock {
                if (incoming[frame.messageId] !== entry ||
                    (entry.phase != IncomingPhase.ACCEPTED && entry.phase != IncomingPhase.ACCEPTING)
                ) {
                    null
                } else {
                    entry.receiveWorker ?: ReceiveChunkWorker(
                        session = entry.session,
                        dispatcher = independentOperationDispatcher,
                        gate = applicationOperationGate
                    ).also { entry.receiveWorker = it }
                }
            } ?: return
            val total = when (
                val result = worker.execute(
                    frame = frame,
                    timeoutMillis = config.acceptedIdleTimeoutMillis,
                    deadlineDispatcher = operationDeadlineDispatcher
                )
            ) {
                is BoundedOperationResult.Success -> result.value
                is BoundedOperationResult.Failure -> throw classifyCallbackCancellation(
                    result.cause,
                    FileTransferFailureKind.STORAGE,
                    FileTransferPhase.RECEIVE,
                    Retryability.RETRY_AFTER_USER_ACTION,
                    frame.messageId,
                    "file receive write failed"
                )
                is BoundedOperationResult.TimedOut -> {
                    // Detach the stalled worker before timeout cleanup so teardown never joins a hung sink.
                    lock.withLock {
                        if (entry.receiveWorker === worker) entry.receiveWorker = null
                    }
                    watchdogs.timeoutAcceptedIncoming(entry, requiredIdleGeneration = null, kind = "idle")
                    return
                }
            } ?: return
            if (total > 0L) watchdogs.rearmIncomingIdleDeadline(entry)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            if (entry.secureOffer != null) {
                wire.failIncomingSecureTransfer(
                    entry,
                    if (e is P2pError.ProtocolError) {
                        FileResultCode.PROTOCOL_FAILURE
                    } else {
                        FileResultCode.STORAGE_FAILURE
                    },
                    FileTransferPhase.RECEIVE,
                    e.message ?: "file receive write failed",
                    e
                )
            } else {
                wire.failIncomingTransfer(entry, "file receive write failed", e)
            }
        }
    }

    suspend fun onFileDone(transferId: MessageId) {
        val entry = when (val decision = beginIncomingFinalization(transferId)) {
            IncomingFinalization.Missing -> {
                logger.debug("Session $sessionId: FILE_DONE for unknown transfer $transferId; ignoring")
                return
            }
            is IncomingFinalization.NotAccepted -> {
                logger.warn(
                    "Session $sessionId: FILE_DONE for $transferId while receiver was " +
                        "${decision.phase}; ignoring"
                )
                return
            }
            IncomingFinalization.AlreadyStarted -> {
                logger.debug("Session $sessionId: duplicate FILE_DONE for $transferId; ignoring")
                return
            }
            is IncomingFinalization.Started -> decision.entry
        }
        if (entry.secureOffer != null) {
            wire.failIncomingSecureTransfer(
                entry,
                FileResultCode.PROTOCOL_FAILURE,
                FileTransferPhase.VERIFY,
                "legacy FILE_DONE received for authenticated transfer",
                P2pError.ProtocolError("Authenticated transfer requires FILE_FINISH")
            )
            return
        }
        try {
            val completed = when (
                val result = runBoundedIndependentOperation(
                    timeoutMillis = config.acceptedIdleTimeoutMillis,
                    preserveCancellation = false,
                    operationDispatcher = independentOperationDispatcher,
                    deadlineDispatcher = operationDeadlineDispatcher,
                    operationGate = applicationOperationGate
                ) {
                    entry.session.finishLegacyReceiver()
                }
            ) {
                is BoundedOperationResult.Success -> result.value
                is BoundedOperationResult.Failure -> throw classifyCallbackCancellation(
                    result.cause,
                    FileTransferFailureKind.STORAGE,
                    FileTransferPhase.FLUSH,
                    Retryability.RETRY_AFTER_USER_ACTION,
                    transferId,
                    "legacy receiver flush failed"
                )
                is BoundedOperationResult.TimedOut -> throw fileFailure(
                    kind = FileTransferFailureKind.TIMEOUT,
                    phase = FileTransferPhase.FLUSH,
                    retryability = Retryability.RETRY_NEW_SESSION,
                    transferId = transferId,
                    reason = "legacy receiver flush timed out after ${result.timeoutMillis}ms",
                    cause = result.cause
                )
            }
            if (completed) removeIncoming(transferId, entry)?.cancelJobs()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            wire.failIncomingTransfer(entry, "file receive finalize failed", e)
        }
    }

    suspend fun onFileFinish(finish: SecureFileFinish) {
        val entry = when (val decision = beginIncomingFinalization(finish.transferId)) {
            IncomingFinalization.Missing -> {
                logger.debug(
                    "Session $sessionId: FILE_FINISH for unknown transfer ${finish.transferId}; ignoring"
                )
                return
            }
            is IncomingFinalization.NotAccepted -> {
                val failure = P2pError.ProtocolError(
                    "FILE_FINISH arrived while receiver was ${decision.phase}"
                )
                if (decision.entry.secureOffer != null) {
                    wire.failIncomingSecureTransfer(
                        decision.entry,
                        FileResultCode.PROTOCOL_FAILURE,
                        FileTransferPhase.VERIFY,
                        "invalid FILE_FINISH transition",
                        failure
                    )
                } else {
                    wire.failIncomingTransfer(decision.entry, "invalid FILE_FINISH transition", failure)
                }
                return
            }
            IncomingFinalization.AlreadyStarted -> {
                logger.debug(
                    "Session $sessionId: duplicate FILE_FINISH for ${finish.transferId}; ignoring"
                )
                return
            }
            is IncomingFinalization.Started -> decision.entry
        }
        if (entry.secureOffer == null) {
            val failure = P2pError.ProtocolError(
                "FILE_FINISH arrived for a legacy transfer"
            )
            wire.failIncomingTransfer(entry, "invalid FILE_FINISH transition", failure)
            return
        }
        try {
            val committed = when (
                val result = runBoundedIndependentOperation(
                    timeoutMillis = config.commitTimeoutMillis,
                    preserveCancellation = false,
                    operationDispatcher = independentOperationDispatcher,
                    deadlineDispatcher = operationDeadlineDispatcher,
                    operationGate = applicationOperationGate
                ) {
                    entry.session.verifyAndCommit(finish)
                }
            ) {
                is BoundedOperationResult.Success -> result.value
                is BoundedOperationResult.Failure -> throw classifyCallbackCancellation(
                    result.cause,
                    FileTransferFailureKind.STORAGE,
                    FileTransferPhase.DURABLE_COMMIT,
                    Retryability.RETRY_AFTER_USER_ACTION,
                    finish.transferId,
                    "receiver durable commit failed"
                )
                is BoundedOperationResult.TimedOut -> {
                    wire.failIncomingSecureTransfer(
                        entry,
                        FileResultCode.TIMEOUT,
                        FileTransferPhase.DURABLE_COMMIT,
                        "receiver durable commit timed out after ${result.timeoutMillis}ms",
                        result.cause
                    )
                    return
                }
            }
            if (!committed) return
            val offer = checkNotNull(entry.secureOffer)
            val response = IncomingTerminalResponse.Commit(
                SecureFileCommit(
                    finish.transferId,
                    finish.sizeBytes,
                    finish.contentDigest,
                    offer.offerHash
                )
            )
            val removed = removeIncomingTerminal(
                finish.transferId,
                entry,
                response
            ) ?: return
            removed.cancelJobs()
            wire.sendIncomingTerminalResponse(
                transferId = finish.transferId,
                response = response,
                expectedEpoch = entry.writeEpoch,
                label = "FILE_COMMIT"
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            val failed = e as? P2pError.FileTransferFailed
            val code = when (failed?.kind) {
                FileTransferFailureKind.INTEGRITY -> FileResultCode.DIGEST_MISMATCH
                FileTransferFailureKind.STORAGE -> FileResultCode.STORAGE_FAILURE
                else -> if (e is P2pError.ProtocolError) {
                    FileResultCode.PROTOCOL_FAILURE
                } else {
                    FileResultCode.STORAGE_FAILURE
                }
            }
            val phase = failed?.phase ?: if (e is P2pError.ProtocolError) {
                FileTransferPhase.VERIFY
            } else {
                FileTransferPhase.DURABLE_COMMIT
            }
            wire.failIncomingSecureTransfer(
                entry,
                code,
                phase,
                e.message ?: "receiver commit failed",
                e
            )
        }
    }

    suspend fun onFileCommit(commit: SecureFileCommit) {
        val result = lock.withLock {
            val current = outgoing[commit.transferId] ?: return
            if (current.phase != OutgoingPhase.COMMIT_WAIT) {
                outgoing.remove(commit.transferId)
                return@withLock CommitResult.InvalidTransition(current, current.phase)
            }
            val expectedDigest = current.handle.expectedDigest
            val expectedOfferHash = current.handle.offerHash
            if (commit.sizeBytes != current.handle.sizeBytes ||
                commit.contentDigest != expectedDigest || commit.offerHash != expectedOfferHash
            ) {
                outgoing.remove(commit.transferId)
                CommitResult.Mismatch(current)
            } else {
                outgoing.remove(commit.transferId)
                CommitResult.Committed(current)
            }
        }
        withContext(NonCancellable) {
            result.entry.cancelJobs()
            when (result) {
                is CommitResult.Committed -> terminalizeOutgoing(
                    result.entry,
                    FileTransferState.Completed,
                    "committed outgoing transfer ${commit.transferId}"
                )
                is CommitResult.Mismatch -> terminalizeOutgoing(
                    result.entry,
                    FileTransferState.Failed(
                        fileFailure(
                            FileTransferFailureKind.INTEGRITY,
                            FileTransferPhase.DURABLE_COMMIT,
                            Retryability.NOT_RETRYABLE,
                            commit.transferId,
                            "FILE_COMMIT does not match the authenticated offer"
                        )
                    ),
                    "mismatched outgoing commit ${commit.transferId}"
                )
                is CommitResult.InvalidTransition -> terminalizeOutgoing(
                    result.entry,
                    FileTransferState.Failed(
                        fileFailure(
                            FileTransferFailureKind.TRANSFER_PROTOCOL,
                            FileTransferPhase.DURABLE_COMMIT,
                            Retryability.NOT_RETRYABLE,
                            commit.transferId,
                            "FILE_COMMIT arrived while sender was ${result.phase}"
                        )
                    ),
                    "invalid outgoing commit ${commit.transferId}"
                )
            }
        }
    }

    suspend fun onFileResult(result: SecureFileResult) {
        val outgoingEntry = removeOutgoing(result.transferId)
        if (outgoingEntry != null) {
            finishRemovedOutgoing(
                outgoingEntry,
                FileTransferState.Failed(result.toPublicFailure()),
                "failed outgoing transfer ${result.transferId}"
            )
            return
        }
        val incomingEntry = removeIncomingTerminal(
            transferId = result.transferId,
            response = IncomingTerminalResponse.Result(result)
        )
        if (incomingEntry != null) {
            incomingEntry.cancelJobs()
            terminalizeIncoming(
                incomingEntry,
                FileTransferState.Failed(result.toPublicFailure())
            )
            return
        }
        logger.debug("Session $sessionId: FILE_RESULT for unknown transfer ${result.transferId}; ignoring")
    }

    suspend fun onFileCancel(transferId: MessageId, reason: String?) {
        val outgoingEntry = removeOutgoing(transferId)
        if (outgoingEntry != null) {
            finishRemovedOutgoing(
                outgoingEntry,
                FileTransferState.Cancelled(reason),
                "remote-cancelled outgoing transfer $transferId"
            )
            return
        }
        val incomingEntry = removeIncomingTerminal(
            transferId = transferId,
            response = incomingCancelResponse(reason)
        )
        if (incomingEntry != null) {
            incomingEntry.cancelJobs()
            terminalizeIncoming(incomingEntry, FileTransferState.Cancelled(reason))
            return
        }
        logger.debug("Session $sessionId: FILE_CANCEL for unknown transfer $transferId; ignoring")
    }

    /**
     * Admit a fresh connection epoch after [beginCloseAll] and
     * [awaitCloseAll] have settled the previous one. The owning session holds
     * [sendMutex] across its raw-connection swap and this transition.
     */
    suspend fun reopen() {
        lock.withLock {
            check(closed) { "File-transfer dispatcher can reopen only after closeAll" }
            terminalIncoming.clear()
            ambiguousIncomingTransferIds.clear()
            ambiguousIncomingCapacityExhausted = false
            writeEpoch = FileTransferWriteEpoch()
            closed = false
        }
    }

    suspend fun closeAll(
        reason: String,
        failureKind: FileTransferFailureKind = FileTransferFailureKind.REMOTE_DISCONNECTED,
        retryability: Retryability = Retryability.RETRY_NEW_SESSION
    ) {
        awaitCloseAll(beginCloseAll(reason, failureKind, retryability))
    }

    /**
     * Atomically seals transfer admission, removes every owned entry, requests
     * cancellation, and terminalizes public handles. The returned jobs remain
     * owned by the caller until [awaitCloseAll] settles them.
     *
     * The session lifecycle intentionally invokes this phase before closing
     * the raw stream, then closes the stream to unblock stalled writers, and
     * only then awaits the returned jobs. Direct callers use [closeAll], which
     * composes both phases without a raw-stream step.
     */
    suspend fun beginCloseAll(
        reason: String,
        failureKind: FileTransferFailureKind = FileTransferFailureKind.REMOTE_DISCONNECTED,
        retryability: Retryability = Retryability.RETRY_NEW_SESSION
    ): List<Job> {
        closed = true
        val jobsToJoin = mutableSetOf<Job>()
        val (outgoingEntries, incomingEntries) = lock.withLock {
            val outs = outgoing.values.toList().also { outgoing.clear() }
            val ins = incoming.values.toList().also { incoming.clear() }
            _pendingFileOffers.value = immutableListSnapshot(emptyList())
            outs to ins
        }
        for (entry in outgoingEntries) {
            jobsToJoin += entry.cancelJobs()
            val terminalResources = entry.handle.transitionTerminalWithoutCleanup(
                FileTransferState.Failed(
                    fileFailure(
                        kind = failureKind,
                        phase = when (entry.phase) {
                            OutgoingPhase.OFFERED -> FileTransferPhase.OFFER
                            OutgoingPhase.STREAMING -> FileTransferPhase.SEND
                            OutgoingPhase.COMMIT_WAIT -> FileTransferPhase.DURABLE_COMMIT
                        },
                        retryability = retryability,
                        transferId = entry.handle.transferId,
                        reason = reason
                    )
                )
            )
            terminalResources?.source?.let { source ->
                jobsToJoin += launchIndependentCleanup {
                    cleanupOutgoingSource(
                        source,
                        "terminal outgoing transfer ${entry.handle.transferId}"
                    )
                }
            }
        }
        for (entry in incomingEntries) {
            jobsToJoin += entry.cancelJobs()
            entry.acceptanceCommitted.complete(false)
            val terminalState = if (entry.phase == IncomingPhase.OFFERED) {
                FileTransferState.Cancelled(reason)
            } else {
                FileTransferState.Failed(
                    fileFailure(
                        kind = failureKind,
                        phase = when (entry.phase) {
                            IncomingPhase.ACCEPTING -> FileTransferPhase.ACCEPT
                            IncomingPhase.FINALIZING -> if (entry.secureOffer == null) {
                                FileTransferPhase.FLUSH
                            } else {
                                FileTransferPhase.DURABLE_COMMIT
                            }
                            IncomingPhase.OFFERED,
                            IncomingPhase.ACCEPTED -> FileTransferPhase.RECEIVE
                        },
                        retryability = retryability,
                        transferId = entry.session.transferId,
                        reason = reason
                    )
                )
            }
            if (entry.session.transitionTerminalWithoutCleanup(terminalState)) {
                jobsToJoin += launchIncomingTerminalCleanup(
                    entry.session,
                    (terminalState as? FileTransferState.Failed)?.error as?
                        P2pError.FileTransferFailed
                )
            }
        }

        return jobsToJoin.toList()
    }

    /** Settle the ownership returned by [beginCloseAll] before any reopen. */
    suspend fun awaitCloseAll(jobsToJoin: List<Job>) {
        // A reconnect may reopen this dispatcher against a different raw
        // stream immediately after settlement. Cancellation alone is
        // insufficient: a source read or protocol implementation can delay
        // observing cancellation. The write-generation check prevents such a
        // job from reaching the replacement stream; joining additionally
        // proves that every job owned by the previous epoch has terminated.
        val callerJob = currentCoroutineContext()[Job]
        for (job in jobsToJoin) {
            if (job !== callerJob) job.join()
        }
    }

    internal suspend fun cleanupIncomingTerminalResources(
        session: IncomingFileSession,
        cause: P2pError.FileTransferFailed?
    ) {
        wire.cleanupIncomingTerminalResources(session, cause)
    }

    internal suspend fun cleanupOutgoingSource(source: RawSource, label: String) {
        wire.cleanupOutgoingSource(source, label)
    }

    // ---- Streaming and ownership helpers ----

    private suspend fun streamOutgoingPayload(entry: OutgoingEntry) {
        val handle = entry.handle
        if (handle.state.value.isTerminal()) return
        var connectionWriteFailure = false
        val expectedDigest = handle.expectedDigest
        val hasher = expectedDigest?.let { Sha256Hasher() }
        try {
            if (expectedDigest != null) openPreparedSourceWithinDeadline(handle)
            if (!watchdogs.armOutgoingIdleDeadline(entry)) return
            if (handle.sizeBytes > 0L) handle.setState(FileTransferState.Sending(0f))
            val chunkSizeBytes = config.effectiveChunkSizeBytes(secure = expectedDigest != null)
            streamFileDataDirect(
                rawSource = handle.sourceOrThrow(),
                sizeBytes = handle.sizeBytes,
                chunkSizeBytes = chunkSizeBytes,
                requireExactSize = expectedDigest != null
            ) { framedBuffer, payloadOffset, payloadLength, chunkIndex, totalChunks, isLast ->
                hasher?.update(framedBuffer, payloadOffset, payloadLength)
                try {
                    wire.withEpochWrite(entry.writeEpoch) { connection ->
                        if (protocol is DefaultP2pProtocol) {
                            protocol.sendEncodedFileDataFrame(
                                connection = connection,
                                transferId = handle.transferId,
                                chunkIndex = chunkIndex,
                                totalChunks = totalChunks,
                                isLast = isLast,
                                framedBuffer = framedBuffer,
                                payloadLength = payloadLength
                            )
                        } else {
                            val payload = framedBuffer.copyOfRange(
                                payloadOffset,
                                payloadOffset + payloadLength,
                            )
                            protocol.sendFileDataFrame(
                                connection,
                                Frame(
                                    type = PacketType.FILE_DATA,
                                    flags = if (isLast) FrameFlags.LAST_CHUNK.toByte() else 0,
                                    messageId = handle.transferId,
                                    chunkIndex = chunkIndex,
                                    totalChunks = totalChunks,
                                    payload = payload,
                                )
                            )
                        }
                    }
                } catch (e: CancellationException) {
                    // A protocol callback can throw CancellationException
                    // while this sender job is still active. Remember that
                    // the failing operation was a wire write; the outer
                    // cancellation check still propagates genuine job
                    // cancellation without terminal reclassification.
                    connectionWriteFailure = true
                    throw e
                } catch (e: Throwable) {
                    connectionWriteFailure = true
                    throw e
                }
                if (!handle.recordBytesSent(payloadLength)) {
                    throw CancellationException("Transfer ${handle.transferId} terminalized while writing")
                }
                watchdogs.rearmOutgoingIdleDeadline(entry)
            }
            if (handle.state.value.isTerminal()) return
            if (expectedDigest != null) {
                val actualDigest = checkNotNull(hasher).finish()
                if (actualDigest != expectedDigest) {
                    failPreparedSourceChanged(
                        entry = entry,
                        reason = "Prepared source SHA-256 changed before or during streaming"
                    )
                    return
                }
                val transitioned = lock.withLock {
                    if (outgoing[handle.transferId] === entry && entry.phase == OutgoingPhase.STREAMING) {
                        entry.phase = OutgoingPhase.COMMIT_WAIT
                        entry.timer?.cancel()
                        entry.timer = null
                        entry.overallTimer?.cancel()
                        entry.overallTimer = null
                        entry.idleGeneration++
                        true
                    } else false
                }
                if (!transitioned) return
                try {
                    wire.sendSecureFinishWithinDeadline(
                        entry,
                        SecureFileFinish(
                            handle.transferId,
                            handle.sizeBytes,
                            config.chunkCount(handle.sizeBytes, secure = true),
                            actualDigest,
                            checkNotNull(handle.offerHash)
                        )
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    connectionWriteFailure = (e as? P2pError.FileTransferFailed)?.kind !=
                        FileTransferFailureKind.TIMEOUT
                    throw e
                }
                handle.detachSourceAfterStreaming()?.let { source ->
                    launchIndependentCleanup {
                        cleanupOutgoingSource(
                            source,
                            "streamed prepared source ${handle.transferId}"
                        )
                    }
                }
                watchdogs.armOutgoingCommitWatchdog(entry)
                return
            }
            try {
                wire.withEpochWrite(entry.writeEpoch) { connection ->
                    protocol.sendFileDone(connection, handle.transferId)
                }
            } catch (e: CancellationException) {
                connectionWriteFailure = true
                throw e
            } catch (e: Throwable) {
                connectionWriteFailure = true
                throw e
            }
            val removed = removeOutgoing(handle.transferId, entry) ?: return
            removed.cancelTimers()
            terminalizeOutgoing(
                removed,
                FileTransferState.Completed,
                "completed outgoing transfer ${handle.transferId}"
            )
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            failOutgoingPayload(entry, e, connectionWriteFailure)
        } catch (e: PreparedSourceChangedException) {
            failPreparedSourceChanged(
                entry = entry,
                reason = e.message ?: "Prepared source changed before or during streaming",
                cause = e
            )
        } catch (e: Throwable) {
            failOutgoingPayload(entry, e, connectionWriteFailure)
        }
    }

    private suspend fun failOutgoingPayload(
        entry: OutgoingEntry,
        cause: Throwable,
        connectionWriteFailure: Boolean
    ) {
        val handle = entry.handle
        val err = failureFromCause(
            kind = if (connectionWriteFailure) {
                FileTransferFailureKind.TRANSPORT
            } else {
                FileTransferFailureKind.SOURCE_IO
            },
            phase = if (connectionWriteFailure) {
                FileTransferPhase.SEND
            } else {
                FileTransferPhase.SOURCE_READ
            },
            retryability = if (connectionWriteFailure) {
                Retryability.RETRY_NEW_SESSION
            } else {
                Retryability.RETRY_AFTER_USER_ACTION
            },
            transferId = handle.transferId,
            prefix = if (connectionWriteFailure) "FILE_DATA write failed" else "file source read failed",
            cause = cause
        )
        val removed = removeOutgoing(handle.transferId, entry) ?: return
        withContext(NonCancellable) {
            removed.cancelTimers()
            val changed = terminalizeOutgoing(
                removed,
                FileTransferState.Failed(err),
                "failed outgoing transfer ${handle.transferId}"
            )
            logger.warn("Session $sessionId: outgoing transfer ${handle.transferId} failed", cause)
            if (!connectionWriteFailure && changed) {
                if (handle.expectedDigest != null &&
                    err is P2pError.FileTransferFailed &&
                    err.kind == FileTransferFailureKind.TIMEOUT
                ) {
                    wire.sendCleanupBestEffort(
                        "source-timeout FILE_RESULT for ${handle.transferId}",
                        entry.writeEpoch
                    ) { connection ->
                        protocol.sendFileResult(
                            connection,
                            SecureFileResult(
                                handle.transferId,
                                FileResultCode.TIMEOUT,
                                err.phase,
                                "sender source timeout"
                            )
                        )
                    }
                } else {
                    wire.sendCleanupBestEffort(
                        "FILE_CANCEL for ${handle.transferId}",
                        entry.writeEpoch
                    ) { connection ->
                        protocol.sendFileCancel(
                            connection,
                            handle.transferId,
                            "sender source failure"
                        )
                    }
                }
            }
        }
        currentCoroutineContext().ensureActive()
    }

    private suspend fun openPreparedSourceWithinDeadline(handle: OutgoingFileTransferImpl) {
        when (
            val result = runBoundedIndependentOperation(
                timeoutMillis = config.offerTimeoutMillis,
                preserveCancellation = false,
                operationDispatcher = independentOperationDispatcher,
                deadlineDispatcher = operationDeadlineDispatcher,
                operationGate = applicationOperationGate,
                onLateSuccess = { source ->
                    cleanupOutgoingSource(
                        source,
                        "late prepared source for ${handle.transferId}"
                    )
                },
                operation = handle::createPreparedSource
            )
        ) {
            is BoundedOperationResult.Success -> handle.installPreparedSource(result.value)
            is BoundedOperationResult.Failure -> throw classifyCallbackCancellation(
                result.cause,
                FileTransferFailureKind.SOURCE_IO,
                FileTransferPhase.SOURCE_READ,
                Retryability.RETRY_AFTER_USER_ACTION,
                handle.transferId,
                "prepared source open failed"
            )
            is BoundedOperationResult.TimedOut -> throw fileFailure(
                kind = FileTransferFailureKind.TIMEOUT,
                phase = FileTransferPhase.SOURCE_READ,
                retryability = Retryability.RETRY_AFTER_USER_ACTION,
                transferId = handle.transferId,
                reason = "Prepared source open did not finish within ${result.timeoutMillis}ms",
                cause = result.cause
            )
        }
    }

    private suspend fun failPreparedSourceChanged(
        entry: OutgoingEntry,
        reason: String,
        cause: Throwable? = null
    ) {
        val handle = entry.handle
        val removed = removeOutgoing(handle.transferId, entry) ?: return
        val error = fileFailure(
            FileTransferFailureKind.SOURCE_CHANGED,
            FileTransferPhase.SOURCE_READ,
            Retryability.RETRY_AFTER_USER_ACTION,
            handle.transferId,
            reason,
            cause
        )
        withContext(NonCancellable) {
            try {
                removed.cancelTimers()
                val changed = terminalizeOutgoing(
                    removed,
                    FileTransferState.Failed(error),
                    "changed prepared source ${handle.transferId}"
                )
                if (changed) {
                    wire.sendCleanupBestEffort(
                        "SOURCE_CHANGED FILE_RESULT for ${handle.transferId}",
                        entry.writeEpoch
                    ) { connection ->
                        protocol.sendFileResult(
                            connection,
                            SecureFileResult(
                                handle.transferId,
                                FileResultCode.SOURCE_CHANGED,
                                FileTransferPhase.SOURCE_READ,
                                "prepared source changed"
                            )
                        )
                    }
                }
            } finally {
                removed.cancelJobs()
            }
        }
        currentCoroutineContext().ensureActive()
    }

    private suspend fun beginIncomingFinalization(
        transferId: MessageId
    ): IncomingFinalization {
        val observed = lock.withLock { incoming[transferId] }
            ?: return IncomingFinalization.Missing
        if (observed.phase == IncomingPhase.ACCEPTING &&
            !observed.acceptanceCommitted.await()
        ) {
            return IncomingFinalization.Missing
        }
        return lock.withLock {
            val current = incoming[transferId]
                ?: return@withLock IncomingFinalization.Missing
            when (current.phase) {
                IncomingPhase.ACCEPTED -> {
                    current.phase = IncomingPhase.FINALIZING
                    current.idleTimer?.cancel()
                    current.overallTimer?.cancel()
                    current.idleTimer = null
                    current.overallTimer = null
                    current.receiveWorker?.close()
                    current.receiveWorker = null
                    IncomingFinalization.Started(current)
                }
                IncomingPhase.FINALIZING -> IncomingFinalization.AlreadyStarted
                IncomingPhase.OFFERED,
                IncomingPhase.ACCEPTING -> IncomingFinalization.NotAccepted(
                    current,
                    current.phase
                )
            }
        }
    }

    private suspend fun removeOutgoing(
        transferId: MessageId,
        expected: OutgoingEntry? = null
    ): OutgoingEntry? = lock.withLock {
        val current = outgoing[transferId] ?: return@withLock null
        if (expected != null && current !== expected) return@withLock null
        outgoing.remove(transferId)
    }

    internal suspend fun removeIncoming(
        transferId: MessageId,
        expected: IncomingEntry? = null
    ): IncomingEntry? = lock.withLock {
        val current = incoming[transferId] ?: return@withLock null
        if (expected != null && current !== expected) return@withLock null
        check(current.secureOffer == null) {
            "Authenticated inbound removal requires a terminal ledger outcome"
        }
        removeIncomingLocked(current, terminalResponse = null)
    }

    internal suspend fun removeIncomingTerminal(
        transferId: MessageId,
        expected: IncomingEntry? = null,
        response: IncomingTerminalResponse
    ): IncomingEntry? = lock.withLock {
        val current = incoming[transferId] ?: return@withLock null
        if (expected != null && current !== expected) return@withLock null
        removeIncomingLocked(current, response)
    }

    internal fun removeIncomingLocked(
        current: IncomingEntry,
        terminalResponse: IncomingTerminalResponse?
    ): IncomingEntry {
        val secureOffer = current.secureOffer
        if (secureOffer != null) {
            checkNotNull(terminalResponse) {
                "Authenticated inbound removal requires a terminal ledger outcome"
            }
            check(terminalIncoming[current.session.transferId] == null) {
                "Authenticated inbound transfer already has a terminal ledger outcome"
            }
            check(terminalIncoming.size < MAX_TERMINAL_INCOMING_TRANSACTIONS) {
                "Authenticated inbound terminal ledger reservation was lost"
            }
            terminalIncoming[current.session.transferId] = TerminalIncomingTransaction(
                offer = secureOffer,
                response = terminalResponse
            )
        }
        incoming.remove(current.session.transferId)
        removePendingOfferLocked(current.session)
        current.acceptanceCommitted.complete(false)
        return current
    }

    private fun secureIncomingTransactionCountLocked(): Int =
        terminalIncoming.size + incoming.values.count { it.secureOffer != null }

    /** Caller holds [lock]. Saturate instead of letting a hostile declaration wrap the sum. */
    private fun hasIncomingByteCapacityLocked(sizeBytes: Long): Boolean {
        if (sizeBytes < 0L || sizeBytes > config.maxConcurrentIncomingBytes) return false
        var activeBytes = 0L
        for (entry in incoming.values) {
            val entrySize = entry.payload.sizeBytes
            if (entrySize > Long.MAX_VALUE - activeBytes) return false
            activeBytes += entrySize
        }
        return activeBytes <= config.maxConcurrentIncomingBytes - sizeBytes
    }

    internal fun removePendingOfferLocked(session: IncomingFileSession) {
        val current = _pendingFileOffers.value
        if (current.none { it === session }) return
        _pendingFileOffers.value = immutableListSnapshot(current.filterNot { it === session })
    }

    private fun allocateTransferIdLocked(): MessageId {
        if (ambiguousIncomingCapacityExhausted) {
            throw fileFailure(
                kind = FileTransferFailureKind.TRANSFER_PROTOCOL,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.RETRY_NEW_SESSION,
                transferId = null,
                reason = "Ambiguous incoming transfer-id capacity is exhausted; reconnect required"
            )
        }
        repeat(MAX_TRANSFER_ID_ATTEMPTS) {
            val candidate = MessageId.random(random)
            if (candidate !in outgoing && candidate !in incoming &&
                candidate !in terminalIncoming && candidate !in ambiguousIncomingTransferIds
            ) {
                return candidate
            }
        }
        throw fileFailure(
            kind = FileTransferFailureKind.TRANSFER_PROTOCOL,
            phase = FileTransferPhase.OFFER,
            retryability = Retryability.RETRY_NEW_SESSION,
            transferId = null,
            reason = "Unable to allocate a unique transfer id after $MAX_TRANSFER_ID_ATTEMPTS attempts"
        )
    }

    private fun requireOutgoingCapacityLocked() {
        if (outgoing.size < MAX_ACTIVE_OUTGOING_TRANSFERS) return
        throw fileFailure(
            kind = FileTransferFailureKind.TRANSPORT,
            phase = FileTransferPhase.OFFER,
            retryability = Retryability.RETRY_SAME_SESSION,
            transferId = null,
            reason = "Concurrent outgoing transfer capacity " +
                "($MAX_ACTIVE_OUTGOING_TRANSFERS) is exhausted"
        )
    }

    /** Cancel jobs and terminalize an outgoing entry already removed from [outgoing]. */
    private suspend fun finishRemovedOutgoing(
        entry: OutgoingEntry,
        state: FileTransferState,
        cleanupLabel: String
    ): Boolean = withContext(NonCancellable) {
        entry.cancelJobs()
        terminalizeOutgoing(entry, state, cleanupLabel)
    }

    /** Commit public terminal state and detach cleanup from protocol progress. */
    internal suspend fun terminalizeOutgoing(
        entry: OutgoingEntry,
        state: FileTransferState,
        cleanupLabel: String
    ): Boolean = withContext(NonCancellable) {
        val resources = entry.handle.transitionTerminalWithoutCleanup(state) ?: return@withContext false
        resources.source?.let { source ->
            launchIndependentCleanup {
                cleanupOutgoingSource(source, cleanupLabel)
            }
        }
        true
    }

    /** Commit public terminal state and detach destination cleanup from callers. */
    internal fun terminalizeIncoming(
        entry: IncomingEntry,
        state: FileTransferState
    ): Boolean {
        if (!entry.session.transitionTerminalWithoutCleanup(state)) return false
        launchIncomingTerminalCleanup(
            entry.session,
            (state as? FileTransferState.Failed)?.error as? P2pError.FileTransferFailed
        )
        return true
    }

    /**
     * Start terminal resource cleanup outside the session coroutine tree.
     * [beginCloseAll] starts every source/destination cleanup before it returns,
     * and hands these jobs to [awaitCloseAll], so teardown is concurrent,
     * owned, and bounded by one configured deadline rather than N sequential
     * deadlines.
     */
    private fun launchIncomingTerminalCleanup(
        session: IncomingFileSession,
        cause: P2pError.FileTransferFailed?
    ): Job = launchIndependentCleanup {
        cleanupIncomingTerminalResources(session, cause)
    }

    internal fun launchIndependentCleanup(block: suspend () -> Unit): Job {
        val owner = SupervisorJob()
        val job = CoroutineScope(owner + independentCleanupDispatcher).launch(
            start = CoroutineStart.UNDISPATCHED
        ) {
            block()
        }
        job.invokeOnCompletion { owner.cancel() }
        return job
    }
}
