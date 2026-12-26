package dev.p2pkit.core.internal

import dev.p2pkit.core.FileTransferFailureKind
import dev.p2pkit.core.FileTransferPhase
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.Retryability
import dev.p2pkit.core.protocol.FileResultCode
import dev.p2pkit.core.protocol.MessageId
import dev.p2pkit.core.protocol.ProtocolConstants
import dev.p2pkit.core.protocol.SecureFileFinish
import dev.p2pkit.core.protocol.SecureFileResult
import dev.p2pkit.core.protocol.validateWireText
import dev.p2pkit.core.transfer.FileTransferConfig
import dev.p2pkit.core.transfer.FileTransferDestination
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.acceptedIdleTimeoutMillis
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.RawSource

/**
 * Epoch-fenced wire writers, failure/compensation helpers, and bounded resource
 * cleanup helpers for [FileTransferDispatcher].
 */
internal class FileTransferWireHelpers(
    private val dispatcher: FileTransferDispatcher
) {
    internal suspend fun sendFileAcceptWithinDeadline(
        entry: IncomingEntry,
        secure: Boolean
    ) {
        try {
            when (
                val result = runBoundedIndependentOperation(
                    timeoutMillis = dispatcher.config.offerTimeoutMillis,
                    preserveCancellation = false,
                    operationDispatcher = dispatcher.protocolOperationDispatcher,
                    deadlineDispatcher = dispatcher.operationDeadlineDispatcher,
                    operationGate = dispatcher.protocolOperationGate,
                    onLateSuccess = {
                        // FILE_ACCEPT may have crossed the wire after the
                        // caller already timed out/cancelled. Send a second
                        // bounded compensation after that late write releases
                        // the epoch mutex; the immediate compensation can have
                        // timed out behind the still-wedged accept writer.
                        sendRetiredAcceptCompensation(entry, "late-accept")
                    }
                ) {
                    withEpochWrite(entry.writeEpoch) { connection ->
                        if (secure) {
                            dispatcher.protocol.sendSecureFileAccept(connection, entry.session.transferId)
                        } else {
                            dispatcher.protocol.sendFileAccept(connection, entry.session.transferId)
                        }
                    }
                }
            ) {
                is BoundedOperationResult.Success -> Unit
                is BoundedOperationResult.Failure -> throw classifyCallbackCancellation(
                    result.cause,
                    FileTransferFailureKind.TRANSPORT,
                    FileTransferPhase.ACCEPT,
                    Retryability.RETRY_NEW_SESSION,
                    entry.session.transferId,
                    "FILE_ACCEPT write failed"
                )
                is BoundedOperationResult.TimedOut -> throw fileFailure(
                    kind = FileTransferFailureKind.TIMEOUT,
                    phase = FileTransferPhase.ACCEPT,
                    retryability = Retryability.RETRY_NEW_SESSION,
                    transferId = entry.session.transferId,
                    reason = "FILE_ACCEPT write did not finish within ${result.timeoutMillis}ms",
                    cause = result.cause
                )
            }
            currentCoroutineContext().ensureActive()
        } catch (cancelled: CancellationException) {
            compensateAmbiguousAccept(
                entry,
                FileTransferState.Cancelled("accept cancelled while FILE_ACCEPT was in flight")
            )
            throw cancelled
        } catch (failure: Throwable) {
            val error = failureFromCause(
                kind = FileTransferFailureKind.TRANSPORT,
                phase = FileTransferPhase.ACCEPT,
                retryability = Retryability.RETRY_NEW_SESSION,
                transferId = entry.session.transferId,
                prefix = "FILE_ACCEPT write failed",
                cause = failure
            )
            compensateAmbiguousAccept(entry, FileTransferState.Failed(error))
            throw error
        }
    }

    internal suspend fun sendInitialOfferWithinDeadline(
        entry: OutgoingEntry,
        send: suspend (RawConnection) -> Unit
    ) {
        when (
            val result = runBoundedIndependentOperation(
                timeoutMillis = dispatcher.config.offerTimeoutMillis,
                preserveCancellation = false,
                operationDispatcher = dispatcher.protocolOperationDispatcher,
                deadlineDispatcher = dispatcher.operationDeadlineDispatcher,
                operationGate = dispatcher.protocolOperationGate,
                onLateSuccess = {
                    // A non-cooperative writer can complete FILE_OFFER after
                    // sendFile already timed out or was cancelled. Compensate
                    // only after that writer releases the epoch mutex.
                    sendCleanupBestEffort(
                        "late-offer FILE_CANCEL for ${entry.handle.transferId}",
                        entry.writeEpoch
                    ) { connection ->
                        dispatcher.protocol.sendFileCancel(
                            connection,
                            entry.handle.transferId,
                            "offer did not commit locally"
                        )
                    }
                }
            ) {
                withEpochWrite(entry.writeEpoch, send)
            }
        ) {
            is BoundedOperationResult.Success -> Unit
            is BoundedOperationResult.Failure -> throw classifyCallbackCancellation(
                result.cause,
                FileTransferFailureKind.TRANSPORT,
                FileTransferPhase.OFFER,
                Retryability.RETRY_NEW_SESSION,
                entry.handle.transferId,
                "FILE_OFFER write failed"
            )
            is BoundedOperationResult.TimedOut -> throw fileFailure(
                kind = FileTransferFailureKind.TIMEOUT,
                phase = FileTransferPhase.OFFER,
                retryability = Retryability.RETRY_NEW_SESSION,
                transferId = entry.handle.transferId,
                reason = "FILE_OFFER write did not finish within ${result.timeoutMillis}ms",
                cause = result.cause
            )
        }
    }

    internal suspend fun sendSecureFinishWithinDeadline(
        entry: OutgoingEntry,
        finish: SecureFileFinish
    ) {
        when (
            val result = runBoundedIndependentOperation(
                timeoutMillis = dispatcher.config.acceptedIdleTimeoutMillis,
                preserveCancellation = false,
                operationDispatcher = dispatcher.protocolOperationDispatcher,
                deadlineDispatcher = dispatcher.operationDeadlineDispatcher,
                operationGate = dispatcher.protocolOperationGate,
                onLateSuccess = {
                    // FILE_FINISH may cross the wire after the local timeout
                    // has terminalized and detached its source. Reconcile the
                    // peer only after the wedged writer releases sendMutex.
                    sendCleanupBestEffort(
                        "late-finish FILE_CANCEL for ${entry.handle.transferId}",
                        entry.writeEpoch
                    ) { connection ->
                        dispatcher.protocol.sendFileCancel(
                            connection,
                            entry.handle.transferId,
                            "FILE_FINISH did not commit locally"
                        )
                    }
                }
            ) {
                withEpochWrite(entry.writeEpoch) { connection ->
                    dispatcher.protocol.sendFileFinish(connection, finish)
                }
            }
        ) {
            is BoundedOperationResult.Success -> Unit
            is BoundedOperationResult.Failure -> throw classifyCallbackCancellation(
                result.cause,
                FileTransferFailureKind.TRANSPORT,
                FileTransferPhase.SEND,
                Retryability.RETRY_NEW_SESSION,
                entry.handle.transferId,
                "FILE_FINISH write failed"
            )
            is BoundedOperationResult.TimedOut -> throw fileFailure(
                kind = FileTransferFailureKind.TIMEOUT,
                phase = FileTransferPhase.SEND,
                retryability = Retryability.RETRY_NEW_SESSION,
                transferId = entry.handle.transferId,
                reason = "FILE_FINISH write did not finish within ${result.timeoutMillis}ms",
                cause = result.cause
            )
        }
    }

    internal suspend fun compensateAmbiguousAccept(
        entry: IncomingEntry,
        terminalState: FileTransferState
    ) {
        withContext(NonCancellable) {
            val response = IncomingTerminalResponse.Cancel("accept did not commit")
            val removed = dispatcher.lock.withLock {
                val current = dispatcher.incoming[entry.session.transferId]
                if (current !== entry) return@withLock null
                if (current.secureOffer != null) {
                    dispatcher.removeIncomingLocked(current, response)
                } else {
                    dispatcher.incoming.remove(entry.session.transferId)
                    dispatcher.removePendingOfferLocked(current.session)
                    current.acceptanceCommitted.complete(false)
                    if (dispatcher.ambiguousIncomingTransferIds.size < MAX_AMBIGUOUS_INCOMING_TRANSFER_IDS) {
                        dispatcher.ambiguousIncomingTransferIds += entry.session.transferId
                    } else {
                        // Fail closed for the remainder of this epoch instead
                        // of evicting an id that a late FILE_ACCEPT could
                        // still use.
                        dispatcher.ambiguousIncomingCapacityExhausted = true
                    }
                    current
                }
            } ?: return@withContext
            removed.cancelJobs()
            dispatcher.terminalizeIncoming(removed, terminalState)
            // This is already terminal cleanup. A protocol implementation or
            // socket write can ignore cancellation, so a structured
            // withTimeout inside NonCancellable would still wait forever for
            // its child. Use the independent bounded owner shared by every
            // other terminal control notification.
            sendRetiredAcceptCompensation(entry, "compensating")
        }
    }

    private suspend fun sendRetiredAcceptCompensation(
        entry: IncomingEntry,
        label: String
    ) {
        val response = dispatcher.lock.withLock {
            dispatcher.terminalIncoming[entry.session.transferId]?.response
                ?: if (entry.session.transferId in dispatcher.ambiguousIncomingTransferIds ||
                    dispatcher.ambiguousIncomingCapacityExhausted
                ) {
                    IncomingTerminalResponse.Cancel("accept did not commit")
                } else {
                    null
                }
        }
        if (response == null) return
        sendIncomingTerminalResponse(
            transferId = entry.session.transferId,
            response = response,
            expectedEpoch = entry.writeEpoch,
            label = "$label FILE_CANCEL"
        )
    }

    internal suspend fun failIncomingTransfer(entry: IncomingEntry, prefix: String, cause: Throwable) {
        val protocolViolation = cause is P2pError.ProtocolError
        val err = failureFromCause(
            kind = if (protocolViolation) {
                FileTransferFailureKind.TRANSFER_PROTOCOL
            } else {
                FileTransferFailureKind.STORAGE
            },
            phase = if (protocolViolation) {
                FileTransferPhase.RECEIVE
            } else if (prefix.contains("finalize")) {
                FileTransferPhase.FLUSH
            } else {
                FileTransferPhase.RECEIVE
            },
            retryability = if (protocolViolation) {
                Retryability.NOT_RETRYABLE
            } else {
                Retryability.RETRY_AFTER_USER_ACTION
            },
            transferId = entry.session.transferId,
            prefix = prefix,
            cause = cause
        )
        val removed = dispatcher.removeIncoming(entry.session.transferId, entry) ?: return
        withContext(NonCancellable) {
            removed.cancelJobs()
            if (dispatcher.terminalizeIncoming(removed, FileTransferState.Failed(err))) {
                sendCleanupBestEffort(
                    "FILE_CANCEL for ${entry.session.transferId}",
                    entry.writeEpoch
                ) { connection ->
                    dispatcher.protocol.sendFileCancel(
                        connection,
                        entry.session.transferId,
                        if (protocolViolation) {
                            "receiver protocol failure"
                        } else {
                            "receiver storage failure"
                        }
                    )
                }
            }
        }
        currentCoroutineContext().ensureActive()
    }

    internal suspend fun failIncomingSecureTransfer(
        entry: IncomingEntry,
        code: FileResultCode,
        phase: FileTransferPhase,
        reason: String,
        cause: Throwable
    ) {
        val kind = when (code) {
            FileResultCode.DIGEST_MISMATCH -> FileTransferFailureKind.INTEGRITY
            FileResultCode.STORAGE_FAILURE -> FileTransferFailureKind.STORAGE
            FileResultCode.PROTOCOL_FAILURE -> FileTransferFailureKind.TRANSFER_PROTOCOL
            FileResultCode.SOURCE_CHANGED -> FileTransferFailureKind.SOURCE_CHANGED
            FileResultCode.TIMEOUT -> FileTransferFailureKind.TIMEOUT
        }
        val retryability = when (code) {
            FileResultCode.STORAGE_FAILURE -> Retryability.RETRY_AFTER_USER_ACTION
            FileResultCode.TIMEOUT -> Retryability.RETRY_NEW_SESSION
            else -> Retryability.NOT_RETRYABLE
        }
        // Preserve an already-classified failure so callers retain the
        // original platform callback as `cause`. Wrapping it again would make
        // the public cause another FileTransferFailed and hide the storage or
        // integrity exception that actually failed the operation. Only reuse
        // a classification that agrees with the wire result we are sending;
        // mismatched failures are wrapped defensively below.
        val classified = cause as? P2pError.FileTransferFailed
        val error = if (
            classified != null &&
            classified.kind == kind &&
            classified.phase == phase &&
            classified.retryability == retryability &&
            classified.transferId == entry.session.transferId.toString()
        ) {
            classified
        } else {
            fileFailure(
                kind,
                phase,
                retryability,
                entry.session.transferId,
                reason,
                cause
            )
        }
        val response = IncomingTerminalResponse.Result(
            SecureFileResult(
                entry.session.transferId,
                code,
                phase,
                safeWireFailureReason(code)
            )
        )
        val removed = dispatcher.removeIncomingTerminal(
            entry.session.transferId,
            entry,
            response
        ) ?: return
        withContext(NonCancellable) {
            removed.cancelJobs()
            if (dispatcher.terminalizeIncoming(removed, FileTransferState.Failed(error))) {
                sendIncomingTerminalResponse(
                    transferId = entry.session.transferId,
                    response = response,
                    expectedEpoch = entry.writeEpoch,
                    label = "FILE_RESULT"
                )
            }
        }
        currentCoroutineContext().ensureActive()
    }

    internal suspend fun sendIncomingTerminalResponse(
        transferId: MessageId,
        response: IncomingTerminalResponse,
        expectedEpoch: FileTransferWriteEpoch,
        label: String
    ) {
        sendCleanupBestEffort("$label for $transferId", expectedEpoch) { connection ->
            when (response) {
                is IncomingTerminalResponse.Commit ->
                    dispatcher.protocol.sendFileCommit(connection, response.value)
                is IncomingTerminalResponse.Result ->
                    dispatcher.protocol.sendFileResult(connection, response.value)
                is IncomingTerminalResponse.Reject ->
                    dispatcher.protocol.sendFileReject(connection, transferId, response.reason)
                is IncomingTerminalResponse.Cancel ->
                    dispatcher.protocol.sendFileCancel(connection, transferId, response.reason)
            }
        }
    }

    internal suspend fun <T> withEpochWrite(
        expectedEpoch: FileTransferWriteEpoch,
        block: suspend (RawConnection) -> T
    ): T {
        dispatcher.sendMutex.lock()
        try {
            if (dispatcher.closed || dispatcher.writeEpoch !== expectedEpoch) {
                throw StaleFileTransferEpochException(
                    "Transfer operation belongs to a closed or replaced connection epoch"
                )
            }
            return block(dispatcher.getConnection())
        } finally {
            dispatcher.sendMutex.unlock()
        }
    }

    internal suspend fun sendBestEffort(
        label: String,
        expectedEpoch: FileTransferWriteEpoch,
        block: suspend (RawConnection) -> Unit
    ) {
        sendBestEffortWithinDeadline(
            label = label,
            expectedEpoch = expectedEpoch,
            // True caller cancellation is still propagated because the
            // invoking context is inactive. A callback-generated
            // CancellationException is only a failed best-effort write and
            // must not cancel the otherwise healthy event/session coroutine.
            preserveCancellation = false,
            block = block
        )
    }

    /** Bounded cleanup notification used only after ownership is already terminal. */
    internal suspend fun sendCleanupBestEffort(
        label: String,
        expectedEpoch: FileTransferWriteEpoch,
        block: suspend (RawConnection) -> Unit
    ) {
        sendBestEffortWithinDeadline(
            label = label,
            expectedEpoch = expectedEpoch,
            preserveCancellation = false,
            block = block
        )
    }

    private suspend fun sendBestEffortWithinDeadline(
        label: String,
        expectedEpoch: FileTransferWriteEpoch,
        preserveCancellation: Boolean,
        block: suspend (RawConnection) -> Unit
    ) {
        val issue = captureCleanupIssue(
            resource = "file-transfer $label",
            timeoutMillis = dispatcher.config.offerTimeoutMillis,
            preserveCancellation = preserveCancellation,
            operationDispatcher = dispatcher.protocolOperationDispatcher,
            deadlineDispatcher = dispatcher.operationDeadlineDispatcher,
            operationGate = dispatcher.protocolOperationGate
        ) {
            withEpochWrite(expectedEpoch, block)
        }
        if (issue != null) {
            dispatcher.logger.debug(
                "Session ${dispatcher.sessionId}: bounded best-effort $label failed: " +
                    (issue.cause.message ?: issue.cause::class.simpleName)
            )
        }
    }

    /**
     * Release an incoming session's receiver/destination after its public
     * terminal state has already committed. The worker enters NonCancellable
     * so it eventually acquires an operation lock held by a late write or
     * commit, while [captureCleanupIssue] bounds how long that worker can hold
     * the caller.
     */
    internal suspend fun cleanupIncomingTerminalResources(
        session: IncomingFileSession,
        cause: P2pError.FileTransferFailed?
    ) {
        val issue = captureCleanupIssue(
            resource = "incoming transfer ${session.transferId}",
            timeoutMillis = dispatcher.config.offerTimeoutMillis,
            preserveCancellation = false,
            operationDispatcher = dispatcher.independentCleanupDispatcher,
            deadlineDispatcher = dispatcher.operationDeadlineDispatcher,
            operationGate = dispatcher.cleanupOperationGate
        ) {
            withContext(NonCancellable) {
                session.detachTerminalResources()?.abort(cause)
            }
        }
        if (issue != null) {
            logCleanupIssues(dispatcher.logger, "incoming file terminal cleanup", listOf(issue))
        }
    }

    internal suspend fun cleanupOutgoingSource(source: RawSource, label: String) {
        val issue = captureCleanupIssue(
            resource = label,
            timeoutMillis = dispatcher.config.offerTimeoutMillis,
            preserveCancellation = false,
            operationDispatcher = dispatcher.independentCleanupDispatcher,
            deadlineDispatcher = dispatcher.operationDeadlineDispatcher,
            operationGate = dispatcher.cleanupOperationGate
        ) {
            source.close()
        }
        if (issue != null) {
            logCleanupIssues(dispatcher.logger, "outgoing file source cleanup", listOf(issue))
        }
    }

    /**
     * Once setup fails, retirement, bounded abort and terminal publication are
     * one cleanup transaction. Caller cancellation during abort must not strand
     * a retired session before Failed publication or its bounded epoch-fenced
     * notification. Preserve that cancellation after settlement, not instead of it.
     */
    internal suspend fun failDestinationSetup(
        entry: IncomingEntry,
        destination: FileTransferDestination,
        error: P2pError.FileTransferFailed,
        label: String
    ): Nothing {
        withContext(NonCancellable) {
            val session = entry.session
            val response = incomingFailureResponse(session.transferId, error)
            val removed = dispatcher.removeIncomingTerminal(session.transferId, entry, response)
            removed?.cancelJobs()
            abortUnownedDestination(destination, error, "$label for ${session.transferId}")
            session.markFailed(error)
            if (removed != null) {
                sendIncomingTerminalResponse(session.transferId, response, entry.writeEpoch, label)
            }
        }
        currentCoroutineContext().ensureActive()
        throw error
    }

    /** Destination ownership has not been installed in [IncomingFileSession]. */
    internal suspend fun abortUnownedDestination(
        destination: FileTransferDestination,
        cause: P2pError.FileTransferFailed?,
        label: String
    ) {
        val issue = captureCleanupIssue(
            resource = label,
            timeoutMillis = dispatcher.config.offerTimeoutMillis,
            preserveCancellation = false,
            operationDispatcher = dispatcher.independentCleanupDispatcher,
            deadlineDispatcher = dispatcher.operationDeadlineDispatcher,
            operationGate = dispatcher.cleanupOperationGate
        ) {
            destination.abort(cause)
        }
        if (issue != null) {
            logCleanupIssues(dispatcher.logger, "file destination abort", listOf(issue))
        }
    }
}

internal fun FileTransferConfig.effectiveChunkSizeBytes(secure: Boolean): Int =
    if (secure && chunkSizeBytes == DEFAULT_CONFIG_CHUNK_SIZE_BYTES) {
        SECURE_NOISE_ALIGNED_CHUNK_BYTES
    } else {
        chunkSizeBytes
    }

internal fun FileTransferConfig.chunkCount(sizeBytes: Long, secure: Boolean = false): Int =
    if (sizeBytes == 0L) {
        0
    } else {
        (1L + (sizeBytes - 1L) / effectiveChunkSizeBytes(secure).toLong()).toInt()
    }

internal fun FileTransferConfig.requireSupportedChunkCount(sizeBytes: Long, secure: Boolean = false) {
    if (!hasSupportedChunkCount(sizeBytes, secure)) {
        throw fileFailure(
            kind = FileTransferFailureKind.INVALID_METADATA,
            phase = FileTransferPhase.OFFER,
            retryability = Retryability.NOT_RETRYABLE,
            transferId = null,
            reason = "Transfer requires more than ${Int.MAX_VALUE} chunks " +
                "for chunkSizeBytes=${effectiveChunkSizeBytes(secure)}"
        )
    }
}

internal fun FileTransferConfig.hasSupportedChunkCount(sizeBytes: Long, secure: Boolean = false): Boolean {
    if (sizeBytes == 0L) return true
    val count = 1L + (sizeBytes - 1L) / effectiveChunkSizeBytes(secure).toLong()
    return count <= Int.MAX_VALUE.toLong()
}

internal fun safeWireFailureReason(code: FileResultCode): String = when (code) {
    FileResultCode.DIGEST_MISMATCH -> "content digest mismatch"
    FileResultCode.STORAGE_FAILURE -> "receiver storage failure"
    FileResultCode.PROTOCOL_FAILURE -> "file-transfer protocol failure"
    FileResultCode.SOURCE_CHANGED -> "prepared source changed"
    FileResultCode.TIMEOUT -> "file-transfer timeout"
}

internal fun incomingFailureResponse(
    transferId: MessageId,
    error: P2pError.FileTransferFailed
): IncomingTerminalResponse.Result {
    val code = when (error.kind) {
        FileTransferFailureKind.INTEGRITY -> FileResultCode.DIGEST_MISMATCH
        FileTransferFailureKind.TRANSFER_PROTOCOL -> FileResultCode.PROTOCOL_FAILURE
        FileTransferFailureKind.SOURCE_CHANGED -> FileResultCode.SOURCE_CHANGED
        FileTransferFailureKind.TIMEOUT -> FileResultCode.TIMEOUT
        else -> FileResultCode.STORAGE_FAILURE
    }
    return IncomingTerminalResponse.Result(
        SecureFileResult(
            transferId = transferId,
            code = code,
            phase = error.phase,
            reason = safeWireFailureReason(code)
        )
    )
}

internal fun incomingRejectResponse(reason: String?): IncomingTerminalResponse.Reject =
    IncomingTerminalResponse.Reject(
        boundedTerminalReason(reason, fallback = "receiver rejected transfer")
    )

internal fun incomingCancelResponse(reason: String?): IncomingTerminalResponse.Cancel =
    IncomingTerminalResponse.Cancel(
        boundedTerminalReason(reason, fallback = "receiver cancelled transfer")
    )

private fun boundedTerminalReason(reason: String?, fallback: String): String? {
    if (reason == null) return null
    return try {
        validateWireText(
            value = reason,
            field = "file-transfer terminal reason",
            maxChars = ProtocolConstants.MAX_REASON_PAYLOAD_BYTES,
            maxUtf8Bytes = ProtocolConstants.MAX_REASON_PAYLOAD_BYTES,
            requireNonBlank = true
        )
        reason
    } catch (_: IllegalArgumentException) {
        fallback
    }
}

/**
 * A callback may throw [CancellationException] without the invoking
 * coroutine having been cancelled. Treat that as the callback's typed
 * operational failure; true caller cancellation is propagated directly
 * by [runBoundedIndependentOperation] before a result reaches this helper.
 */
internal fun classifyCallbackCancellation(
    cause: Throwable,
    kind: FileTransferFailureKind,
    phase: FileTransferPhase,
    retryability: Retryability,
    transferId: MessageId?,
    prefix: String
): Throwable = if (cause is CancellationException) {
    fileFailure(
        kind = kind,
        phase = phase,
        retryability = retryability,
        transferId = transferId,
        reason = "$prefix: ${cause.message ?: "callback threw CancellationException"}",
        cause = cause
    )
} else {
    cause
}

internal fun failureFromCause(
    kind: FileTransferFailureKind,
    phase: FileTransferPhase,
    retryability: Retryability,
    transferId: MessageId?,
    prefix: String,
    cause: Throwable
): P2pError = when (cause) {
    is P2pError.AuthenticationFailed -> cause
    else -> fileFailureFromCause(kind, phase, retryability, transferId, prefix, cause)
}

/**
 * Local destination setup is a file operation, not a channel authentication
 * signal, even when the callback throws [P2pError.AuthenticationFailed].
 * Its cleanup and wire result require a typed file failure. Channel operations
 * use [failureFromCause] instead to preserve genuine authentication failures.
 */
internal fun fileFailureFromCause(
    kind: FileTransferFailureKind,
    phase: FileTransferPhase,
    retryability: Retryability,
    transferId: MessageId?,
    prefix: String,
    cause: Throwable
): P2pError.FileTransferFailed = when (cause) {
    is P2pError.FileTransferFailed -> cause
    else -> fileFailure(
        kind = kind,
        phase = phase,
        retryability = retryability,
        transferId = transferId,
        reason = "$prefix: " +
            (cause.message ?: cause::class.simpleName ?: "unknown failure")
                .take(MAX_TRANSFER_FAILURE_REASON_CHARS),
        cause = cause
    )
}

internal fun fileFailure(
    kind: FileTransferFailureKind,
    phase: FileTransferPhase,
    retryability: Retryability,
    transferId: MessageId?,
    reason: String,
    cause: Throwable? = null
): P2pError.FileTransferFailed = P2pError.FileTransferFailed(
    kind = kind,
    phase = phase,
    retryability = retryability,
    transferId = transferId?.toString(),
    reason = reason.take(MAX_TRANSFER_FAILURE_REASON_CHARS)
).also { it.underlying = cause }

/**
 * Public diagnostic truncation budget (512 UTF-16 units) for locally classified
 * file failures. It neither redacts sensitive content nor defines the UTF-8
 * wire-reason limit; safe protocol reasons are selected/validated separately.
 */
private const val MAX_TRANSFER_FAILURE_REASON_CHARS: Int = 512
