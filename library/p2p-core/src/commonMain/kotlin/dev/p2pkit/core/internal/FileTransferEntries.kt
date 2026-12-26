package dev.p2pkit.core.internal

import dev.p2pkit.core.protocol.FileOfferPayload
import dev.p2pkit.core.protocol.Frame
import dev.p2pkit.core.protocol.ProtocolConstants
import dev.p2pkit.core.protocol.SecureFileCommit
import dev.p2pkit.core.protocol.SecureFileOffer
import dev.p2pkit.core.protocol.SecureFileResult
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.Sha256Digest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.Volatile

internal enum class OutgoingPhase { OFFERED, STREAMING, COMMIT_WAIT }

internal class OutgoingEntry(
    val handle: OutgoingFileTransferImpl,
    val writeEpoch: FileTransferWriteEpoch,
    @Volatile
    var phase: OutgoingPhase = OutgoingPhase.OFFERED,
    var timer: Job? = null,
    var sender: Job? = null,
    var overallTimer: Job? = null,
    var idleGeneration: Long = 0L,
    @Volatile
    var idleActivityGen: Long = 0L,
    @Volatile
    var lastIdleActivityMillis: Long = 0L
) {
    internal fun cancelJobs(): List<Job> {
        val jobs = listOfNotNull(timer, sender, overallTimer).distinct()
        cancelTimers()
        sender?.cancel()
        sender = null
        return jobs
    }

    internal fun cancelTimers() {
        timer?.cancel()
        overallTimer?.cancel()
        timer = null
        overallTimer = null
        idleGeneration++
    }
}

internal enum class IncomingPhase { OFFERED, ACCEPTING, ACCEPTED, FINALIZING }

internal class IncomingEntry(
    val session: IncomingFileSession,
    val payload: FileOfferPayload,
    val secureOffer: SecureFileOffer?,
    val writeEpoch: FileTransferWriteEpoch,
    @Volatile
    var phase: IncomingPhase = IncomingPhase.OFFERED,
    var offerTimer: Job? = null,
    var idleTimer: Job? = null,
    var overallTimer: Job? = null,
    var receiveWorker: ReceiveChunkWorker? = null,
    var idleGeneration: Long = 0L,
    @Volatile
    var idleActivityGen: Long = 0L,
    @Volatile
    var lastIdleActivityMillis: Long = 0L,
    val acceptanceCommitted: CompletableDeferred<Boolean> = CompletableDeferred()
) {
    internal fun cancelJobs(): List<Job> {
        val jobs = listOfNotNull(offerTimer, idleTimer, overallTimer).distinct()
        offerTimer?.cancel()
        idleTimer?.cancel()
        overallTimer?.cancel()
        receiveWorker?.close()
        offerTimer = null
        idleTimer = null
        overallTimer = null
        receiveWorker = null
        return jobs
    }
}

private class ReceiveChunkWork(
    val frame: Frame,
    val reply: CompletableDeferred<BoundedOperationResult<Long?>>
)

/**
 * Persistent single-writer worker for one active incoming transfer. Eliminates per-chunk
 * CoroutineScope/SupervisorJob/timer launches while preserving synchronous backpressure,
 * callback-cancellation classification, and hung-sink permit retention on timeout.
 */
internal class ReceiveChunkWorker(
    private val session: IncomingFileSession,
    dispatcher: CoroutineDispatcher,
    private val gate: Semaphore
) {
    private val channel = Channel<ReceiveChunkWork>(
        capacity = 1,
        onUndeliveredElement = { it.reply.complete(BoundedOperationResult.Success(null)) }
    )
    private val workerOwner = SupervisorJob()
    @Volatile
    private var closed: Boolean = false
    @Volatile
    private var activeReply: CompletableDeferred<BoundedOperationResult<Long?>>? = null

    init {
        CoroutineScope(workerOwner + dispatcher).launch {
            try {
                for (work in channel) {
                    var acquired = false
                    try {
                        gate.acquire()
                        acquired = true
                        val outcome: BoundedOperationResult<Long?> = try {
                            BoundedOperationResult.Success(session.acceptData(work.frame))
                        } catch (e: CancellationException) {
                            if (!isActive) throw e
                            BoundedOperationResult.Failure(e)
                        } catch (e: Throwable) {
                            BoundedOperationResult.Failure(e)
                        }
                        work.reply.complete(outcome)
                    } finally {
                        work.reply.complete(BoundedOperationResult.Success(null))
                        if (acquired) gate.release()
                    }
                }
            } finally {
                workerOwner.cancel()
            }
        }
    }

    suspend fun execute(
        frame: Frame,
        timeoutMillis: Long,
        deadlineDispatcher: CoroutineDispatcher
    ): BoundedOperationResult<Long?> {
        val work = ReceiveChunkWork(frame, CompletableDeferred())
        activeReply = work.reply
        if (closed) {
            if (activeReply === work.reply) activeReply = null
            return BoundedOperationResult.Success(null)
        }
        try {
            channel.send(work)
        } catch (_: ClosedSendChannelException) {
            if (activeReply === work.reply) activeReply = null
            return BoundedOperationResult.Success(null)
        }
        val settled = try {
            withContext(deadlineDispatcher) {
                withTimeoutOrNull(timeoutMillis) {
                    work.reply.await()
                }
            }
        } catch (cancelled: CancellationException) {
            close()
            throw cancelled
        } finally {
            if (activeReply === work.reply) activeReply = null
        }
        if (settled != null) return settled
        val timedOut = BoundedOperationResult.TimedOut(
            timeoutMillis,
            IllegalStateException("file receive write did not finish within ${timeoutMillis}ms")
        )
        return if (work.reply.complete(timedOut)) {
            close()
            timedOut
        } else {
            work.reply.await()
        }
    }

    fun close() {
        closed = true
        channel.close()
        workerOwner.cancel()
        activeReply?.complete(BoundedOperationResult.Success(null))
    }
}

internal data class TerminalIncomingTransaction(
    val offer: SecureFileOffer,
    val response: IncomingTerminalResponse
)

internal sealed interface IncomingTerminalResponse {
    data class Commit(val value: SecureFileCommit) : IncomingTerminalResponse
    data class Result(val value: SecureFileResult) : IncomingTerminalResponse
    data class Reject(val reason: String?) : IncomingTerminalResponse
    data class Cancel(val reason: String?) : IncomingTerminalResponse
}

internal sealed interface OfferInsertion {
    data object CLOSED : OfferInsertion
    data object EXACT_DUPLICATE : OfferInsertion
    data class ReplayTerminal(
        val response: IncomingTerminalResponse
    ) : OfferInsertion
    data object RETIRED : OfferInsertion
    data object CONFLICT : OfferInsertion
    data class Capacity(val reason: String) : OfferInsertion
    data class Inserted(val entry: IncomingEntry) : OfferInsertion
}

internal sealed interface IncomingFinalization {
    data object Missing : IncomingFinalization
    data object AlreadyStarted : IncomingFinalization
    data class NotAccepted(
        val entry: IncomingEntry,
        val phase: IncomingPhase
    ) : IncomingFinalization
    data class Started(val entry: IncomingEntry) : IncomingFinalization
}

internal sealed interface RejectResult {
    data class InvalidTransition(val state: FileTransferState) : RejectResult
    data class Removed(val entry: OutgoingEntry) : RejectResult
}

internal sealed interface CommitResult {
    val entry: OutgoingEntry
    data class Committed(override val entry: OutgoingEntry) : CommitResult
    data class Mismatch(override val entry: OutgoingEntry) : CommitResult
    data class InvalidTransition(
        override val entry: OutgoingEntry,
        val phase: OutgoingPhase
    ) : CommitResult
}

internal data class PreparedSourceSnapshot(
    val sizeBytes: Long,
    val sha256: Sha256Digest
)

/**
 * Per-dispatcher inbound-entry budget across offer, acceptance, streaming and
 * finalization. New offers beyond 64 receive best-effort FILE_REJECT before
 * sink admission; existing transfers are not evicted. Separate byte limits
 * still apply: this bounds state count, not aggregate file size.
 */
internal const val MAX_ACTIVE_INCOMING_TRANSFERS: Int = 64
/**
 * Extra slots for lagging subscribers of the deprecated, replay-zero offer
 * event stream. tryEmit drops notifications when full instead of retaining
 * suspended emitters; pendingFileOffers remains the authoritative snapshot.
 */
internal const val MAX_INCOMING_OFFER_EVENT_BUFFER: Int = 64
/**
 * Cap registered outgoing attempts at 64 so unanswered/slow work cannot grow
 * the map indefinitely. Pre-registration exhaustion reports a typed OFFER
 * failure with RETRY_SAME_SESSION; it is not the active-stream worker limit.
 */
internal const val MAX_ACTIVE_OUTGOING_TRANSFERS: Int = 64
/**
 * Secure replay budget for active reservations plus terminal outcomes in one
 * connection epoch. Admission reserves terminal capacity before accepting new
 * work; at 256 it rejects new secure offers with "reconnect required" rather
 * than evicting replay protection or automatically closing the whole session.
 */
internal const val MAX_TERMINAL_INCOMING_TRANSACTIONS: Int = 256
/**
 * Retain up to 256 legacy IDs whose FILE_ACCEPT ownership is ambiguous. A
 * further insertion latches admission closed for the epoch, never evicting an
 * ID that a late write could reuse. New outgoing allocation then requires a
 * new session; this is distinct from the secure terminal replay ledger.
 */
internal const val MAX_AMBIGUOUS_INCOMING_TRANSFER_IDS: Int = 256
/**
 * Eight permits EACH for application callbacks, cleanup and protocol-control
 * work, not eight operations globally. Separate gates keep a wedged sink from
 * consuming its terminal-notification capacity. A timed-out worker keeps its
 * permit until exit; acquisition/work waits remain operation-deadline bounded.
 */
internal const val MAX_CONCURRENT_FILE_OPERATIONS: Int = 8
/**
 * Separate eight-permit sender-stream gate, limiting simultaneous source/read
 * loops without lowering the outgoing-entry budget. Waiting accepted attempts
 * remain subject to their streaming deadline; a stuck stream retains its slot.
 */
internal const val MAX_CONCURRENT_OUTGOING_STREAMS: Int = 8
/**
 * Bound random-ID collision search against active, terminal and ambiguous IDs
 * to 128 draws. Exhaustion reports TRANSFER_PROTOCOL / RETRY_NEW_SESSION rather
 * than spinning indefinitely or reusing an owned ID.
 */
internal const val MAX_TRANSFER_ID_ATTEMPTS: Int = 128

/** Default public chunk size from [dev.p2pkit.core.transfer.FileTransferConfig.chunkSizeBytes]. */
internal const val DEFAULT_CONFIG_CHUNK_SIZE_BYTES: Int = 64 * 1024

/**
 * 65,500-byte payload + 36-byte PP2K header = 65,536 bytes = exactly 4 full 16 KiB Noise records,
 * eliminating the 36-byte 5th AEAD record per chunk under default secure file transfer settings.
 */
internal const val SECURE_NOISE_ALIGNED_CHUNK_BYTES: Int =
    4 * 16_384 - ProtocolConstants.HEADER_SIZE

/** Referential generation marker for dispatcher writes. */
internal class FileTransferWriteEpoch

internal class StaleFileTransferEpochException(message: String) : IllegalStateException(message)
