package dev.p2pkit.core.internal.security.noise

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.internal.blockingCleanupDispatcher
import dev.p2pkit.core.reserveOrThrow
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

private const val RESTRICTED_RAW_PUMP_CHANNEL_CAPACITY: Int = 4
private const val RESTRICTED_RAW_PUMP_SEGMENT_BYTES: Int = 16_384
private const val UNRESTRICTED_RAW_PUMP_CHANNEL_CAPACITY: Int = 8
private const val UNRESTRICTED_RAW_PUMP_SEGMENT_BYTES: Int = 72 * 1024

private class PooledSegment(
    val bytes: ByteArray,
    val size: Int,
)

/**
 * Sole collector of a [RawConnection]'s single-use read flow. Handshake and
 * transport code consume the same bounded byte pump, so no reader can start on
 * the unprotected connection and later bypass the secure stream.
 */
internal class SingleCollectorRawPump(
    private val rawConnection: RawConnection,
    parentScope: CoroutineScope,
    internal val payloadBudget: PayloadBudget? = null,
) {
    val state: StateFlow<ConnectionState> get() = rawConnection.state

    // Conservative reservation for the bounded raw queue/current/producer segments, platform read
    // buffers and bounded handshake scratch. Reserved before starting I/O. Secure record scratch,
    // application frames and reassembly are charged separately. A late collector keeps
    // this allowance until it REALLY terminates; a cleanup timeout is not a release signal.
    private val bufferAllowance = payloadBudget?.reserveOrThrow(224L * 1024)
    private val buffersDetached = MutableStateFlow(false)

    private val channelCapacity: Int = if (payloadBudget != null) {
        RESTRICTED_RAW_PUMP_CHANNEL_CAPACITY
    } else {
        UNRESTRICTED_RAW_PUMP_CHANNEL_CAPACITY
    }
    private val segmentBytes: Int = if (payloadBudget != null) {
        RESTRICTED_RAW_PUMP_SEGMENT_BYTES
    } else {
        UNRESTRICTED_RAW_PUMP_SEGMENT_BYTES
    }
    private val ownerJob = SupervisorJob(parentScope.coroutineContext[Job])
    private val ownerScope = CoroutineScope(parentScope.coroutineContext + ownerJob)
    private val chunks = Channel<PooledSegment>(capacity = channelCapacity)
    private val segmentPool = Channel<ByteArray>(capacity = channelCapacity + 2)
    private val readMutex = Mutex()
    private val rawCloseMutex = Mutex()
    private val rawCloseScope = CoroutineScope(SupervisorJob() + blockingCleanupDispatcher())
    private var currentChunk: PooledSegment? = null
    private var currentOffset: Int = 0
    @kotlin.concurrent.Volatile
    private var closed: Boolean = false
    private var rawCloseAttempted: Boolean = false
    private var rawCloseTask: Deferred<Throwable?>? = null

    private val collectorJob = ownerScope.launch {
        var primaryFailure: Throwable? = null
        try {
            rawConnection.read().collect { bytes ->
                var offset = 0
                while (offset < bytes.size) {
                    val end = minOf(offset + segmentBytes, bytes.size)
                    val len = end - offset
                    val buffer = segmentPool.tryReceive().getOrNull() ?: ByteArray(segmentBytes)
                    bytes.copyInto(buffer, destinationOffset = 0, startIndex = offset, endIndex = end)
                    chunks.send(PooledSegment(buffer, len))
                    offset = end
                }
            }
        } catch (cause: Throwable) {
            primaryFailure = cause
        } finally {
            val closeFailure = withContext(NonCancellable) { closeRawWithinDeadline() }
            if (primaryFailure != null && closeFailure != null) {
                primaryFailure.addSuppressed(closeFailure)
            } else if (primaryFailure == null) {
                primaryFailure = closeFailure
            }
            chunks.close(primaryFailure)
        }
    }

    suspend fun write(bytes: ByteArray) {
        rawConnection.write(bytes)
    }

    suspend fun readExactly(byteCount: Int): ByteArray =
        readExactlyOrNull(byteCount)
            ?: throw NoiseTransportEofException("Raw connection ended before $byteCount bytes were available")

    suspend fun readExactlyOrNull(byteCount: Int): ByteArray? {
        require(byteCount >= 0) { "byteCount must not be negative" }
        if (byteCount == 0) return ByteArray(0)
        val result = ByteArray(byteCount)
        return if (readExactlyIntoOrNull(result, 0, byteCount)) result else null
    }

    suspend fun readExactlyIntoOrNull(
        destination: ByteArray,
        offset: Int = 0,
        byteCount: Int = destination.size - offset,
    ): Boolean {
        require(byteCount >= 0 && offset >= 0 && offset <= destination.size - byteCount) {
            "Invalid destination range"
        }
        if (byteCount == 0) return true
        return readMutex.withLock {
            readExactlyIntoLocked(destination, offset, byteCount)
        }
    }

    /**
     * Non-blocking check for whether at least [byteCount] raw bytes are already buffered in the
     * current chunk (or immediately dequeuable from the first queued segment) without awaiting I/O.
     */
    suspend fun hasBufferedBytes(byteCount: Int): Boolean {
        require(byteCount >= 0) { "byteCount must not be negative" }
        if (byteCount == 0) return true
        return readMutex.withLock {
            var chunk = currentChunk
            if (chunk == null) {
                chunk = chunks.tryReceive().getOrNull() ?: return@withLock false
                currentChunk = chunk
                currentOffset = 0
            }
            chunk.size - currentOffset >= byteCount
        }
    }

    /**
     * Read one 2-byte big-endian length-prefixed secure record directly into [ciphertextDestination]
     * under a single [readMutex] acquisition. Returns the validated ciphertext length, or `-1` on
     * clean EOF before the header begins.
     */
    suspend fun readRecordFrameInto(
        headerScratch: ByteArray,
        ciphertextDestination: ByteArray,
        onLengthValidated: ((Int) -> Unit)? = null,
    ): Int = readMutex.withLock {
        if (!readExactlyIntoLocked(headerScratch, 0, SECURE_RECORD_HEADER_SIZE_BYTES)) {
            return@withLock -1
        }
        val ciphertextLength = readU16BigEndian(headerScratch[0], headerScratch[1])
        SecureRecordFrame.validateCiphertextLength(ciphertextLength)
        require(ciphertextLength <= ciphertextDestination.size) {
            "Destination buffer too small for $ciphertextLength-byte ciphertext"
        }
        onLengthValidated?.invoke(ciphertextLength)
        if (!readExactlyIntoLocked(ciphertextDestination, 0, ciphertextLength)) {
            throw NoiseTransportEofException(
                "Raw connection ended before $ciphertextLength bytes were available"
            )
        }
        ciphertextLength
    }

    private suspend fun readExactlyIntoLocked(
        destination: ByteArray,
        offset: Int,
        byteCount: Int,
    ): Boolean {
        var resultOffset = 0
        try {
            while (resultOffset < byteCount) {
                var chunk = currentChunk
                if (chunk == null) {
                    val received = chunks.receiveCatching()
                    chunk = received.getOrNull()
                    if (chunk == null) {
                        val failure = received.exceptionOrNull()
                        if (failure != null) throw failure
                        if (resultOffset == 0) {
                            return false
                        }
                        throw NoiseTransportEofException(
                            "Raw connection ended after $resultOffset of $byteCount required bytes",
                        )
                    }
                    currentChunk = chunk
                    currentOffset = 0
                }

                val copyCount = minOf(byteCount - resultOffset, chunk.size - currentOffset)
                chunk.bytes.copyInto(
                    destination = destination,
                    destinationOffset = offset + resultOffset,
                    startIndex = currentOffset,
                    endIndex = currentOffset + copyCount,
                )
                resultOffset += copyCount
                currentOffset += copyCount
                if (currentOffset == chunk.size) {
                    val finished = chunk
                    currentChunk = null
                    currentOffset = 0
                    if (!closed) {
                        segmentPool.trySend(finished.bytes)
                    }
                }
            }
            return true
        } finally {
            if (closed) {
                currentChunk = null
                currentOffset = 0
            }
        }
    }

    /** Keep queued ciphertext available to the sole secure reader after transport loss. */
    suspend fun retireTransportForReconnect() {
        withContext(NonCancellable) { closeRawWithinDeadline() }?.let { throw it }
    }

    suspend fun close() {
        val closeFailure = withContext(NonCancellable) {
            var failure = closeRawWithinDeadline()
            ownerJob.cancel(CancellationException("Secure raw pump closed"))
            try {
                withTimeout(SECURE_V2_CLEANUP_TIMEOUT_MILLIS) {
                    collectorJob.cancelAndJoin()
                }
            } catch (_: TimeoutCancellationException) {
                failure = failure.combineCleanupFailure(
                    NoiseProtocolException("Timed out stopping the secure raw collector"),
                )
            }
            closed = true
            chunks.cancel()
            segmentPool.close()
            while (segmentPool.tryReceive().getOrNull() != null) {
                // Drain pooled references on teardown.
            }
            if (readMutex.tryLock()) {
                try {
                    currentChunk = null
                    currentOffset = 0
                } finally {
                    readMutex.unlock()
                }
            }
            buffersDetached.value = true
            collectorJob.invokeOnCompletion {
                if (buffersDetached.value) bufferAllowance?.release()
            }
            failure
        }
        closeFailure?.let { throw it }
    }

    private suspend fun closeRawWithinDeadline(): Throwable? {
        val task = rawCloseMutex.withLock {
            if (rawCloseAttempted) {
                checkNotNull(rawCloseTask) { "Raw close ownership was latched without a task" }
            } else {
                // Latch before scheduling untrusted transport cleanup. The
                // detached task lets the caller honor its deadline even if a
                // transport close ignores coroutine cancellation or blocks.
                rawCloseAttempted = true
                rawCloseScope.async {
                    try {
                        rawConnection.close()
                        null
                    } catch (cause: Throwable) {
                        cause
                    }
                }.also { rawCloseTask = it }
            }
        }
        // The detached close runs on Default, so its deadline must use that
        // same real dispatcher. Otherwise a virtual-time test dispatcher can
        // advance the timeout before the close task receives one CPU turn.
        return withContext(Dispatchers.Default) {
            try {
                val result = withTimeout(SECURE_V2_CLEANUP_TIMEOUT_MILLIS) {
                    task.await()
                }
                rawCloseScope.cancel()
                result
            } catch (_: TimeoutCancellationException) {
                // Do not join here: a broken close implementation may be
                // non-cancellable. Cancellation stops cooperative implementations.
                rawCloseScope.cancel(CancellationException("Raw secure transport close timed out"))
                NoiseProtocolException("Timed out closing the raw secure transport")
            } catch (_: CancellationException) {
                NoiseProtocolException("Raw secure transport close did not complete")
            }
        }
    }
}

private fun Throwable?.combineCleanupFailure(additional: Throwable): Throwable =
    this?.also { it.addSuppressed(additional) } ?: additional
