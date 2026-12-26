package dev.p2pkit.core.internal.security.noise

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.PayloadLease
import dev.p2pkit.core.internal.security.ReconnectTransportRetirement
import dev.p2pkit.core.internal.security.SecureTerminalFailureSource
import dev.p2pkit.core.reserveOrThrow
import dev.p2pkit.core.transport.RawConnection
import kotlin.concurrent.Volatile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** Authenticated record stream produced only after a successful v2 handshake. */
internal class NoiseSecureRawConnection(
    private val pump: SingleCollectorRawPump,
    private val sendCipher: NoiseCipherState,
    private val receiveCipher: NoiseCipherState,
    private val cipherCleanupTimeoutMillis: Long = SECURE_V2_CLEANUP_TIMEOUT_MILLIS,
) : RawConnection, SecureTerminalFailureSource, ReconnectTransportRetirement {
    init {
        require(cipherCleanupTimeoutMillis > 0L) {
            "cipherCleanupTimeoutMillis must be positive"
        }
    }
    // Do not expose the underlying raw stream's terminal state directly. The
    // pump can reach EOF after queuing a final encrypted record, before this
    // layer has authenticated that record. Publishing raw Closed at that
    // point lets the session reconnect and cancel the old reader before a
    // queued tamper is classified. This state becomes terminal only when the
    // authenticated stream itself has drained or failed.
    private val mutableState = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = mutableState.asStateFlow()

    private val _terminalFailure = MutableStateFlow<P2pError?>(null)
    override val terminalFailure: StateFlow<P2pError?> = _terminalFailure.asStateFlow()

    private val lifecycleMutex = Mutex()
    private val writeMutex = Mutex()
    private val receiveMutex = Mutex()
    private val readClaimMutex = Mutex()
    private val closeCompletion = CompletableDeferred<Throwable?>()
    @Volatile
    private var closed: Boolean = false
    @Volatile
    private var retiringTransport: Boolean = false
    private var readClaimed: Boolean = false

    override suspend fun write(bytes: ByteArray) {
        writeWindow(bytes, 0, bytes.size)
    }

    /**
     * Encrypt and transmit [bytes] in `[offset, offset + length)`, coalescing up to
     * [MAX_WRITE_BATCH_RECORDS] 16 KiB Noise records into a single downstream `pump.write(...)`
     * call. Preserves identical 2-byte length-prefixed Noise record framing on the wire.
     */
    internal suspend fun writeWindow(bytes: ByteArray, offset: Int, length: Int) {
        require(offset >= 0 && length >= 0 && offset <= bytes.size - length) {
            "Invalid secure write window"
        }
        try {
            writeMutex.withLock {
                try {
                    ensureWritable()
                    if (length == 0) {
                        writeRecord(bytes, offset, 0)
                    } else {
                        var cursor = offset
                        val endOffset = offset + length
                        while (cursor < endOffset) {
                            ensureWritable()
                            val remaining = endOffset - cursor
                            if (remaining <= SECURE_RECORD_MAX_PLAINTEXT_BYTES) {
                                val recordLease = pump.payloadBudget?.reserveOrThrow(4L * remaining + 128)
                                try {
                                    writeRecord(bytes, cursor, remaining)
                                } finally {
                                    recordLease?.release()
                                }
                                cursor = endOffset
                            } else {
                                // Coalesce up to MAX_WRITE_BATCH_RECORDS records (e.g. an entire 64 KiB
                                // FILE_DATA frame = 5 records) into one wire ByteArray and one syscall.
                                val desiredPlaintext = minOf(remaining, MAX_WRITE_BATCH_PLAINTEXT_BYTES)
                                val budget = pump.payloadBudget
                                val (batchPlaintext, batchLease) = if (budget == null) {
                                    desiredPlaintext to null
                                } else {
                                    val batchCost = maxOf(
                                        2L * desiredPlaintext + 256,
                                        4L * SECURE_RECORD_MAX_PLAINTEXT_BYTES + 128,
                                    )
                                    val batchReservation = budget.tryReserve(batchCost)
                                    if (batchReservation != null) {
                                        desiredPlaintext to batchReservation
                                    } else {
                                        // Tight PayloadBudget fallback: preserve single-record granularity.
                                        val singleLen = SECURE_RECORD_MAX_PLAINTEXT_BYTES
                                        singleLen to budget.reserveOrThrow(4L * singleLen + 128)
                                    }
                                }
                                try {
                                    writeCoalescedRecords(bytes, cursor, batchPlaintext)
                                } finally {
                                    batchLease?.release()
                                }
                                cursor += batchPlaintext
                            }
                        }
                    }
                } finally {
                    if (closed) sendCipher.destroy()
                }
            }
        } catch (cause: Throwable) {
            closeAfterFailure(cause, preserveReadDuringRetirement = true)
        }
    }

    override fun read(): Flow<ByteArray> = flow {
        readClaimMutex.withLock {
            check(!readClaimed) { "Secure connection read flow is single-collector" }
            readClaimed = true
        }
        val header = ByteArray(SECURE_RECORD_HEADER_SIZE_BYTES)
        val ciphertextBuffer = ByteArray(SECURE_RECORD_MAX_CIPHERTEXT_BYTES)
        try {
            while (true) {
                var recordLease: PayloadLease? = null
                var plaintext: ByteArray? = null
                var delivered = false
                try {
                    val ciphertextLength = try {
                        pump.readRecordFrameInto(header, ciphertextBuffer) { length ->
                            recordLease = pump.payloadBudget?.reserveOrThrow(2L * length + 128)
                        }
                    } catch (cause: NoiseTransportEofException) {
                        throw cause
                    } catch (cause: NoiseProtocolException) {
                        publishProtocolFailure(cause)
                        throw cause
                    }
                    if (ciphertextLength < 0) break
                    plaintext = try {
                        receiveMutex.withLock {
                            try {
                                ensureOpenFast()
                                receiveCipher.decryptWithAd(
                                    EMPTY_ASSOCIATED_DATA,
                                    ciphertextBuffer,
                                    0,
                                    ciphertextLength,
                                )
                            } finally {
                                if (closed) receiveCipher.destroy()
                            }
                        }
                    } catch (cause: NoiseAuthenticationException) {
                        publishAuthenticationFailure(cause)
                        throw cause
                    } catch (cause: NoiseNonceExhaustedException) {
                        // A fresh authenticated epoch has fresh cipher state;
                        // nonce exhaustion is a local epoch-lifetime limit,
                        // not evidence that the peer violated the protocol.
                        throw cause
                    } catch (cause: NoiseProtocolException) {
                        publishProtocolFailure(cause)
                        throw cause
                    }
                    if (plaintext.size > SECURE_RECORD_MAX_PLAINTEXT_BYTES) {
                        val cause = NoiseAuthenticationException(
                            "Secure record plaintext exceeds its maximum"
                        )
                        publishAuthenticationFailure(cause)
                        throw cause
                    }
                    // Flow collectors observe the same ByteArray during emit;
                    // ownership has transferred even when a downstream
                    // short-circuit (for example take()) aborts emit itself.
                    delivered = true
                    emit(plaintext)
                } finally {
                    if (!delivered) plaintext?.wipe()
                    recordLease?.release()
                }
            }
            close()
        } catch (cause: Throwable) {
            closeAfterFailure(cause)
        } finally {
            header.wipe()
            ciphertextBuffer.wipe()
        }
    }

    override suspend fun retireTransportForReconnect() {
        // Do not latch secure Closed, cancel the pump, or destroy ciphers:
        // complete queued records must still be authenticated by read().
        lifecycleMutex.withLock { retiringTransport = true }
        pump.retireTransportForReconnect()
    }

    override suspend fun close() {
        closeInternal(primaryFailure = null)
    }

    private suspend fun writeRecord(plaintext: ByteArray, offset: Int, length: Int) {
        val frame = sendCipher.encryptIntoLengthPrefixedFrame(EMPTY_ASSOCIATED_DATA, plaintext, offset, length)
        pump.write(frame)
    }

    private suspend fun writeCoalescedRecords(plaintext: ByteArray, offset: Int, length: Int) {
        val recordCount = (length + SECURE_RECORD_MAX_PLAINTEXT_BYTES - 1) / SECURE_RECORD_MAX_PLAINTEXT_BYTES
        val totalWireBytes = length + recordCount * (SECURE_RECORD_HEADER_SIZE_BYTES + NOISE_AEAD_TAG_SIZE_BYTES)
        val batch = ByteArray(totalWireBytes)
        var inCursor = offset
        val inEnd = offset + length
        var outCursor = 0
        while (inCursor < inEnd) {
            val sliceLen = minOf(SECURE_RECORD_MAX_PLAINTEXT_BYTES, inEnd - inCursor)
            outCursor += sendCipher.encryptIntoLengthPrefixedFrame(
                associatedData = EMPTY_ASSOCIATED_DATA,
                plaintext = plaintext,
                plaintextOffset = inCursor,
                plaintextLength = sliceLen,
                output = batch,
                outputOffset = outCursor,
            )
            inCursor += sliceLen
        }
        check(outCursor == totalWireBytes) { "Coalesced Noise batch length mismatch" }
        pump.write(batch)
    }

    private fun ensureWritable() {
        check(!closed) { "Secure connection is closed" }
        check(!retiringTransport) { "Secure connection transport is retired" }
    }

    private fun ensureOpenFast() {
        check(!closed) { "Secure connection is closed" }
    }

    private companion object {
        val EMPTY_ASSOCIATED_DATA: ByteArray = ByteArray(0)
        const val MAX_WRITE_BATCH_RECORDS: Int = 5
        const val MAX_WRITE_BATCH_PLAINTEXT_BYTES: Int =
            MAX_WRITE_BATCH_RECORDS * SECURE_RECORD_MAX_PLAINTEXT_BYTES
    }

    private suspend fun closeAfterFailure(
        primaryFailure: Throwable,
        preserveReadDuringRetirement: Boolean = false
    ): Nothing {
        closeInternal(primaryFailure, preserveReadDuringRetirement)
        throw primaryFailure
    }

    private fun publishAuthenticationFailure(cause: NoiseAuthenticationException) {
        publishTerminalFailure(P2pError.AuthenticationFailed(
            "Secure record authentication failed"
        ).also { it.underlying = cause })
    }

    private fun publishProtocolFailure(cause: NoiseProtocolException) {
        publishTerminalFailure(P2pError.ProtocolError(
            cause.message ?: "Malformed secure record"
        ))
    }

    private fun publishTerminalFailure(failure: P2pError) {
        if (_terminalFailure.value == null) {
            _terminalFailure.value = failure
        }
    }

    private suspend fun closeInternal(
        primaryFailure: Throwable?,
        preserveReadDuringRetirement: Boolean = false
    ) {
        var cleanupFailure: Throwable? = null
        withContext(NonCancellable) {
            var waitForOwner = false
            val ownsClose = lifecycleMutex.withLock {
                // Raw retirement deliberately fails admitted writers. Their
                // errors must not discard the receive-side classification that
                // retirement is waiting for. Decide atomically with retirement,
                // while ordinary write failures still close the entire stream.
                if (closed) {
                    waitForOwner = !(preserveReadDuringRetirement && retiringTransport)
                    false
                } else if (preserveReadDuringRetirement && retiringTransport) {
                    false
                } else {
                    closed = true
                    mutableState.value = if (
                        primaryFailure == null || primaryFailure is CancellationException
                    ) {
                        ConnectionState.Closed
                    } else {
                        ConnectionState.Failed
                    }
                    true
                }
            }
            if (ownsClose) {
                // Close the underlying stream first so a blocked raw read or
                // write can release its directional mutex. Both the pump and
                // the subsequent cipher cleanup are independently bounded.
                try {
                    try {
                        withContext(Dispatchers.Default) {
                            // SingleCollectorRawPump.close() bounds both raw close and
                            // collector join independently at SECURE_V2_CLEANUP_TIMEOUT_MILLIS.
                            withTimeout(2 * SECURE_V2_CLEANUP_TIMEOUT_MILLIS + 500L) {
                                pump.close()
                            }
                        }
                    } catch (cause: Throwable) {
                        cleanupFailure = normalizeCleanupFailure(
                            cause,
                            "Timed out closing the secure raw pump",
                        )
                    }
                    val (sendFailure, receiveFailure) = withContext(Dispatchers.Default) {
                        supervisorScope {
                            val sendCleanup = async {
                                destroyCipherWithinDeadline(
                                    mutex = writeMutex,
                                    cipher = sendCipher,
                                    timeoutMessage = "Timed out clearing secure send cipher state",
                                )
                            }
                            val receiveCleanup = async {
                                destroyCipherWithinDeadline(
                                    mutex = receiveMutex,
                                    cipher = receiveCipher,
                                    timeoutMessage = "Timed out clearing secure receive cipher state",
                                )
                            }
                            sendCleanup.await() to receiveCleanup.await()
                        }
                    }
                    sendFailure?.let { failure ->
                        cleanupFailure = cleanupFailure?.also { it.addSuppressed(failure) } ?: failure
                    }
                    receiveFailure?.let { failure ->
                        cleanupFailure = cleanupFailure?.also { it.addSuppressed(failure) } ?: failure
                    }
                } finally {
                    closeCompletion.complete(cleanupFailure)
                }
            } else if (waitForOwner) {
                cleanupFailure = try {
                    withContext(Dispatchers.Default) {
                        withTimeout(2 * SECURE_V2_CLEANUP_TIMEOUT_MILLIS + cipherCleanupTimeoutMillis + 500L) {
                            closeCompletion.await()
                        }
                    }
                } catch (cause: Throwable) {
                    normalizeCleanupFailure(
                        cause,
                        "Timed out waiting for secure connection close",
                    )
                }
            }
        }

        if (primaryFailure != null) {
            cleanupFailure?.let(primaryFailure::addSuppressed)
            return
        }
        cleanupFailure?.let { throw it }
    }

    private suspend fun destroyCipherWithinDeadline(
        mutex: Mutex,
        cipher: NoiseCipherState,
        timeoutMessage: String,
    ): Throwable? = try {
        withTimeout(cipherCleanupTimeoutMillis) {
            mutex.withLock { cipher.destroy() }
        }
        null
    } catch (cause: Throwable) {
        normalizeCleanupFailure(cause, timeoutMessage)
    }

    private fun normalizeCleanupFailure(cause: Throwable, timeoutMessage: String): Throwable =
        if (cause is TimeoutCancellationException) NoiseProtocolException(timeoutMessage) else cause
}
