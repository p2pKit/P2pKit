package dev.p2pkit.core.transfer

import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.internal.P2pSessionImpl
import dev.p2pkit.core.internal.blockingFileReadDispatcher
import dev.p2pkit.core.internal.security.Sha256Hasher
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.io.Buffer
import kotlinx.io.RawSource
import kotlinx.io.asSource
import java.io.File
import java.io.FileInputStream

/**
 * Send a file from the local filesystem to the peer.
 *
 * File validation, legacy stream opening, and secure-session preparation all
 * run off the caller thread on [Dispatchers.IO]. Secure SDK sessions hash one
 * opened file, retain no stream while the offer is pending, and reopen [file]
 * only after acceptance. Before sending any payload, the reopened descriptor's
 * size and SHA-256 are verified against preparation, then that same descriptor
 * is rewound. A path substitution or edit whose changed content is present at
 * reopen fails as `SOURCE_CHANGED` without transmitting it. This adds a full
 * read before transmission, within the configured `offerTimeoutMillis`
 * source-open budget. Verification reads at most the prepared length plus one
 * byte, even if the source grows. Slow or large-file reads may require a higher
 * timeout.
 *
 * This is not an immutable filesystem snapshot: in-place writes after that
 * verification can still be transmitted before the streaming rehash detects
 * them and prevents commit. Keep the source immutable for the whole transfer
 * when disclosure of concurrently edited content is unacceptable. Explicit
 * legacy or third-party sessions retain the deprecated one-shot behavior.
 *
 * The transfer's [P2pFileTransfer.name] is `file.name`; the prepared size is
 * measured while hashing rather than trusted from an earlier path stat.
 *
 * @throws IllegalArgumentException if [file] does not exist or is not a regular file
 */
public suspend fun P2pSession.sendFile(file: File): P2pFileTransfer =
    sendFile(file = file, mimeType = null)

/**
 * Send a file from the local filesystem to the peer with an optional
 * [mimeType] advertised in the offer.
 *
 * Follows the same preparation, reopen-verification, and legacy-fallback
 * contract as `sendFile(file)`. Passing `null` for [mimeType] omits MIME type
 * metadata from the offer; invalid MIME type strings are rejected during offer
 * validation.
 *
 * @throws IllegalArgumentException if [file] does not exist or is not a regular file
 */
@Suppress("DEPRECATION")
public suspend fun P2pSession.sendFile(file: File, mimeType: String?): P2pFileTransfer {
    if (this !is P2pSessionImpl || !usesAuthenticatedFileTransfer) {
        val (sizeBytes, source) = openLegacyJvmFileSourceOffCaller(file)
        return try {
            sendFile(file.name, sizeBytes, mimeType, source)
        } catch (e: Throwable) {
            runCatching { source.close() }
            throw e
        }
    }
    val prepared = withContext(blockingFileReadDispatcher()) {
        require(file.exists()) { "File does not exist: ${file.absolutePath}" }
        require(file.isFile) { "Not a regular file: ${file.absolutePath}" }
        prepareJvmFileSource(file)
    }
    return sendFile(name = file.name, mimeType = mimeType, source = prepared)
}

private suspend fun openLegacyJvmFileSourceOffCaller(file: File): Pair<Long, RawSource> {
    currentCoroutineContext().ensureActive()
    var openedSource: RawSource? = null
    var openedSize = 0L
    var openFailure: Throwable? = null
    try {
        withContext(blockingFileReadDispatcher() + NonCancellable) {
            try {
                require(file.exists()) { "File does not exist: ${file.absolutePath}" }
                require(file.isFile) { "Not a regular file: ${file.absolutePath}" }
                val stream = file.inputStream()
                val source = stream.asSource()
                openedSize = try {
                    stream.channel.size()
                } catch (e: Throwable) {
                    runCatching { source.close() }
                    throw e
                }
                openedSource = source
            } catch (e: Throwable) {
                openFailure = e
            }
        }
    } catch (cancelled: CancellationException) {
        openedSource?.let { runCatching { it.close() } }
        throw cancelled
    }
    openFailure?.let { throw it }
    val source = checkNotNull(openedSource)
    try {
        currentCoroutineContext().ensureActive()
    } catch (cancelled: CancellationException) {
        runCatching { source.close() }
        throw cancelled
    }
    return openedSize to source
}

/** No descriptor is retained while an offer is pending; every open validates its own handle. */
internal fun prepareJvmFileSource(
    file: File,
    openStream: () -> FileInputStream = { file.inputStream() }
): PreparedFileSource {
    val hash = openStream().use { hashFileInputStream(it) }
    return object : PreparedFileSource {
        override val sizeBytes: Long = hash.sizeBytes
        override val sha256: Sha256Digest = hash.digest

        override fun open(): RawSource {
            val stream = openStream()
            val source = BufferedFileInputRawSource(stream)
            try {
                // A path stat followed by open has its own race; compare bytes from the actual
                // opened descriptor instead. This also works when a filesystem has no fileKey.
                if (hashFileInputStream(stream, expectedSizeBytes = hash.sizeBytes) != hash) {
                    throw PreparedSourceChangedException("Prepared file changed before transmission")
                }
                stream.channel.position(0)
                return source
            } catch (failure: Throwable) {
                try {
                    source.close()
                } catch (closeFailure: Throwable) {
                    failure.addSuppressed(closeFailure)
                }
                throw failure
            }
        }
    }
}

private const val JVM_FILE_BUFFER_BYTES: Int = 256 * 1024

/**
 * Direct-stream SHA-256 into the platform hardware hasher with a single 256 KiB
 * reusable scratch buffer — avoids kotlinx.io 8 KiB segment splitting and
 * per-chunk ByteArray allocations while preserving the exact `expectedSizeBytes + 1`
 * growth-probe cap.
 */
private fun hashFileInputStream(
    stream: FileInputStream,
    expectedSizeBytes: Long? = null
): PreparedSourceHash {
    val hasher = Sha256Hasher()
    val scratch = ByteArray(JVM_FILE_BUFFER_BYTES)
    var total = 0L
    while (true) {
        val request = if (expectedSizeBytes != null) {
            val remaining = expectedSizeBytes - total
            if (remaining == 0L) 1 else minOf(remaining, scratch.size.toLong()).toInt()
        } else {
            scratch.size
        }
        val read = stream.read(scratch, 0, request)
        if (read == -1) break
        check(read > 0) { "FileInputStream returned 0 bytes for a positive read request" }
        if (expectedSizeBytes != null && read.toLong() > expectedSizeBytes - total) {
            throw PreparedSourceChangedException("Prepared file grew before transmission")
        }
        hasher.update(scratch, 0, read)
        total += read.toLong()
    }
    if (expectedSizeBytes != null && total != expectedSizeBytes) {
        throw PreparedSourceChangedException("Prepared file shrank before transmission")
    }
    return PreparedSourceHash(total, hasher.finish())
}

/**
 * Reads directly from [FileInputStream] into caller-supplied byte arrays via [ByteArrayRawSource],
 * avoiding kotlinx.io 8 KiB segment splitting and intermediate scratch copies on the hot path.
 */
private class BufferedFileInputRawSource(
    private val stream: FileInputStream
) : ByteArrayRawSource {
    private var scratch: ByteArray? = null

    override fun readInto(destination: ByteArray, offset: Int, maxBytes: Int): Int {
        require(maxBytes >= 0 && offset >= 0 && offset <= destination.size - maxBytes) {
            "Invalid destination range"
        }
        if (maxBytes == 0) return 0
        return stream.read(destination, offset, maxBytes)
    }

    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long {
        require(byteCount >= 0L) { "byteCount ($byteCount) < 0" }
        if (byteCount == 0L) return 0L
        val buf = scratch ?: ByteArray(64 * 1024).also { scratch = it }
        val toRead = minOf(byteCount, buf.size.toLong()).toInt()
        val read = stream.read(buf, 0, toRead)
        if (read == -1) return -1L
        sink.write(buf, 0, read)
        return read.toLong()
    }

    override fun close() {
        stream.close()
    }
}
