package dev.p2pkit.core.transfer

import android.content.ContentResolver
import android.content.Context
import android.content.res.AssetFileDescriptor
import android.net.Uri
import android.provider.OpenableColumns
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.internal.P2pSessionImpl
import dev.p2pkit.core.internal.blockingFileReadDispatcher
import dev.p2pkit.core.internal.security.Sha256Hasher
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.io.Buffer
import kotlinx.io.RawSource
import kotlinx.io.asSource

/**
 * Send a file identified by a content [Uri] (typically from the Storage Access
 * Framework or a system file picker) to the peer.
 *
 * The transfer's metadata is resolved via [Context.getContentResolver]:
 *  - `name` ← [OpenableColumns.DISPLAY_NAME] (falls back to the URI's last path
 *    segment, or `"file"` if neither is available)
 *  - `sizeBytes` ← [OpenableColumns.SIZE]
 *  - `mimeType` ← [ContentResolver.getType]
 *
 * Secure SDK sessions hash the first stable descriptor on [Dispatchers.IO],
 * close it while the offer is pending, and reopen the URI only after the peer
 * accepts. The streamed bytes are hashed again; changed content or size fails
 * instead of being durably committed. Explicit legacy or third-party session
 * implementations retain the deprecated one-shot source behavior.
 *
 * If the provider cannot report an exact size, use a stable URI that can, or
 * copy the content to application-owned stable storage with bounded streaming
 * I/O off the main thread. Compute the exact size and SHA-256 of those retained
 * bytes, close preparation resources, and expose the immutable size/digest and
 * fresh byte-zero sources through [PreparedFileSource]. Send it with the common
 * `sendFile(name = ..., mimeType = ..., source = prepared)` API, available on Android.
 * Keep the backing content immutable and reopenable while the offer/transfer
 * uses it. The SDK closes returned sources; the application owns backing-file
 * cleanup after pending source operations settle. See [PreparedFileSource] for
 * prompt-return and late-cleanup requirements.
 *
 * @throws IllegalArgumentException if the URI cannot be opened or its size
 *   cannot be determined from the opened descriptor or `SIZE` metadata.
 */
@Suppress("DEPRECATION")
public suspend fun P2pSession.sendFile(context: Context, uri: Uri): P2pFileTransfer {
    val cr = context.contentResolver
    val (displayName, _, mimeType, resolvedSize, source) = openUriSourceOffMain(cr, uri)
    if (this !is P2pSessionImpl || !usesAuthenticatedFileTransfer) {
        return try {
            sendFile(displayName, resolvedSize, mimeType, source)
        } catch (e: Throwable) {
            runCatching { source.close() }
            throw e
        }
    }
    val hash = prepareOwnedUriSource(source) { hashPreparedSource(it) }
    require(hash.sizeBytes == resolvedSize) {
        "Document size changed while hashing $uri: expected=$resolvedSize actual=${hash.sizeBytes}"
    }
    val prepared = object : PreparedFileSource {
        override val sizeBytes: Long = resolvedSize
        override val sha256: Sha256Digest = hash.digest
        override fun open(): RawSource {
            val reopened = cr.openAssetFileDescriptor(uri, "r")
                ?: throw IllegalArgumentException("Cannot reopen URI for reading: $uri")
            return try {
                val reopenedLen = reopened.length
                if (reopenedLen >= 0L && reopenedLen != sizeBytes) {
                    throw PreparedSourceChangedException(
                        "Document size changed before transfer $uri: expected=$sizeBytes actual=$reopenedLen"
                    )
                }
                val stream = reopened.createInputStream()
                try {
                    verifySeekableReopenedStream(stream, reopened, sizeBytes, sha256)
                } catch (failure: Throwable) {
                    runCatching { stream.close() }
                    throw failure
                }
                AssetFileRawSource(reopened, stream)
            } catch (e: Throwable) {
                runCatching { reopened.close() }
                throw e
            }
        }
    }
    return sendFile(name = displayName, mimeType = mimeType, source = prepared)
}

/**
 * Send a file from the local Android filesystem to the peer.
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
 * Send a file from the local Android filesystem to the peer with an optional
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
        val (sizeBytes, source) = openLegacyAndroidFileSourceOffCaller(file)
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
        prepareAndroidFileSource(file)
    }
    return sendFile(name = file.name, mimeType = mimeType, source = prepared)
}

private suspend fun openLegacyAndroidFileSourceOffCaller(file: File): Pair<Long, RawSource> {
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
internal fun prepareAndroidFileSource(
    file: File,
    openStream: () -> FileInputStream = { file.inputStream() }
): PreparedFileSource {
    val hash = openStream().use { hashAndroidFileInputStream(it) }
    return object : PreparedFileSource {
        override val sizeBytes: Long = hash.sizeBytes
        override val sha256: Sha256Digest = hash.digest

        override fun open(): RawSource {
            val stream = openStream()
            val source = AndroidBufferedFileInputRawSource(stream)
            try {
                if (hashAndroidFileInputStream(stream, expectedSizeBytes = hash.sizeBytes) != hash) {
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

private const val ANDROID_FILE_BUFFER_BYTES: Int = 256 * 1024

private fun hashAndroidFileInputStream(
    stream: FileInputStream,
    expectedSizeBytes: Long? = null
): PreparedSourceHash {
    val hasher = Sha256Hasher()
    val scratch = ByteArray(ANDROID_FILE_BUFFER_BYTES)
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

private class AndroidBufferedFileInputRawSource(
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

private data class OpenedUriSource(
    val displayName: String,
    val queriedSize: Long?,
    val mimeType: String?,
    val resolvedSize: Long,
    val source: RawSource
)

private suspend fun openUriSourceOffMain(cr: ContentResolver, uri: Uri): OpenedUriSource {
    var openedResult: OpenedUriSource? = null
    var openFailure: Throwable? = null
    try {
        withContext(blockingFileReadDispatcher() + NonCancellable) {
            try {
                openedResult = openUriSourceBlocking(cr, uri)
            } catch (e: Throwable) {
                openFailure = e
            }
        }
    } catch (cancelled: CancellationException) {
        openedResult?.let { runCatching { it.source.close() } }
        throw cancelled
    }
    openFailure?.let { throw it }
    val opened = checkNotNull(openedResult)
    try {
        currentCoroutineContext().ensureActive()
    } catch (cancelled: CancellationException) {
        runCatching { opened.source.close() }
        throw cancelled
    }
    return opened
}

private fun openUriSourceBlocking(cr: ContentResolver, uri: Uri): OpenedUriSource {
    val descriptor = cr.openAssetFileDescriptor(uri, "r")
        ?: throw IllegalArgumentException("Cannot open URI for reading: $uri")
    val (displayName, queriedSize, mimeType) = try {
        queryUriMetadata(cr, uri)
    } catch (e: Throwable) {
        runCatching { descriptor.close() }
        throw e
    }
    val resolvedSize = try {
        resolveStableSize(uri, queriedSize, descriptor.length)
    } catch (e: Throwable) {
        runCatching { descriptor.close() }
        throw e
    }
    val source = try {
        AssetFileRawSource(descriptor, descriptor.createInputStream())
    } catch (e: Throwable) {
        runCatching { descriptor.close() }
        throw e
    }
    return OpenedUriSource(displayName, queriedSize, mimeType, resolvedSize, source)
}

private fun verifySeekableReopenedStream(
    stream: InputStream,
    reopened: AssetFileDescriptor,
    expectedSizeBytes: Long,
    expectedDigest: Sha256Digest
) {
    if (stream !is FileInputStream || reopened.startOffset != 0L) return
    val channel = stream.channel
    val canSeek = try {
        channel.position(0L)
        true
    } catch (_: Exception) {
        false
    }
    if (!canSeek) return
    val hasher = Sha256Hasher()
    val scratch = ByteArray(256 * 1024)
    var total = 0L
    while (true) {
        val remaining = expectedSizeBytes - total
        val request = if (remaining == 0L) 1 else minOf(remaining, scratch.size.toLong()).toInt()
        val readCount = stream.read(scratch, 0, request)
        if (readCount <= 0) break
        if (readCount.toLong() > remaining) {
            throw PreparedSourceChangedException("Prepared Android URI grew before transmission")
        }
        hasher.update(scratch, 0, readCount)
        total += readCount.toLong()
    }
    if (total != expectedSizeBytes) {
        throw PreparedSourceChangedException("Prepared Android URI shrank before transmission")
    }
    if (hasher.finish() != expectedDigest) {
        throw PreparedSourceChangedException("Prepared Android URI content changed before transmission")
    }
    channel.position(0L)
}

internal fun resolveStableSize(uri: Uri, queriedSize: Long?, descriptorSize: Long): Long {
    require(queriedSize == null || queriedSize >= 0L) {
        "ContentResolver returned a negative SIZE for $uri: $queriedSize"
    }
    val openedSize = descriptorSize.takeIf { it >= 0L }
    if (queriedSize != null && openedSize != null && queriedSize != openedSize) {
        throw IllegalArgumentException(
            "Document size changed while opening $uri: metadata=$queriedSize descriptor=$openedSize"
        )
    }
    return openedSize ?: queriedSize ?: throw IllegalArgumentException(
        "Cannot determine size for $uri from either the opened descriptor or SIZE metadata. " +
            "Save the document to a temporary File first."
    )
}

internal class AssetFileRawSource(
    private val descriptor: AssetFileDescriptor,
    private val inputStream: InputStream
) : ByteArrayRawSource {
    private var scratch: ByteArray? = null

    override fun readInto(destination: ByteArray, offset: Int, maxBytes: Int): Int {
        require(maxBytes >= 0 && offset >= 0 && offset <= destination.size - maxBytes) {
            "Invalid destination range"
        }
        if (maxBytes == 0) return 0
        return inputStream.read(destination, offset, maxBytes)
    }

    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long {
        require(byteCount >= 0L) { "byteCount ($byteCount) < 0" }
        if (byteCount == 0L) return 0L
        val buf = scratch ?: ByteArray(64 * 1024).also { scratch = it }
        val toRead = minOf(byteCount, buf.size.toLong()).toInt()
        val readCount = inputStream.read(buf, 0, toRead)
        if (readCount <= 0) return -1L
        sink.write(buf, 0, readCount)
        return readCount.toLong()
    }

    override fun close() {
        try {
            inputStream.close()
        } finally {
            descriptor.close()
        }
    }
}

private data class UriMetadata(val displayName: String, val sizeBytes: Long?, val mimeType: String?)

private fun queryUriMetadata(cr: ContentResolver, uri: Uri): UriMetadata {
    val fallbackName = uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() } ?: "file"
    val mimeType: String? = cr.getType(uri)
    var displayName = fallbackName
    var sizeBytes: Long? = null
    cr.query(
        uri,
        arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
        null,
        null,
        null
    )?.use { cursor ->
        if (cursor.moveToFirst()) {
            val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                cursor.getString(nameIdx)?.let { if (it.isNotBlank()) displayName = it }
            }
            val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
            if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                sizeBytes = cursor.getLong(sizeIdx)
            }
        }
    }
    return UriMetadata(displayName, sizeBytes, mimeType)
}
