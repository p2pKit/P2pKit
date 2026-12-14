package dev.p2pkit.core.transfer

import android.content.ContentResolver
import android.content.Context
import android.content.res.AssetFileDescriptor
import android.net.Uri
import android.provider.OpenableColumns
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.internal.P2pSessionImpl
import dev.p2pkit.core.internal.blockingFileReadDispatcher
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
    val (displayName, queriedSize, mimeType, resolvedSize, source) = openUriSourceOffMain(cr, uri)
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
                val stable = resolveStableSize(uri, queriedSize, reopened.length)
                require(stable == sizeBytes) {
                    "Document size changed before transfer $uri: expected=$sizeBytes actual=$stable"
                }
                AssetFileRawSource(reopened, reopened.createInputStream().asSource())
            } catch (e: Throwable) {
                runCatching { reopened.close() }
                throw e
            }
        }
    }
    return sendFile(name = displayName, mimeType = mimeType, source = prepared)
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
        AssetFileRawSource(descriptor, descriptor.createInputStream().asSource())
    } catch (e: Throwable) {
        runCatching { descriptor.close() }
        throw e
    }
    return OpenedUriSource(displayName, queriedSize, mimeType, resolvedSize, source)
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

private class AssetFileRawSource(
    private val descriptor: AssetFileDescriptor,
    private val delegate: RawSource
) : RawSource {
    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long =
        delegate.readAtMostTo(sink, byteCount)

    override fun close() {
        try {
            delegate.close()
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
