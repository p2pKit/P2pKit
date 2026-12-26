@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package dev.p2pkit.core.transfer

import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.internal.P2pSessionImpl
import dev.p2pkit.core.internal.blockingIoDispatcher
import dev.p2pkit.core.internal.security.Sha256Hasher
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.RawSource
import platform.posix.EINTR
import platform.posix.ENOENT
import platform.posix.ENOTDIR
import platform.posix.O_CLOEXEC
import platform.posix.O_NONBLOCK
import platform.posix.O_RDONLY
import platform.posix.SEEK_SET
import platform.posix.S_IFMT
import platform.posix.S_IFREG
import platform.posix.close
import platform.posix.errno
import platform.posix.fstat
import platform.posix.lseek
import platform.posix.open
import platform.posix.read
import platform.posix.stat

/**
 * Send a file from the local iOS filesystem to the peer.
 *
 * Secure SDK sessions hash one opened file descriptor on an I/O dispatcher,
 * retain no descriptor while the offer is pending, and reopen [filePath] only
 * after acceptance. Before transmitting any payload, the reopened descriptor's
 * size and SHA-256 are verified against preparation (reading at most the
 * prepared length plus one byte), then that same descriptor is rewound. A path
 * substitution or edit present at reopen fails with `SOURCE_CHANGED` without
 * transmitting substituted content.
 *
 * The transfer's [P2pFileTransfer.name] is the final path component of
 * [filePath]; the prepared size is measured while hashing rather than trusted
 * from an earlier path `stat`.
 *
 * @throws IllegalArgumentException if [filePath] is blank, does not exist, or
 *   is not a regular file
 */
@Throws(Exception::class)
public suspend fun P2pSession.sendFile(filePath: String): P2pFileTransfer =
    sendFile(filePath = filePath, mimeType = null)

/**
 * Send a file from the local iOS filesystem to the peer with an optional
 * [mimeType] advertised in the offer.
 *
 * Follows the same preparation, reopen-verification, and legacy-fallback
 * contract as `sendFile(filePath)`. Passing `null` for [mimeType] omits MIME
 * type metadata from the offer; invalid MIME type strings are rejected during
 * offer validation.
 *
 * @throws IllegalArgumentException if [filePath] is blank, does not exist, or
 *   is not a regular file
 */
@Suppress("DEPRECATION")
@Throws(Exception::class)
public suspend fun P2pSession.sendFile(filePath: String, mimeType: String?): P2pFileTransfer {
    require(filePath.isNotBlank()) { "File path must not be blank" }
    require('\u0000' !in filePath) { "File path must not contain NUL bytes" }
    val fileName = filePath.substringAfterLast('/')
    require(fileName.isNotEmpty() && fileName != "." && fileName != "..") {
        "File path must name a file: $filePath"
    }
    if (this !is P2pSessionImpl || !usesAuthenticatedFileTransfer) {
        val (initialSize, source) = openLegacyIosFileSourceOffCaller(filePath)
        return try {
            sendFile(fileName, initialSize, mimeType, source)
        } catch (e: Throwable) {
            runCatching { source.close() }
            throw e
        }
    }
    val prepared = withContext(blockingIoDispatcher()) {
        statRegularFileSize(filePath)
        prepareIosFileSource(filePath)
    }
    return sendFile(name = fileName, mimeType = mimeType, source = prepared)
}

private suspend fun openLegacyIosFileSourceOffCaller(
    filePath: String
): Pair<Long, PosixFdRawSource> {
    var openedSource: PosixFdRawSource? = null
    try {
        val opened = withContext(blockingIoDispatcher()) {
            val (fd, size) = openReadOnlyRegularFileWithSize(filePath)
            val source = PosixFdRawSource(fd)
            openedSource = source
            size to source
        }
        currentCoroutineContext().ensureActive()
        openedSource = null
        return opened
    } catch (error: Throwable) {
        val sourceToClose = openedSource
        openedSource = null
        if (sourceToClose != null) {
            withContext(NonCancellable + blockingIoDispatcher()) {
                runCatching { sourceToClose.close() }
            }
        }
        throw error
    }
}

/** No descriptor is retained while an offer is pending; every open validates its own handle. */
internal fun prepareIosFileSource(filePath: String): PreparedFileSource {
    val hash = openReadOnlyRegularFile(filePath).let { fd ->
        try {
            hashPosixFd(fd)
        } finally {
            close(fd)
        }
    }
    return object : PreparedFileSource {
        override val sizeBytes: Long = hash.sizeBytes
        override val sha256: Sha256Digest = hash.digest

        override fun open(): RawSource {
            val fd = openReadOnlyRegularFile(filePath)
            val source = PosixFdRawSource(fd)
            try {
                if (hashPosixFd(fd, expectedSizeBytes = hash.sizeBytes) != hash) {
                    throw PreparedSourceChangedException("Prepared file changed before transmission")
                }
                if (lseek(fd, 0L, SEEK_SET) != 0L) {
                    throw IOException("Failed to rewind file descriptor for $filePath (errno=$errno)")
                }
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

private const val IOS_FILE_BUFFER_BYTES: Int = 256 * 1024

private fun statRegularFileSize(filePath: String): Long = memScoped {
    val info = alloc<stat>()
    if (stat(filePath, info.ptr) != 0) {
        throw IllegalArgumentException("File does not exist or cannot be stated: $filePath (errno=$errno)")
    }
    require((info.st_mode.toInt() and S_IFMT) == S_IFREG) {
        "Not a regular file: $filePath"
    }
    info.st_size
}

private fun openReadOnlyRegularFile(filePath: String): Int =
    openReadOnlyRegularFileWithSize(filePath, missingAsIllegalArgument = false).first

private fun openReadOnlyRegularFileWithSize(
    filePath: String,
    missingAsIllegalArgument: Boolean = true,
): Pair<Int, Long> {
    // O_NONBLOCK prevents blocking indefinitely if filePath was swapped for a FIFO/named pipe
    // before fstat() verifies S_IFREG. On Darwin regular files, O_NONBLOCK has no effect on reads.
    val fd = open(filePath, O_RDONLY or O_NONBLOCK or O_CLOEXEC)
    if (fd < 0) {
        val code = errno
        if (missingAsIllegalArgument && (code == ENOENT || code == ENOTDIR)) {
            throw IllegalArgumentException("File does not exist or cannot be opened: $filePath (errno=$code)")
        }
        throw IOException("Failed to open file $filePath (errno=$code)")
    }
    val size = memScoped {
        val info = alloc<stat>()
        if (fstat(fd, info.ptr) != 0) {
            val code = errno
            close(fd)
            throw IOException("Failed to stat opened file $filePath (errno=$code)")
        }
        if ((info.st_mode.toInt() and S_IFMT) != S_IFREG) {
            close(fd)
            throw IllegalArgumentException("Not a regular file: $filePath")
        }
        info.st_size
    }
    return fd to size
}

private fun hashPosixFd(
    fd: Int,
    expectedSizeBytes: Long? = null
): PreparedSourceHash {
    val hasher = Sha256Hasher()
    val scratch = ByteArray(IOS_FILE_BUFFER_BYTES)
    var total = 0L
    scratch.usePinned { pinned ->
        while (true) {
            val request = if (expectedSizeBytes != null) {
                val remaining = expectedSizeBytes - total
                if (remaining == 0L) 1 else minOf(remaining, scratch.size.toLong()).toInt()
            } else {
                scratch.size
            }
            val n = readFromFd(fd, pinned.addressOf(0), request)
            if (n == 0) break
            if (expectedSizeBytes != null && n.toLong() > expectedSizeBytes - total) {
                throw PreparedSourceChangedException("Prepared file grew before transmission")
            }
            hasher.update(scratch, 0, n)
            total += n.toLong()
        }
    }
    if (expectedSizeBytes != null && total != expectedSizeBytes) {
        throw PreparedSourceChangedException("Prepared file shrank before transmission")
    }
    return PreparedSourceHash(total, hasher.finish())
}

private fun readFromFd(
    fd: Int,
    buffer: kotlinx.cinterop.CPointer<kotlinx.cinterop.ByteVar>,
    maxBytes: Int
): Int {
    while (true) {
        val result = read(fd, buffer, maxBytes.toULong())
        if (result >= 0L) return result.toInt()
        val code = errno
        if (code == EINTR) continue
        throw IOException("POSIX read failed (errno=$code)")
    }
}

private class PosixFdRawSource(
    private var fd: Int
) : ByteArrayRawSource {
    private var scratch: ByteArray? = null

    override fun readInto(destination: ByteArray, offset: Int, maxBytes: Int): Int {
        require(maxBytes >= 0 && offset >= 0 && offset <= destination.size - maxBytes) {
            "Invalid destination range"
        }
        check(fd >= 0) { "Source is closed" }
        if (maxBytes == 0) return 0
        val readCount = destination.usePinned { pinned ->
            readFromFd(fd, pinned.addressOf(offset), maxBytes)
        }
        return if (readCount == 0) -1 else readCount
    }

    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long {
        require(byteCount >= 0L) { "byteCount ($byteCount) < 0" }
        check(fd >= 0) { "Source is closed" }
        if (byteCount == 0L) return 0L
        val buf = scratch ?: ByteArray(64 * 1024).also { scratch = it }
        val toRead = minOf(byteCount, buf.size.toLong()).toInt()
        val readCount = buf.usePinned { pinned ->
            readFromFd(fd, pinned.addressOf(0), toRead)
        }
        if (readCount == 0) return -1L
        sink.write(buf, 0, readCount)
        return readCount.toLong()
    }

    override fun close() {
        val current = fd
        if (current >= 0) {
            fd = -1
            if (close(current) != 0) {
                throw IOException("Failed to close file descriptor (errno=$errno)")
            }
        }
    }
}
