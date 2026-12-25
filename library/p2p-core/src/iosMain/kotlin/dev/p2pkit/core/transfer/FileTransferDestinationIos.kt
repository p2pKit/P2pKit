@file:OptIn(
    kotlinx.cinterop.BetaInteropApi::class,
    kotlinx.cinterop.ExperimentalForeignApi::class
)

package dev.p2pkit.core.transfer

import dev.p2pkit.core.P2pError
import kotlinx.cinterop.ObjCObjectVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.RawSink
import platform.Foundation.NSError
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileSystemFreeSize
import platform.Foundation.NSLock
import platform.Foundation.NSNumber
import platform.Security.SecRandomCopyBytes
import platform.Security.errSecSuccess
import platform.Security.kSecRandomDefault
import platform.posix.EEXIST
import platform.posix.EINTR
import platform.posix.ENOENT
import platform.posix.O_CREAT
import platform.posix.O_EXCL
import platform.posix.O_NOFOLLOW
import platform.posix.O_RDONLY
import platform.posix.O_WRONLY
import platform.posix.S_IFDIR
import platform.posix.S_IFMT
import platform.posix.S_IRUSR
import platform.posix.S_IWUSR
import platform.posix.close
import platform.posix.errno
import platform.posix.fcntl
import platform.posix.fsync
import platform.posix.open
import platform.posix.rename
import platform.posix.stat
import platform.posix.unlink
import platform.posix.write

/**
 * Create a temporary-file, file-fsync, atomic-rename destination for [targetPath].
 *
 * Construction creates no staging file; the single staging sink is acquired only
 * by [FileTransferDestination.openSink]. The target's parent directory must
 * already exist. Staging is created atomically in the target's parent directory
 * with `O_CREAT | O_EXCL | O_NOFOLLOW` and owner-only permissions (`0600`).
 * Commit flushes the staging file with `F_FULLFSYNC` (falling back to `fsync`
 * if unsupported by the filesystem), atomically renames it into [targetPath],
 * and fsyncs the parent directory.
 *
 * The standard receive path retains 64 MiB of usable space after the advertised
 * file size fits; use the overload to choose a different headroom.
 */
public fun durableFileDestination(targetPath: String): FileTransferDestination =
    durableFileDestination(targetPath, DEFAULT_DURABLE_DESTINATION_MINIMUM_FREE_SPACE_BYTES)

/**
 * Create a durable iOS destination that retains at least [minimumFreeSpaceBytes]
 * after the offered file's declared size fits in the target volume.
 *
 * The standard receive path checks this before opening the staging sink via
 * `NSFileManager.attributesOfFileSystemForPath` (`NSFileSystemFreeSize`). It
 * is a preflight rather than a reservation: other processes can still change
 * filesystem capacity while a transfer is running.
 */
public fun durableFileDestination(
    targetPath: String,
    minimumFreeSpaceBytes: Long
): FileTransferDestination = IosDurableFileDestination(
    targetPath = targetPath,
    minimumFreeSpaceBytes = minimumFreeSpaceBytes
)

internal class IosDurableFileDestination(
    targetPath: String,
    private val minimumFreeSpaceBytes: Long = DEFAULT_DURABLE_DESTINATION_MINIMUM_FREE_SPACE_BYTES,
    private val usableSpaceProvider: (String) -> Long = ::iosUsableSpaceBytes,
    private val syncDirectoryFn: (String) -> Unit = ::syncDirectory
) : FileTransferDestination, StorageCapacityCheckingFileTransferDestination {
    private val normalizedTarget: String
    private val parentDir: String
    private val targetFileName: String
    private val lock = NSLock()
    private var stagingPath: String? = null
    private var sink: PosixFdRawSink? = null
    private var state: IosDestinationState = IosDestinationState.NEW

    init {
        require(targetPath.isNotBlank()) { "Target path must not be blank" }
        require('\u0000' !in targetPath) { "Target path must not contain NUL bytes" }
        require(minimumFreeSpaceBytes >= 0) { "minimumFreeSpaceBytes must be non-negative" }
        val trimmed = targetPath.trimEnd('/')
        val slash = trimmed.lastIndexOf('/')
        require(slash >= 0 && slash < trimmed.length - 1) {
            "Target path must include a parent directory and file name: $targetPath"
        }
        parentDir = if (slash == 0) "/" else trimmed.substring(0, slash)
        targetFileName = trimmed.substring(slash + 1)
        require(targetFileName.isNotEmpty() && targetFileName != "." && targetFileName != "..") {
            "Invalid target file name: $targetFileName"
        }
        requireDirectoryExists(parentDir)
        normalizedTarget = trimmed
    }

    override fun requireAvailableStorage(expectedSizeBytes: Long) = withLock {
        val available = usableSpaceProvider(parentDir)
        if (!hasRequiredStorageCapacity(
                availableBytes = available,
                expectedSizeBytes = expectedSizeBytes,
                minimumFreeSpaceBytes = minimumFreeSpaceBytes
            )
        ) {
            throw IOException(
                "Insufficient usable space for $expectedSizeBytes-byte transfer while retaining " +
                    "$minimumFreeSpaceBytes bytes"
            )
        }
    }

    override fun openSink(): RawSink = withLock {
        check(state == IosDestinationState.NEW) { "Destination cannot open sink in state $state" }
        try {
            val (path, fd) = createPrivateStagingFile(parentDir, targetFileName)
            val createdSink = PosixFdRawSink(fd)
            stagingPath = path
            sink = createdSink
            state = IosDestinationState.OPEN
            createdSink
        } catch (failure: Throwable) {
            state = IosDestinationState.ABORTING
            throw failure
        }
    }

    override suspend fun commit() {
        withLock {
            when (state) {
                IosDestinationState.COMMITTED -> return@withLock
                IosDestinationState.ABORTING,
                IosDestinationState.ABORTED ->
                    throw IllegalStateException("Cannot commit an aborted destination")
                IosDestinationState.NEW ->
                    throw IllegalStateException("Cannot commit destination before openSink()")
                IosDestinationState.PUBLISHED -> {
                    syncDirectoryFn(parentDir)
                    state = IosDestinationState.COMMITTED
                    return@withLock
                }
                IosDestinationState.OPEN -> Unit
            }
            val activeSink = checkNotNull(sink) { "Destination has no open staging sink" }
            val temp = checkNotNull(stagingPath) { "Destination has no staging file" }
            try {
                activeSink.syncAndClose()
            } finally {
                sink = null
            }
            if (rename(temp, normalizedTarget) != 0) {
                throw IOException("Failed to atomically publish $normalizedTarget (errno=$errno)")
            }
            stagingPath = null
            state = IosDestinationState.PUBLISHED
            syncDirectoryFn(parentDir)
            state = IosDestinationState.COMMITTED
        }
    }

    override suspend fun abort(cause: P2pError.FileTransferFailed?) {
        withLock {
            if (state == IosDestinationState.COMMITTED || state == IosDestinationState.ABORTED) return@withLock
            if (state == IosDestinationState.PUBLISHED) {
                state = IosDestinationState.ABORTED
                return@withLock
            }
            state = IosDestinationState.ABORTING
            var primaryFailure: Throwable? = null
            val activeSink = sink
            if (activeSink != null) {
                try {
                    activeSink.discardBuffer()
                    activeSink.close()
                    sink = null
                } catch (error: Throwable) {
                    primaryFailure = error
                }
            }
            val temp = stagingPath
            if (temp != null) {
                val unlinkResult = unlink(temp)
                if (unlinkResult == 0 || errno == ENOENT) {
                    stagingPath = null
                } else {
                    val unlinkError = IOException("Failed to delete staging file $temp (errno=$errno)")
                    if (primaryFailure != null) {
                        primaryFailure.addSuppressed(unlinkError)
                    } else {
                        primaryFailure = unlinkError
                    }
                }
            }
            if (primaryFailure == null && sink == null && stagingPath == null) {
                state = IosDestinationState.ABORTED
                return@withLock
            }
            primaryFailure?.let { throw it }
        }
    }

    private inline fun <T> withLock(block: () -> T): T {
        lock.lock()
        return try {
            block()
        } finally {
            lock.unlock()
        }
    }
}

private enum class IosDestinationState {
    NEW,
    OPEN,
    PUBLISHED,
    COMMITTED,
    ABORTING,
    ABORTED,
}

private const val IOS_SINK_BUFFER_BYTES: Int = 256 * 1024
private const val IOS_HEX_CHARS: String = "0123456789abcdef"
private const val DARWIN_F_FULLFSYNC: Int = 51
private const val DARWIN_EINVAL: Int = 22
private const val DARWIN_ENOTTY: Int = 25
private const val DARWIN_ENOTSUP: Int = 45
private const val DARWIN_ENOSYS: Int = 78
private const val DARWIN_EOPNOTSUPP: Int = 102
internal val UNSUPPORTED_DARWIN_ERRNOS: Set<Int> = setOf(
    DARWIN_ENOTSUP,
    DARWIN_EOPNOTSUPP,
    DARWIN_EINVAL,
    DARWIN_ENOTTY,
    DARWIN_ENOSYS,
)

/**
 * Flush [fd] to stable storage with Darwin `F_FULLFSYNC`, passing an explicit
 * `0` third vararg for ARM64 ABI safety and falling back to `fsync` only when
 * `F_FULLFSYNC` is unsupported on the underlying filesystem/simulator.
 */
internal fun darwinFullSync(fd: Int): Int {
    while (true) {
        if (fcntl(fd, DARWIN_F_FULLFSYNC, 0) == 0) return 0
        val fullSyncErr = errno
        if (fullSyncErr == EINTR) continue
        if (fullSyncErr !in UNSUPPORTED_DARWIN_ERRNOS) return fullSyncErr
        break
    }
    while (true) {
        if (fsync(fd) == 0) return 0
        val syncErr = errno
        if (syncErr == EINTR) continue
        return syncErr
    }
}

private fun requireDirectoryExists(path: String) = memScoped {
    val info = alloc<stat>()
    if (stat(path, info.ptr) != 0 || (info.st_mode.toInt() and S_IFMT) != S_IFDIR) {
        throw IllegalArgumentException("Target parent is not a directory: $path")
    }
}

private fun iosUsableSpaceBytes(path: String): Long = memScoped {
    val error = alloc<ObjCObjectVar<NSError?>>()
    error.value = null
    val attributes = NSFileManager.defaultManager.attributesOfFileSystemForPath(path, error = error.ptr)
        ?: throw IOException(
            "Failed to inspect free space for $path: " +
                (error.value?.localizedDescription ?: "unknown error")
        )
    val freeSize = attributes[NSFileSystemFreeSize] as? NSNumber
        ?: throw IOException("Filesystem attributes for $path omitted NSFileSystemFreeSize")
    val freeBytes = freeSize.unsignedLongLongValue
    if (freeBytes > Long.MAX_VALUE.toULong()) Long.MAX_VALUE else freeBytes.toLong()
}

internal fun iosTempPrefix(targetName: String): String {
    val builder = StringBuilder(minOf(targetName.length, 48))
    var i = 0
    while (i < targetName.length) {
        val ch = targetName[i]
        if (ch.isHighSurrogate() && i + 1 < targetName.length && targetName[i + 1].isLowSurrogate()) {
            if (builder.length + 2 > 48) break
            builder.append(ch)
            builder.append(targetName[i + 1])
            i += 2
            continue
        }
        if (builder.length + 1 > 48) break
        builder.append(if (ch.isLetterOrDigit() || ch == '.' || ch == '-' || ch == '_') ch else '_')
        i++
    }
    val safe = builder.toString().ifEmpty { "file" }
    return ".p2pkit-$safe."
}

private fun createPrivateStagingFile(parentDir: String, targetName: String): Pair<String, Int> {
    val prefix = iosTempPrefix(targetName)
    val entropy = ByteArray(12)
    val hex = CharArray(entropy.size * 2)
    val flags = O_WRONLY or O_CREAT or O_EXCL or O_NOFOLLOW
    val mode = S_IRUSR or S_IWUSR
    repeat(32) {
        val status = entropy.usePinned { pinned ->
            SecRandomCopyBytes(kSecRandomDefault, entropy.size.convert(), pinned.addressOf(0))
        }
        if (status != errSecSuccess) {
            throw IOException("SecRandomCopyBytes failed while creating staging file (status=$status)")
        }
        for (i in entropy.indices) {
            val v = entropy[i].toInt() and 0xFF
            hex[i * 2] = IOS_HEX_CHARS[v ushr 4]
            hex[i * 2 + 1] = IOS_HEX_CHARS[v and 0x0F]
        }
        val candidate = "$parentDir/$prefix${hex.concatToString()}.part"
        val fd = open(candidate, flags, mode)
        if (fd >= 0) {
            return candidate to fd
        }
        val code = errno
        if (code != EEXIST) {
            throw IOException("Failed to create private staging file in $parentDir (errno=$code)")
        }
    }
    throw IOException("Failed to allocate unique staging file in $parentDir after repeated collisions")
}

private fun syncDirectory(directoryPath: String) {
    var fd: Int
    while (true) {
        fd = open(directoryPath, O_RDONLY)
        if (fd >= 0) break
        val code = errno
        if (code == EINTR) continue
        throw IOException("Failed to open directory $directoryPath for fsync (errno=$code)")
    }
    try {
        val syncErr = darwinFullSync(fd)
        if (syncErr != 0) {
            throw IOException("Failed to fsync directory $directoryPath (errno=$syncErr)")
        }
    } finally {
        close(fd)
    }
}

private class PosixFdRawSink(
    private var fd: Int
) : ByteArrayRawSink {
    private val buffer = ByteArray(IOS_SINK_BUFFER_BYTES)
    private var buffered = 0

    override fun writeBytes(bytes: ByteArray, offset: Int, length: Int) {
        check(fd >= 0) { "Sink is closed" }
        require(offset >= 0 && length >= 0 && offset <= bytes.size - length) {
            "Invalid source range"
        }
        if (length == 0) return
        if (length >= buffer.size) {
            flushBuffer()
            writeFullyToFd(bytes, offset, length)
            return
        }
        if (length > buffer.size - buffered) {
            flushBuffer()
        }
        bytes.copyInto(buffer, destinationOffset = buffered, startIndex = offset, endIndex = offset + length)
        buffered += length
    }

    override fun write(source: Buffer, byteCount: Long) {
        require(byteCount >= 0L) { "byteCount ($byteCount) < 0" }
        check(fd >= 0) { "Sink is closed" }
        var remaining = byteCount
        while (remaining > 0L) {
            val space = buffer.size - buffered
            if (space == 0) {
                flushBuffer()
                continue
            }
            val chunk = minOf(remaining, space.toLong()).toInt()
            val readCount = source.readAtMostTo(buffer, buffered, buffered + chunk)
            if (readCount <= 0) {
                throw IOException("Unexpected EOF while draining source buffer")
            }
            buffered += readCount
            remaining -= readCount.toLong()
        }
    }

    override fun flush() {
        check(fd >= 0) { "Sink is closed" }
        flushBuffer()
    }

    fun discardBuffer() {
        buffered = 0
    }

    fun syncAndClose() {
        val current = fd
        check(current >= 0) { "Sink is already closed" }
        var primary: Throwable? = null
        try {
            flushBuffer()
            val syncErr = darwinFullSync(current)
            if (syncErr != 0) {
                throw IOException("Failed to fsync staging file (errno=$syncErr)")
            }
        } catch (failure: Throwable) {
            primary = failure
        } finally {
            fd = -1
            if (close(current) != 0) {
                val closeError = IOException("Failed to close staging file descriptor (errno=$errno)")
                if (primary == null) primary = closeError
                else primary.addSuppressed(closeError)
            }
        }
        primary?.let { throw it }
    }

    override fun close() {
        val current = fd
        if (current >= 0) {
            var primary: Throwable? = null
            try {
                flushBuffer()
            } catch (failure: Throwable) {
                primary = failure
            }
            fd = -1
            if (close(current) != 0) {
                val closeError = IOException("Failed to close staging file descriptor (errno=$errno)")
                if (primary == null) primary = closeError
                else primary.addSuppressed(closeError)
            }
            primary?.let { throw it }
        }
    }

    private fun flushBuffer() {
        if (buffered > 0) {
            val count = buffered
            buffered = 0
            writeFullyToFd(buffer, 0, count)
        }
    }

    private fun writeFullyToFd(bytes: ByteArray, offset: Int, length: Int) {
        bytes.usePinned { pinned ->
            var written = 0
            while (written < length) {
                val result = write(fd, pinned.addressOf(offset + written), (length - written).toULong())
                if (result > 0L) {
                    written += result.toInt()
                } else if (result < 0L) {
                    val code = errno
                    if (code == EINTR) continue
                    throw IOException("POSIX write failed (errno=$code)")
                } else {
                    throw IOException("POSIX write returned 0 bytes")
                }
            }
        }
    }
}
