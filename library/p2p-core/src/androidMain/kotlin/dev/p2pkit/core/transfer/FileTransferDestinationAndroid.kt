package dev.p2pkit.core.transfer

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import dev.p2pkit.core.P2pError
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException
import java.security.SecureRandom
import kotlinx.io.Buffer
import kotlinx.io.RawSink

/**
 * Create a checked sibling-temp, file-fsync, atomic-rename, directory-fsync
 * destination for [target].
 *
 * Construction creates no staging file; the single staging sink is acquired
 * only by [FileTransferDestination.openSink]. The target's parent directory
 * must already exist. Commit fails rather than silently weakening durability if Android cannot atomically replace the
 * target or cannot fsync its parent directory. The standard receive path also
 * retains 64 MiB of usable space after the advertised file size fits; use the
 * overload to choose a different headroom.
 *
 * Staging is a randomly named `.p2pkit-*.part` sibling of [target], on the same
 * filesystem for atomic publication. Before opening it for payload writes,
 * Android must accept owner-only read/write permissions (`0600`) or opening
 * fails. Choose a trusted, application-controlled directory whose filesystem
 * enforces those permissions, such as internal app storage. Neither owner-only
 * permissions nor a hidden name prevents same-user tools, indexers, backup
 * agents, or cloud-sync clients from reading unverified partial content. Do
 * not use a watched/synced directory when that exposure is unwanted. A process
 * crash after opening can leave staging content for the application to
 * reconcile; the SDK does not sweep files based only on their names.
 */
public fun durableFileDestination(target: File): FileTransferDestination =
    durableFileDestination(target, DEFAULT_DURABLE_DESTINATION_MINIMUM_FREE_SPACE_BYTES)

/**
 * Create a durable destination that retains at least [minimumFreeSpaceBytes]
 * after the offered file's declared size fits in the target volume.
 *
 * The standard receive path checks this before opening the staging sink. It
 * is a preflight rather than a reservation: other processes can still change
 * filesystem capacity while a transfer is running. The sibling-staging and
 * directory-access constraints of [durableFileDestination] also apply.
 */
public fun durableFileDestination(
    target: File,
    minimumFreeSpaceBytes: Long
): FileTransferDestination = AndroidDurableFileDestination(
    target,
    minimumFreeSpaceBytes = minimumFreeSpaceBytes
)

/**
 * Stage in an exclusively application-owned, existing non-symlink directory.
 * Its filesystem device must match the target's; atomic rename never falls back
 * to a copy. Commit fsyncs both affected directories. The application must keep
 * exclusive ownership until commit/abort finishes, including across processes.
 */
public fun durableFileDestination(
    target: File,
    stagingDirectory: File,
    minimumFreeSpaceBytes: Long
): FileTransferDestination = AndroidDurableFileDestination(
    target,
    minimumFreeSpaceBytes = minimumFreeSpaceBytes,
    stagingDirectory = stagingDirectory
)

internal class AndroidDurableFileDestination(
    target: File,
    private val closeSink: (RawSink) -> Unit = { it.close() },
    private val deleteTemp: (File) -> Boolean = { it.delete() },
    private val usableSpace: (File) -> Long = { it.usableSpace },
    private val minimumFreeSpaceBytes: Long = DEFAULT_DURABLE_DESTINATION_MINIMUM_FREE_SPACE_BYTES,
    private val openStream: (File) -> FileOutputStream = DEFAULT_ANDROID_OPEN_STREAM,
    private val chmod: (String, Int) -> Unit = DEFAULT_ANDROID_CHMOD,
    private val rename: (String, String) -> Unit = { oldPath, newPath ->
        rethrowErrnoAsIo { Os.rename(oldPath, newPath) }
    },
    private val openDirectory: (String) -> FileDescriptor = { path ->
        rethrowErrnoAsIo { Os.open(path, OsConstants.O_RDONLY, 0) }
    },
    private val fsyncDirectory: (FileDescriptor) -> Unit = { fd ->
        rethrowErrnoAsIo { Os.fsync(fd) }
    },
    private val closeDirectory: (FileDescriptor) -> Unit = { fd ->
        rethrowErrnoAsIo { Os.close(fd) }
    },
    stagingDirectory: File? = null,
    private val sameFileSystem: (File, File) -> Boolean = { first, second ->
        rethrowErrnoAsIo { Os.stat(first.absolutePath).st_dev == Os.stat(second.absolutePath).st_dev }
    },
    private val isUnlinkedDirectory: (File) -> Boolean = ::isAndroidUnlinkedDirectory,
    private val createStagingAtomically: ((File, String) -> Pair<File, FileOutputStream>)? = null
) : FileTransferDestination, StorageCapacityCheckingFileTransferDestination {
    private val target = target.absoluteFile
    private val parent = checkNotNull(this.target.parentFile) { "Target must have a parent directory" }
        .also { require(it.isDirectory) { "Target parent is not a directory: ${it.absolutePath}" } }
    private val stagingParent = stagingDirectory?.absoluteFile?.also {
        require(it.isDirectory && it.canonicalFile == it) { "Staging must be a non-symlink directory" }
        requireAndroidUnlinkedDirectoryPath(it, isUnlinkedDirectory)
        require(sameFileSystem(parent, it)) { "Staging and target must use the same filesystem" }
    } ?: parent

    init {
        require(minimumFreeSpaceBytes >= 0) { "minimumFreeSpaceBytes must be non-negative" }
    }

    private var temp: File? = null
    private var stream: FileOutputStream? = null
    private var sink: RawSink? = null
    private var state = DestinationState.NEW

    override fun requireAvailableStorage(expectedSizeBytes: Long) = synchronized(this) {
        if (!hasRequiredStorageCapacity(
                availableBytes = usableSpace(parent),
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

    override fun openSink(): RawSink = synchronized(this) {
        check(state == DestinationState.NEW) { "Destination was already opened or terminal" }
        try {
            val atomicCreator: ((File, String) -> Pair<File, FileOutputStream>)? = createStagingAtomically ?: if (
                chmod === DEFAULT_ANDROID_CHMOD && openStream === DEFAULT_ANDROID_OPEN_STREAM
            ) {
                { parentDir, name -> createAndOpenAndroidStagingFile(parentDir, name) }
            } else {
                null
            }
            val opened = if (atomicCreator != null) {
                val (staging, fileStream) = atomicCreator(stagingParent, target.name)
                temp = staging
                fileStream
            } else {
                val staging = File.createTempFile(tempPrefix(target.name), ".part", stagingParent)
                temp = staging
                chmod(staging.absolutePath, STAGING_FILE_MODE)
                openStream(staging)
            }
            stream = opened
            AndroidBufferedFileOutputRawSink(opened).also {
                sink = it
                state = DestinationState.OPEN
            }
        } catch (failure: Throwable) {
            // A failed one-shot open still owns any staging file/stream it acquired.
            // The caller or the dispatcher's acceptance cleanup must abort it.
            state = DestinationState.ABORTING
            throw failure
        }
    }

    override suspend fun commit() {
        synchronized(this) {
            when (state) {
                DestinationState.COMMITTED -> return
                DestinationState.ABORTING,
                DestinationState.ABORTED -> error("Destination is already aborted")
                DestinationState.NEW -> error("Destination was not opened")
                DestinationState.PUBLISHED -> {
                    syncParentDirectory()
                    state = DestinationState.COMMITTED
                    return
                }
                DestinationState.OPEN -> Unit
            }
            val temp = checkNotNull(temp) { "Destination has no staging file" }
            val opened = checkNotNull(stream) { "Destination was not opened" }
            sink?.flush()
            opened.fd.sync()
            sink?.close()
            sink = null
            stream = null
            rename(temp.absolutePath, target.absolutePath)
            state = DestinationState.PUBLISHED
            syncParentDirectory()
            state = DestinationState.COMMITTED
        }
    }

    override suspend fun abort(cause: P2pError.FileTransferFailed?) {
        synchronized(this) {
            if (state == DestinationState.COMMITTED || state == DestinationState.ABORTED) return
            if (state == DestinationState.PUBLISHED) {
                state = DestinationState.ABORTED
                return
            }
            state = DestinationState.ABORTING

            val failures = mutableListOf<AbortFailure>()
            val openedSink = sink
            if (openedSink != null || stream != null) {
                try {
                    (openedSink as? AndroidBufferedFileOutputRawSink)?.discardBuffer()
                    if (openedSink != null) closeSink(openedSink) else stream?.close()
                    sink = null
                    stream = null
                } catch (failure: Throwable) {
                    failures += AbortFailure("staging sink close", failure)
                }
            }
            val temp = temp
            if (temp != null && temp.exists()) {
                try {
                    deleteTemp(temp)
                    if (temp.exists()) {
                        failures += AbortFailure(
                            "staging file deletion",
                            IOException("Staging file still exists after deletion")
                        )
                    }
                } catch (failure: Throwable) {
                    failures += AbortFailure("staging file deletion", failure)
                }
            }

            if (sink == null && stream == null && temp?.exists() != true && failures.isEmpty()) {
                this.temp = null
                state = DestinationState.ABORTED
                return
            }
            throw abortFailure(failures)
        }
    }

    private fun syncParentDirectory() {
        syncDirectory(parent)
        if (stagingParent.canonicalFile != parent.canonicalFile) syncDirectory(stagingParent)
    }

    private fun syncDirectory(directory: File) {
        val descriptor = openDirectory(directory.absolutePath)
        var primary: Throwable? = null
        try {
            fsyncDirectory(descriptor)
        } catch (failure: Throwable) {
            primary = failure
            throw failure
        } finally {
            try {
                closeDirectory(descriptor)
            } catch (closeFailure: Throwable) {
                val failure = primary
                if (failure == null) throw closeFailure
                if (closeFailure !== failure) failure.addSuppressed(closeFailure)
            }
        }
    }
}

private enum class DestinationState {
    NEW,
    OPEN,
    PUBLISHED,
    COMMITTED,
    ABORTING,
    ABORTED
}

/**
 * Limit the target-derived staging prefix to 48 UTF-16 units, leaving room for
 * the 8-character marker, separator, platform-generated infix and `.part`.
 * This is not a universal 255-byte filesystem guarantee: encoding/component
 * rules differ, and it does not validate or shorten the final target name.
 */
private const val MAX_TEMP_PREFIX_NAME_CHARS: Int = 48

internal fun tempPrefix(targetName: String): String {
    var end = minOf(targetName.length, MAX_TEMP_PREFIX_NAME_CHARS)
    if (end > 0 && targetName[end - 1].isHighSurrogate()) {
        end -= 1
    }
    return ".p2pkit-${targetName.substring(0, end)}."
}

private const val STAGING_FILE_MODE: Int = 0x180 // 0600: owner read/write only.
private const val MAX_STAGING_OPEN_ATTEMPTS: Int = 16
private val ANDROID_STAGING_RANDOM: SecureRandom = SecureRandom()
private val DEFAULT_ANDROID_OPEN_STREAM: (File) -> FileOutputStream = { FileOutputStream(it, false) }
private val DEFAULT_ANDROID_CHMOD: (String, Int) -> Unit = { path, mode ->
    rethrowErrnoAsIo { Os.chmod(path, mode) }
}

private inline fun <T> rethrowErrnoAsIo(block: () -> T): T = try {
    block()
} catch (error: ErrnoException) {
    throw error.rethrowAsIOException()
}

private fun isAndroidUnlinkedDirectory(component: File): Boolean = rethrowErrnoAsIo {
    val stat = Os.lstat(component.path)
    OsConstants.S_ISDIR(stat.st_mode) && !OsConstants.S_ISLNK(stat.st_mode)
}

internal fun requireAndroidUnlinkedDirectoryPath(
    directory: File,
    isUnlinkedDirectory: (File) -> Boolean
) {
    var component: File? = directory
    while (component != null) {
        require(isUnlinkedDirectory(component)) { "Staging must be a non-symlink directory" }
        component = component.parentFile
    }
}

internal fun createAndOpenAndroidStagingFile(
    stagingParent: File,
    targetName: String,
    openExclusive: (String, Int) -> FileDescriptor = { path, mode ->
        rethrowErrnoAsIo {
            Os.open(
                path,
                OsConstants.O_WRONLY or OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_NOFOLLOW,
                mode
            )
        }
    },
    closeDescriptor: (FileDescriptor) -> Unit = { fd -> rethrowErrnoAsIo { Os.close(fd) } },
    wrapDescriptor: (FileDescriptor) -> FileOutputStream = { FileOutputStream(it) },
    nextRandomToken: () -> String = ::randomStagingHexToken,
    isAlreadyExists: (Throwable) -> Boolean = { error ->
        val errno = (error as? ErrnoException) ?: (error.cause as? ErrnoException)
        errno?.errno == OsConstants.EEXIST
    }
): Pair<File, FileOutputStream> {
    val prefix = tempPrefix(targetName)
    repeat(MAX_STAGING_OPEN_ATTEMPTS) {
        val candidate = File(stagingParent, "$prefix${nextRandomToken()}.part")
        val fd = try {
            openExclusive(candidate.absolutePath, STAGING_FILE_MODE)
        } catch (error: Throwable) {
            if (isAlreadyExists(error)) return@repeat
            throw error
        }
        val opened = try {
            wrapDescriptor(fd)
        } catch (failure: Throwable) {
            runCatching { closeDescriptor(fd) }.exceptionOrNull()?.let { closeFailure ->
                if (closeFailure !== failure) failure.addSuppressed(closeFailure)
            }
            runCatching { candidate.delete() }
            throw failure
        }
        return candidate to opened
    }
    throw IOException("Failed to create unique staging file in ${stagingParent.absolutePath}")
}

private fun randomStagingHexToken(): String {
    val bytes = ByteArray(16)
    ANDROID_STAGING_RANDOM.nextBytes(bytes)
    val chars = CharArray(bytes.size * 2)
    val hex = "0123456789abcdef"
    for (index in bytes.indices) {
        val value = bytes[index].toInt() and 0xFF
        chars[index * 2] = hex[value ushr 4]
        chars[index * 2 + 1] = hex[value and 0x0F]
    }
    return chars.concatToString()
}

private data class AbortFailure(val resource: String, val cause: Throwable)

private const val ANDROID_SINK_BUFFER_BYTES: Int = 256 * 1024

/**
 * 256 KiB buffered [FileOutputStream] sink with [ByteArrayRawSink] fast path.
 * Flushes completely before `opened.fd.sync()` in [AndroidDurableFileDestination.commit].
 */
private class AndroidBufferedFileOutputRawSink(
    private val stream: FileOutputStream,
    bufferSize: Int = ANDROID_SINK_BUFFER_BYTES,
) : ByteArrayRawSink {
    private val buffer = ByteArray(bufferSize)
    private var buffered = 0
    private var closed = false

    override fun writeBytes(bytes: ByteArray, offset: Int, length: Int) {
        check(!closed) { "Sink is closed" }
        require(offset >= 0 && length >= 0 && offset <= bytes.size - length) {
            "Invalid source range"
        }
        if (length == 0) return
        if (length >= buffer.size) {
            flushBuffer()
            stream.write(bytes, offset, length)
            return
        }
        if (length > buffer.size - buffered) {
            flushBuffer()
        }
        bytes.copyInto(buffer, destinationOffset = buffered, startIndex = offset, endIndex = offset + length)
        buffered += length
    }

    override fun write(source: Buffer, byteCount: Long) {
        check(!closed) { "Sink is closed" }
        require(byteCount >= 0L) { "byteCount ($byteCount) < 0" }
        var remaining = byteCount
        while (remaining > 0L) {
            val space = buffer.size - buffered
            if (space == 0) {
                flushBuffer()
                continue
            }
            val toRead = minOf(remaining, space.toLong()).toInt()
            val read = source.readAtMostTo(buffer, buffered, buffered + toRead)
            if (read <= 0) throw IOException("Unexpected EOF while draining source buffer")
            buffered += read
            remaining -= read.toLong()
        }
    }

    override fun flush() {
        check(!closed) { "Sink is closed" }
        flushBuffer()
        stream.flush()
    }

    fun discardBuffer() {
        buffered = 0
    }

    override fun close() {
        if (closed) return
        closed = true
        var primary: Throwable? = null
        try {
            flushBuffer()
        } catch (failure: Throwable) {
            primary = failure
        }
        try {
            stream.close()
        } catch (closeFailure: Throwable) {
            if (primary == null) primary = closeFailure
            else if (closeFailure !== primary) primary.addSuppressed(closeFailure)
        }
        primary?.let { throw it }
    }

    private fun flushBuffer() {
        if (buffered > 0) {
            val count = buffered
            buffered = 0
            stream.write(buffer, 0, count)
        }
    }
}

private fun abortFailure(failures: List<AbortFailure>): IOException {
    val effective = failures.ifEmpty {
        listOf(AbortFailure("staging cleanup", IOException("Staging cleanup did not complete")))
    }
    return IOException(
        "Durable destination abort failed for " +
            effective.joinToString { it.resource },
        effective.first().cause
    ).also { aggregate ->
        effective.drop(1).forEach { aggregate.addSuppressed(it.cause) }
    }
}
