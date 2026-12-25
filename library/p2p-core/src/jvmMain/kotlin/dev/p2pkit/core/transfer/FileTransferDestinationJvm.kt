package dev.p2pkit.core.transfer

import dev.p2pkit.core.P2pError
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.Channels
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.OpenOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileAttribute
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import kotlinx.io.Buffer
import kotlinx.io.RawSink

/**
 * Create a temporary-file, file-fsync, atomic-rename destination for [target].
 *
 * Construction creates no staging file; the single staging sink is acquired
 * only by [FileTransferDestination.openSink]. The target's parent directory
 * must already exist. On POSIX filesystems, commit also fsyncs that directory and fails if the durability barrier is
 * unavailable. The public JDK cannot open Windows directory handles with the
 * flags needed by `FlushFileBuffers`, so Windows commit guarantees synced file
 * content and atomic publication but cannot guarantee that the directory entry
 * survives sudden power loss. The standard receive path also retains 64 MiB
 * of usable space after the advertised file size fits; use the overload to
 * choose a different headroom.
 *
 * Staging is a randomly named `.p2pkit-*.part` sibling of [target], on the same
 * filesystem for atomic publication. POSIX staging is created with owner-only
 * read/write permissions (`0600`); other filesystems use the JDK's default
 * temporary-file permissions and the parent directory's access policy. Choose
 * a trusted, application-controlled directory with appropriate access controls.
 * Neither owner-only permissions nor a hidden name prevents same-user tools,
 * indexers, backup agents, or cloud-sync clients from reading unverified partial
 * content. Do not use a watched/synced directory when that exposure is unwanted.
 * A process crash after opening can leave staging content for the application
 * to reconcile; the SDK does not sweep files based only on their names.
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
): FileTransferDestination = JvmDurableFileDestination(target, minimumFreeSpaceBytes = minimumFreeSpaceBytes)

/**
 * Stage in an exclusively application-owned directory on the target's filesystem.
 * The directory must already exist and its path must not contain symbolic links.
 * The application must keep it exclusively owned until commit/abort finishes; a
 * filename alone never proves that another process's staging can be reclaimed.
 * Atomic publication has no copy fallback. On POSIX both affected directories
 * are synced before commit returns; Windows retains the documented directory-sync limitation.
 */
public fun durableFileDestination(
    target: File,
    stagingDirectory: File,
    minimumFreeSpaceBytes: Long
): FileTransferDestination = JvmDurableFileDestination(
    target,
    minimumFreeSpaceBytes = minimumFreeSpaceBytes,
    stagingDirectory = stagingDirectory
)

internal class JvmDurableFileDestination(
    target: File,
    private val closeSink: (RawSink) -> Unit = { it.close() },
    private val deleteTemp: (File) -> Boolean = { it.delete() },
    private val operatingSystemName: String = System.getProperty("os.name").orEmpty(),
    private val syncDirectory: (File) -> Unit = ::forceDirectory,
    private val usableSpace: (File) -> Long = { it.usableSpace },
    private val minimumFreeSpaceBytes: Long = DEFAULT_DURABLE_DESTINATION_MINIMUM_FREE_SPACE_BYTES,
    private val openStream: (File) -> FileOutputStream = DEFAULT_JVM_OPEN_STREAM,
    stagingDirectory: File? = null
) : FileTransferDestination, StorageCapacityCheckingFileTransferDestination {
    private val target = target.absoluteFile
    private val parent = checkNotNull(this.target.parentFile) { "Target must have a parent directory" }
        .also { require(it.isDirectory) { "Target parent is not a directory: ${it.absolutePath}" } }
    private val stagingParent = stagingDirectory?.absoluteFile?.also {
        require(it.isDirectory && it.canonicalFile == it) { "Staging must be a non-symlink directory" }
        requireUnlinkedDirectoryPath(it)
        require(Files.getFileStore(it.toPath()) == Files.getFileStore(parent.toPath())) {
            "Staging and target must use the same filesystem"
        }
    } ?: parent

    init {
        require(minimumFreeSpaceBytes >= 0) { "minimumFreeSpaceBytes must be non-negative" }
    }

    private var temp: File? = null
    private var stream: FileOutputStream? = null
    private var channel: FileChannel? = null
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
            if (openStream === DEFAULT_JVM_OPEN_STREAM) {
                val (staging, openedChannel) = createAndOpenStagingChannel(stagingParent, target.name)
                temp = staging
                channel = openedChannel
                BufferedChannelOutputRawSink(openedChannel).also {
                    sink = it
                    state = DestinationState.OPEN
                }
            } else {
                val staging = createStagingFile(stagingParent, target.name)
                temp = staging
                val opened = openStream(staging)
                stream = opened
                BufferedFileOutputRawSink(opened).also {
                    sink = it
                    state = DestinationState.OPEN
                }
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
            val openedChannel = channel
            val openedStream = stream
            check(openedChannel != null || openedStream != null) { "Destination was not opened" }
            sink?.flush()
            if (openedChannel != null) {
                openedChannel.force(true)
            } else {
                checkNotNull(openedStream).fd.sync()
            }
            sink?.close()
            sink = null
            stream = null
            channel = null
            java.nio.file.Files.move(
                temp.toPath(),
                target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            )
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
            if (openedSink != null || stream != null || channel != null) {
                try {
                    (openedSink as? BufferedFileOutputRawSink)?.discardBuffer()
                    (openedSink as? BufferedChannelOutputRawSink)?.discardBuffer()
                    when {
                        openedSink != null -> closeSink(openedSink)
                        channel != null -> channel?.close()
                        else -> stream?.close()
                    }
                    sink = null
                    stream = null
                    channel = null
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

            if (sink == null && stream == null && channel == null && temp?.exists() != true && failures.isEmpty()) {
                this.temp = null
                state = DestinationState.ABORTED
                return
            }
            throw abortFailure(failures)
        }
    }

    private fun syncParentDirectory() {
        if (isWindows(operatingSystemName)) return
        syncDirectory(parent)
        if (stagingParent.canonicalFile != parent.canonicalFile) syncDirectory(stagingParent)
    }
}

private fun requireUnlinkedDirectoryPath(directory: File) {
    // File canonicalization is not a link test on every platform (notably Windows).
    // Inspect every component without following the final entry. Do not normalize:
    // a link followed by `..` still traverses that link while opening a file.
    var component = directory.toPath()
    while (true) {
        val attributes = Files.readAttributes(component, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        require(attributes.isDirectory && !attributes.isSymbolicLink && !attributes.isOther) {
            "Staging must be a non-symlink directory"
        }
        component = component.parent ?: break
    }
}

private val DEFAULT_JVM_OPEN_STREAM: (File) -> FileOutputStream = { FileOutputStream(it, false) }
private val JVM_STAGING_RANDOM: SecureRandom = SecureRandom()
private const val JVM_HEX_CHARS: String = "0123456789abcdef"

private fun createAndOpenStagingChannel(directory: File, targetName: String): Pair<File, FileChannel> {
    val parent = directory.toPath()
    val prefix = tempPrefix(targetName)
    val supportsPosix = Files.getFileStore(parent).supportsFileAttributeView(PosixFileAttributeView::class.java)
    val options: Set<OpenOption> = if (supportsPosix) {
        setOf(
            StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE,
            LinkOption.NOFOLLOW_LINKS,
        )
    } else {
        setOf(
            StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE,
        )
    }
    val attrs: Array<FileAttribute<*>> = if (supportsPosix) {
        arrayOf(PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
    } else {
        emptyArray()
    }
    val entropy = ByteArray(16)
    val hex = CharArray(32)
    repeat(32) {
        JVM_STAGING_RANDOM.nextBytes(entropy)
        for (i in entropy.indices) {
            val v = entropy[i].toInt() and 0xFF
            hex[i * 2] = JVM_HEX_CHARS[v ushr 4]
            hex[i * 2 + 1] = JVM_HEX_CHARS[v and 0x0F]
        }
        val candidate = parent.resolve("$prefix${hex.concatToString()}.part")
        try {
            val ch = FileChannel.open(candidate, options, *attrs)
            return candidate.toFile() to ch
        } catch (_: FileAlreadyExistsException) {
            // Retry with fresh 128-bit random token.
        }
    }
    throw IOException("Failed to create unique staging file in ${directory.absolutePath}")
}

private fun createStagingFile(directory: File, targetName: String): File {
    val parent = directory.toPath()
    if (Files.getFileStore(parent).supportsFileAttributeView(PosixFileAttributeView::class.java)) {
        return Files.createTempFile(
            parent,
            tempPrefix(targetName),
            ".part",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        ).toFile()
    }
    // An explicitly non-POSIX filesystem uses its own temporary-file/ACL policy.
    // Do not fall back after a failed POSIX creation or permission check.
    return Files.createTempFile(parent, tempPrefix(targetName), ".part").toFile()
}

private fun forceDirectory(directory: File) {
    FileChannel.open(directory.toPath(), StandardOpenOption.READ).use { it.force(true) }
}

private fun isWindows(operatingSystemName: String): Boolean =
    operatingSystemName.startsWith("Windows", ignoreCase = true)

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
    val truncated = targetName.substring(0, end)
    // Sanitize path separators, NTFS ADS colon, and Windows invalid filename characters
    // after surrogate-boundary truncation so staging temp files never fail or target ADS.
    val sanitized = buildString(truncated.length) {
        for (ch in truncated) {
            append(
                when (ch) {
                    '/', '\\', ':', '*', '?', '"', '<', '>', '|' -> '_'
                    else -> if (ch.code < 0x20 || ch.code == 0x7F) '_' else ch
                }
            )
        }
    }
    return ".p2pkit-$sanitized."
}

private class BufferedChannelOutputRawSink(
    private val channel: FileChannel,
    bufferSize: Int = JVM_SINK_BUFFER_BYTES,
) : ByteArrayRawSink {
    private val out = Channels.newOutputStream(channel)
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
            out.write(bytes, offset, length)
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
            channel.close()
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
            out.write(buffer, 0, count)
        }
    }
}

private data class AbortFailure(val resource: String, val cause: Throwable)

private const val JVM_SINK_BUFFER_BYTES: Int = 256 * 1024

/**
 * 256 KiB buffered [FileOutputStream] sink with [ByteArrayRawSink] fast path.
 * Cuts `write()` syscalls by 32x compared to `kotlinx.io`'s 8 KiB `OutputStream.asSink()`
 * while preserving exact flush-before-fsync durability in [JvmDurableFileDestination.commit].
 */
private class BufferedFileOutputRawSink(
    private val stream: FileOutputStream,
    bufferSize: Int = JVM_SINK_BUFFER_BYTES,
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
