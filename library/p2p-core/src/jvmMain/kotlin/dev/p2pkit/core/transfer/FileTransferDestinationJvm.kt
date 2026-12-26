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
import java.nio.file.NoSuchFileException
import java.nio.file.OpenOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileAttribute
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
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
    stagingDirectory: File? = null,
    private val pathProbe: JvmStagingPathProbe = RealJvmStagingPathProbe
) : FileTransferDestination, StorageCapacityCheckingFileTransferDestination {
    private val target = target.absoluteFile
    private val parent = checkNotNull(this.target.parentFile) { "Target must have a parent directory" }
        .also {
            require(it.isDirectory) { "Target parent is not a directory: ${it.absolutePath}" }
            rejectUnsafeExistingTarget(this.target, pathProbe)
        }
    private val stagingParent = stagingDirectory?.let {
        resolveJvmStagingDirectory(
            stagingDirectory = it,
            parent = parent,
            operatingSystemName = operatingSystemName,
            probe = pathProbe
        )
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
        if (pathProbe.canonicalFile(stagingParent) != pathProbe.canonicalFile(parent)) {
            syncDirectory(stagingParent)
        }
    }
}

internal data class JvmPathAttributes(
    val isDirectory: Boolean,
    val isSymbolicLink: Boolean,
    val isOther: Boolean,
)

internal interface JvmStagingPathProbe {
    fun readAttributesOrNull(path: Path): JvmPathAttributes?
    fun unixUidOrNull(path: Path): Int?
    fun readSymbolicLinkTargetOrNull(path: Path): String?
    fun fileStoreIdentity(path: Path): Any
    fun toRealPath(path: Path, followLinks: Boolean): Path
    fun canonicalFile(file: File): File
    fun isPosixRoot(root: Path): Boolean = root.toString() == "/"
}

internal object RealJvmStagingPathProbe : JvmStagingPathProbe {
    override fun readAttributesOrNull(path: Path): JvmPathAttributes? = try {
        val attributes = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        JvmPathAttributes(
            isDirectory = attributes.isDirectory,
            isSymbolicLink = attributes.isSymbolicLink,
            isOther = attributes.isOther
        )
    } catch (_: NoSuchFileException) {
        null
    }

    override fun unixUidOrNull(path: Path): Int? = try {
        (Files.getAttribute(path, "unix:uid", LinkOption.NOFOLLOW_LINKS) as? Number)?.toInt()
    } catch (_: UnsupportedOperationException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    } catch (_: IOException) {
        null
    }

    override fun readSymbolicLinkTargetOrNull(path: Path): String? = try {
        Files.readSymbolicLink(path).toString()
    } catch (_: UnsupportedOperationException) {
        null
    } catch (_: IOException) {
        null
    }

    override fun fileStoreIdentity(path: Path): Any = Files.getFileStore(path)

    override fun toRealPath(path: Path, followLinks: Boolean): Path = if (followLinks) {
        path.toRealPath()
    } else {
        path.toRealPath(LinkOption.NOFOLLOW_LINKS)
    }

    override fun canonicalFile(file: File): File = file.canonicalFile
}

private val DARWIN_SYSTEM_PREFIXES: Set<String> = setOf("var", "tmp", "etc")

internal fun rejectUnsafeExistingTarget(
    target: File,
    probe: JvmStagingPathProbe = RealJvmStagingPathProbe,
) {
    val attributes = probe.readAttributesOrNull(target.toPath()) ?: return
    require(!attributes.isSymbolicLink && !attributes.isOther && !attributes.isDirectory) {
        "Target must not be an existing symlink, special entry, or directory"
    }
}

internal fun resolveJvmStagingDirectory(
    stagingDirectory: File,
    parent: File,
    operatingSystemName: String,
    probe: JvmStagingPathProbe = RealJvmStagingPathProbe,
): File {
    val rawFile = stagingDirectory.absoluteFile
    val rawPath = rawFile.toPath().toAbsolutePath()
    val parentPath = parent.toPath()
    return when {
        isWindows(operatingSystemName) -> resolveWindowsStagingDirectory(rawPath, parentPath, probe)
        isDarwin(operatingSystemName) -> resolveDarwinStagingDirectory(rawFile, rawPath, parentPath, probe)
        else -> resolvePosixStagingDirectory(rawFile, rawPath, parentPath, probe)
    }
}

private fun resolveDarwinStagingDirectory(
    rawFile: File,
    rawPath: Path,
    parentPath: Path,
    probe: JvmStagingPathProbe,
): File {
    val effectivePath = rewriteDarwinSystemPrefix(rawPath, probe)
    requireStrictUnlinkedPath(effectivePath, probe)
    requireNoDotComponents(effectivePath)
    val effectiveFile = if (effectivePath == rawPath) rawFile else effectivePath.toFile()
    require(probe.canonicalFile(effectiveFile) == effectiveFile) {
        "Staging must be a non-symlink directory"
    }
    require(probe.fileStoreIdentity(effectivePath) == probe.fileStoreIdentity(parentPath)) {
        "Staging and target must use the same filesystem"
    }
    return effectiveFile
}

private fun rewriteDarwinSystemPrefix(rawPath: Path, probe: JvmStagingPathProbe): Path {
    val root = rawPath.root ?: return rawPath
    if (!probe.isPosixRoot(root) || rawPath.nameCount < 1) return rawPath
    val first = rawPath.getName(0).toString()
    if (first !in DARWIN_SYSTEM_PREFIXES) return rawPath
    if (rawPath.nameCount >= 2 && rawPath.getName(1).toString() == "..") return rawPath

    val aliasPath = root.resolve(first)
    val aliasAttributes = probe.readAttributesOrNull(aliasPath) ?: return rawPath
    if (!aliasAttributes.isSymbolicLink) return rawPath
    if (probe.unixUidOrNull(aliasPath) != 0) return rawPath
    val linkTarget = probe.readSymbolicLinkTargetOrNull(aliasPath) ?: return rawPath
    if (linkTarget != "private/$first" && linkTarget != "/private/$first") return rawPath

    val privatePath = root.resolve("private")
    val privateAttributes = probe.readAttributesOrNull(privatePath) ?: return rawPath
    if (!privateAttributes.isDirectory || privateAttributes.isSymbolicLink || privateAttributes.isOther) {
        return rawPath
    }
    if (probe.unixUidOrNull(privatePath) != 0) return rawPath

    val privateFirstPath = privatePath.resolve(first)
    val privateFirstAttributes = probe.readAttributesOrNull(privateFirstPath) ?: return rawPath
    if (!privateFirstAttributes.isDirectory ||
        privateFirstAttributes.isSymbolicLink ||
        privateFirstAttributes.isOther
    ) {
        return rawPath
    }
    if (probe.unixUidOrNull(privateFirstPath) != 0) return rawPath

    var rewritten = privateFirstPath
    for (index in 1 until rawPath.nameCount) {
        rewritten = rewritten.resolve(rawPath.getName(index))
    }
    return rewritten
}

private fun resolveWindowsStagingDirectory(
    rawPath: Path,
    parentPath: Path,
    probe: JvmStagingPathProbe,
): File {
    // Inspect every component without following links or normalizing `..`.
    // Leaf must be a plain directory; strict ancestors may be verified volume mount points
    // or a Windows filesystem root reporting `isOther == true`.
    val verifiedMounts = mutableListOf<VerifiedWindowsMount>()
    var isLeaf = true
    var component: Path? = rawPath
    while (component != null) {
        val attributes = probe.readAttributesOrNull(component)
        require(attributes != null && attributes.isDirectory && !attributes.isSymbolicLink) {
            "Staging must be a non-symlink directory"
        }
        if (attributes.isOther) {
            require(!isLeaf) { "Staging must be a non-symlink directory" }
            val parentComponent = component.parent
            if (parentComponent != null) {
                val componentStore = probe.fileStoreIdentity(component)
                val parentStore = probe.fileStoreIdentity(parentComponent)
                require(componentStore != parentStore) {
                    "Staging must be a non-symlink directory"
                }
                val mountRealFollow = probe.toRealPath(component, followLinks = true)
                val mountRealNoFollow = probe.toRealPath(component, followLinks = false)
                require(mountRealFollow == mountRealNoFollow || mountRealFollow.nameCount == 0) {
                    "Staging must be a non-symlink directory"
                }
                verifiedMounts += VerifiedWindowsMount(
                    component = component,
                    realNoFollow = mountRealNoFollow,
                    realFollow = mountRealFollow,
                )
            }
        }
        isLeaf = false
        component = component.parent
    }
    requireNoDotComponents(rawPath)
    val parentStore = probe.fileStoreIdentity(parentPath)
    require(probe.fileStoreIdentity(rawPath) == parentStore) {
        "Staging and target must use the same filesystem"
    }
    // Verify no unflagged reparse point or redirect exists above any verified mount,
    // between nested mounts, or downstream of the innermost verified mount.
    var activeMount: VerifiedWindowsMount? = null
    for (mount in verifiedMounts.asReversed()) {
        val mountParent = checkNotNull(mount.component.parent)
        verifyWindowsRealPathSuffixEquivalence(
            realNoFollow = probe.toRealPath(mountParent, followLinks = false),
            realFollow = probe.toRealPath(mountParent, followLinks = true),
            activeMount = activeMount,
            requireStrictDescendant = false,
        )
        activeMount = mount
    }
    val realNoFollow = probe.toRealPath(rawPath, followLinks = false)
    val realFollow = probe.toRealPath(rawPath, followLinks = true)
    verifyWindowsRealPathSuffixEquivalence(
        realNoFollow = realNoFollow,
        realFollow = realFollow,
        activeMount = activeMount,
        requireStrictDescendant = true,
    )
    if (realFollow != rawPath) {
        require(probe.fileStoreIdentity(realFollow) == parentStore) {
            "Staging and target must use the same filesystem"
        }
    }
    return realFollow.toFile()
}

private data class VerifiedWindowsMount(
    val component: Path,
    val realNoFollow: Path,
    val realFollow: Path,
)

private fun verifyWindowsRealPathSuffixEquivalence(
    realNoFollow: Path,
    realFollow: Path,
    activeMount: VerifiedWindowsMount?,
    requireStrictDescendant: Boolean,
) {
    if (activeMount == null) {
        require(realNoFollow == realFollow) { "Staging must be a non-symlink directory" }
        return
    }
    require(realNoFollow.startsWith(activeMount.realNoFollow)) {
        "Staging must be a non-symlink directory"
    }
    if (requireStrictDescendant) {
        require(realNoFollow != activeMount.realNoFollow) {
            "Staging must be a non-symlink directory"
        }
    }
    val expectedFollow = if (realNoFollow == activeMount.realNoFollow) {
        activeMount.realFollow
    } else {
        activeMount.realFollow.resolve(activeMount.realNoFollow.relativize(realNoFollow))
    }
    require(realFollow == expectedFollow) { "Staging must be a non-symlink directory" }
}

private fun resolvePosixStagingDirectory(
    rawFile: File,
    rawPath: Path,
    parentPath: Path,
    probe: JvmStagingPathProbe,
): File {
    requireStrictUnlinkedPath(rawPath, probe)
    requireNoDotComponents(rawPath)
    require(probe.canonicalFile(rawFile) == rawFile) {
        "Staging must be a non-symlink directory"
    }
    require(probe.fileStoreIdentity(rawPath) == probe.fileStoreIdentity(parentPath)) {
        "Staging and target must use the same filesystem"
    }
    return rawFile
}

private fun requireStrictUnlinkedPath(path: Path, probe: JvmStagingPathProbe) {
    // File canonicalization is not a link test on every platform (notably Windows).
    // Inspect every component without following the final entry. Do not normalize:
    // a link followed by `..` still traverses that link while opening a file.
    var component: Path? = path
    while (component != null) {
        val attributes = probe.readAttributesOrNull(component)
        require(
            attributes != null &&
                attributes.isDirectory &&
                !attributes.isSymbolicLink &&
                !attributes.isOther
        ) {
            "Staging must be a non-symlink directory"
        }
        component = component.parent
    }
}

private fun requireNoDotComponents(path: Path) {
    for (index in 0 until path.nameCount) {
        val name = path.getName(index).toString()
        require(name != "." && name != "..") { "Staging must be a non-symlink directory" }
    }
}

private val DEFAULT_JVM_OPEN_STREAM: (File) -> FileOutputStream = { FileOutputStream(it, false) }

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
    repeat(32) {
        val candidate = parent.resolve("$prefix${randomStagingHexToken()}.part")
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

private fun isDarwin(operatingSystemName: String): Boolean =
    operatingSystemName.startsWith("Mac", ignoreCase = true) ||
        operatingSystemName.startsWith("Darwin", ignoreCase = true)

private class BufferedChannelOutputRawSink(
    private val channel: FileChannel,
    bufferSize: Int = DURABLE_SINK_BUFFER_BYTES,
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
