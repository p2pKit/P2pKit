package dev.p2pkit.core.transfer

import android.annotation.SuppressLint
import android.os.Build
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import dev.p2pkit.core.P2pError
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException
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
    private val rename: (String, String) -> Unit = Os::rename,
    private val openDirectory: (String) -> FileDescriptor = { path ->
        openAndroidDirectoryForSync(path)
    },
    private val fsyncDirectory: (FileDescriptor) -> Unit = Os::fsync,
    private val closeDirectory: (FileDescriptor) -> Unit = Os::close,
    stagingDirectory: File? = null,
    private val sameFileSystem: (File, File) -> Boolean = { first, second ->
        Os.stat(first.absolutePath).st_dev == Os.stat(second.absolutePath).st_dev
    },
    private val isUnlinkedDirectory: (File) -> Boolean = DEFAULT_ANDROID_IS_UNLINKED_DIRECTORY,
    private val createStagingAtomically: ((File, String) -> Pair<File, FileOutputStream>)? = null,
    lstat: (File) -> AndroidLstatOutcome = ::androidLstat,
    readlink: (File) -> String? = ::androidReadlinkOrNull,
    currentUid: () -> Int = Os::getuid,
    private val canonicalize: (File) -> File = { it.canonicalFile }
) : FileTransferDestination, StorageCapacityCheckingFileTransferDestination {
    private val target = target.absoluteFile
    private val parent = checkNotNull(this.target.parentFile) { "Target must have a parent directory" }
        .also {
            require(it.isDirectory) { "Target parent is not a directory: ${it.absolutePath}" }
            rejectUnsafeExistingAndroidTarget(this.target, lstat)
        }
    private val stagingParent = stagingDirectory?.let { directory ->
        if (isUnlinkedDirectory !== DEFAULT_ANDROID_IS_UNLINKED_DIRECTORY) {
            val raw = directory.absoluteFile
            require(raw.isDirectory && canonicalize(raw) == raw) { "Staging must be a non-symlink directory" }
            requireAndroidUnlinkedDirectoryPath(raw, isUnlinkedDirectory)
            require(sameFileSystem(parent, raw)) { "Staging and target must use the same filesystem" }
            raw
        } else {
            resolveAndroidStagingDirectory(
                stagingDirectory = directory,
                parent = parent,
                lstat = lstat,
                readlink = readlink,
                currentUid = currentUid,
                canonicalize = canonicalize,
                sameFileSystem = sameFileSystem
            )
        }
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
            BufferedFileOutputRawSink(opened).also {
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
                    (openedSink as? BufferedFileOutputRawSink)?.discardBuffer()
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
        if (canonicalize(stagingParent) != canonicalize(parent)) syncDirectory(stagingParent)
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

private const val STAGING_FILE_MODE: Int = 0x180 // 0600: owner read/write only.
private const val MAX_STAGING_OPEN_ATTEMPTS: Int = 16
private const val ANDROID_ROOT_UID: Int = 0
private const val ANDROID_SYSTEM_UID: Int = 1000
private val DEFAULT_ANDROID_OPEN_STREAM: (File) -> FileOutputStream = { FileOutputStream(it, false) }
private val DEFAULT_ANDROID_CHMOD: (String, Int) -> Unit = Os::chmod
private val DEFAULT_ANDROID_IS_UNLINKED_DIRECTORY: (File) -> Boolean = ::isAndroidUnlinkedDirectory

internal sealed interface AndroidLstatOutcome {
    data class Entry(
        val isDirectory: Boolean,
        val isSymlink: Boolean,
        val uid: Int,
        val isRegularFile: Boolean = !isDirectory && !isSymlink,
    ) : AndroidLstatOutcome

    data object PermissionDenied : AndroidLstatOutcome
    data object NotFound : AndroidLstatOutcome
    data class OtherError(val cause: Throwable) : AndroidLstatOutcome
}

private fun androidLstat(component: File): AndroidLstatOutcome = try {
    val stat = Os.lstat(component.path)
    val mode = stat.st_mode
    AndroidLstatOutcome.Entry(
        isDirectory = OsConstants.S_ISDIR(mode),
        isSymlink = OsConstants.S_ISLNK(mode),
        uid = stat.st_uid,
        isRegularFile = OsConstants.S_ISREG(mode),
    )
} catch (error: ErrnoException) {
    when (error.errno) {
        OsConstants.EACCES -> AndroidLstatOutcome.PermissionDenied
        OsConstants.ENOENT -> AndroidLstatOutcome.NotFound
        else -> AndroidLstatOutcome.OtherError(error)
    }
} catch (_: SecurityException) {
    AndroidLstatOutcome.PermissionDenied
}

private fun androidReadlinkOrNull(component: File): String? = try {
    Os.readlink(component.path)
} catch (_: ErrnoException) {
    null
} catch (_: SecurityException) {
    null
}

private fun isAndroidUnlinkedDirectory(component: File): Boolean {
    val stat = Os.lstat(component.path)
    return OsConstants.S_ISDIR(stat.st_mode) && !OsConstants.S_ISLNK(stat.st_mode)
}

internal fun rejectUnsafeExistingAndroidTarget(
    target: File,
    lstat: (File) -> AndroidLstatOutcome = ::androidLstat,
) {
    when (val outcome = lstat(target)) {
        AndroidLstatOutcome.NotFound -> Unit
        is AndroidLstatOutcome.Entry -> {
            require(!outcome.isSymlink && !outcome.isDirectory && outcome.isRegularFile) {
                "Target must not be an existing symlink, special entry, or directory"
            }
        }
        AndroidLstatOutcome.PermissionDenied -> {
            throw IllegalArgumentException("Target could not be inspected: permission denied")
        }
        is AndroidLstatOutcome.OtherError -> {
            throw IllegalArgumentException("Target could not be inspected", outcome.cause)
        }
    }
}

internal fun resolveAndroidStagingDirectory(
    stagingDirectory: File,
    parent: File,
    lstat: (File) -> AndroidLstatOutcome = ::androidLstat,
    readlink: (File) -> String? = ::androidReadlinkOrNull,
    currentUid: () -> Int = Os::getuid,
    canonicalize: (File) -> File = { it.canonicalFile },
    sameFileSystem: (File, File) -> Boolean = { first, second ->
        Os.stat(first.absolutePath).st_dev == Os.stat(second.absolutePath).st_dev
    },
): File {
    val rawFile = stagingDirectory.absoluteFile
    val effectivePath = resolveAndroidStagingPath(
        rawPath = rawFile.path,
        lstat = { path -> lstat(if (path == rawFile.path) rawFile else File(path)) },
        readlink = { path -> readlink(if (path == rawFile.path) rawFile else File(path)) },
        currentUid = currentUid,
        canonicalize = { path -> canonicalize(if (path == rawFile.path) rawFile else File(path)).path }
    )
    val effectiveFile = if (effectivePath == rawFile.path) rawFile else File(effectivePath)
    require(sameFileSystem(parent, effectiveFile)) { "Staging and target must use the same filesystem" }
    return effectiveFile
}

internal fun resolveAndroidStagingPath(
    rawPath: String,
    lstat: (String) -> AndroidLstatOutcome,
    readlink: (String) -> String?,
    currentUid: () -> Int,
    canonicalize: (String) -> String,
): String {
    val rawComponents = splitAndroidRawComponents(rawPath)
    require(rawComponents.isNotEmpty()) { "Staging must be a non-symlink directory" }
    val uid = currentUid()
    val effectiveComponents = rewriteAndroidLegacyDataPrefix(
        components = rawComponents,
        uid = uid,
        lstat = lstat,
        readlink = readlink,
        canonicalize = canonicalize
    )
    var seenOwnedAppDir = false
    for (index in effectiveComponents.lastIndex downTo 0) {
        val component = effectiveComponents[index]
        val isLeaf = index == effectiveComponents.lastIndex
        when (val outcome = lstat(component.path)) {
            is AndroidLstatOutcome.Entry -> {
                require(outcome.isDirectory && !outcome.isSymlink) {
                    "Staging must be a non-symlink directory"
                }
                if (outcome.uid == uid) {
                    seenOwnedAppDir = true
                }
            }
            AndroidLstatOutcome.PermissionDenied -> {
                require(!isLeaf && seenOwnedAppDir && isAllowedAndroidSystemAncestorPath(component.path)) {
                    "Staging must be a non-symlink directory"
                }
            }
            AndroidLstatOutcome.NotFound -> {
                throw IllegalArgumentException("Staging must be a non-symlink directory")
            }
            is AndroidLstatOutcome.OtherError -> {
                throw IllegalArgumentException("Staging must be a non-symlink directory", outcome.cause)
            }
        }
    }
    for (component in effectiveComponents) {
        require(component.name != "." && component.name != "..") {
            "Staging must be a non-symlink directory"
        }
    }
    val effectivePath = effectiveComponents.last().path
    require(canonicalize(effectivePath) == effectivePath) {
        "Staging must be a non-symlink directory"
    }
    return effectivePath
}

private data class AndroidPathComponent(
    val path: String,
    val name: String,
)

private fun splitAndroidRawComponents(rawPath: String): List<AndroidPathComponent> {
    if (rawPath.startsWith("/")) {
        val result = mutableListOf(AndroidPathComponent(path = "/", name = ""))
        val segments = rawPath.split('/').filter { it.isNotEmpty() }
        val builder = StringBuilder()
        for (segment in segments) {
            builder.append('/').append(segment)
            result += AndroidPathComponent(path = builder.toString(), name = segment)
        }
        return result
    }
    return generateSequence(File(rawPath).absoluteFile) { it.parentFile }
        .toList()
        .asReversed()
        .map { file -> AndroidPathComponent(path = file.path, name = file.name) }
}

@SuppressLint("SdCardPath") // Recognizes Android's OS-owned /data/data -> /data/user/0 symlink prefix safely.
private fun rewriteAndroidLegacyDataPrefix(
    components: List<AndroidPathComponent>,
    uid: Int,
    lstat: (String) -> AndroidLstatOutcome,
    readlink: (String) -> String?,
    canonicalize: (String) -> String,
): List<AndroidPathComponent> {
    if (components.size < 4) return components
    if (components[0].path != "/" || components[1].path != "/data" || components[2].path != "/data/data") {
        return components
    }
    val pkg = components[3].name
    if (pkg.isEmpty() || pkg == "." || pkg == "..") return components
    if (components.size >= 5 && components[4].name == "..") return components

    val legacyAppDir = "/data/data/$pkg"
    val userZeroAppDir = "/data/user/0/$pkg"
    val canonicalLegacy = try {
        canonicalize(legacyAppDir)
    } catch (_: IOException) {
        return components
    }
    if (canonicalLegacy != userZeroAppDir) return components

    val legacyRootAllowed = when (val dataDataOutcome = lstat("/data/data")) {
        AndroidLstatOutcome.PermissionDenied -> true
        is AndroidLstatOutcome.Entry -> {
            val isSystemOwner = dataDataOutcome.uid == ANDROID_ROOT_UID || dataDataOutcome.uid == ANDROID_SYSTEM_UID
            val target = readlink("/data/data")
            dataDataOutcome.isSymlink && isSystemOwner && (target == "/data/user/0" || target == "user/0")
        }
        AndroidLstatOutcome.NotFound,
        is AndroidLstatOutcome.OtherError -> false
    }
    if (!legacyRootAllowed) return components

    val appDirOutcome = lstat(userZeroAppDir) as? AndroidLstatOutcome.Entry ?: return components
    if (!appDirOutcome.isDirectory || appDirOutcome.isSymlink || appDirOutcome.uid != uid) {
        return components
    }

    val rewritten = mutableListOf(
        AndroidPathComponent("/", ""),
        AndroidPathComponent("/data", "data"),
        AndroidPathComponent("/data/user", "user"),
        AndroidPathComponent("/data/user/0", "0"),
        AndroidPathComponent(userZeroAppDir, pkg),
    )
    val builder = StringBuilder(userZeroAppDir)
    for (index in 4 until components.size) {
        val segment = components[index].name
        builder.append('/').append(segment)
        rewritten += AndroidPathComponent(path = builder.toString(), name = segment)
    }
    return rewritten
}

@SuppressLint("SdCardPath") // Allows SELinux EACCES only on OS-owned multi-user ancestor directories.
internal fun isAllowedAndroidSystemAncestorPath(path: String): Boolean = when {
    path == "/" || path == "/data" || path == "/data/user" || path == "/data/user_de" -> true
    path.startsWith("/data/user/") -> isAsciiDigits(path.substring("/data/user/".length))
    path.startsWith("/data/user_de/") -> isAsciiDigits(path.substring("/data/user_de/".length))
    else -> false
}

private fun isAsciiDigits(value: String): Boolean =
    value.isNotEmpty() && value.all { it in '0'..'9' }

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

internal fun openAndroidDirectoryForSync(
    path: String,
    openFd: (String) -> FileDescriptor = { targetPath ->
        // Android OsConstants omits O_DIRECTORY (and Linux's O_DIRECTORY value is arch-specific).
        // Open without following trailing links or blocking on FIFOs, then verify S_ISDIR via fstat.
        Os.open(
            targetPath,
            OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK or androidCloexecFlag(),
            0
        )
    },
    isDirectoryFd: (FileDescriptor) -> Boolean = { fd -> OsConstants.S_ISDIR(Os.fstat(fd).st_mode) },
    closeFd: (FileDescriptor) -> Unit = Os::close,
): FileDescriptor {
    val descriptor = openFd(path)
    var verified = false
    var primary: Throwable? = null
    try {
        if (!isDirectoryFd(descriptor)) {
            throw IOException("Directory sync target is not a directory: $path")
        }
        verified = true
        return descriptor
    } catch (failure: Throwable) {
        primary = failure
        throw failure
    } finally {
        if (!verified) {
            try {
                closeFd(descriptor)
            } catch (closeFailure: Throwable) {
                val failure = primary
                if (failure == null) throw closeFailure
                if (closeFailure !== failure) failure.addSuppressed(closeFailure)
            }
        }
    }
}

private fun androidCloexecFlag(): Int =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) OsConstants.O_CLOEXEC else 0

internal fun createAndOpenAndroidStagingFile(
    stagingParent: File,
    targetName: String,
    openExclusive: (String, Int) -> FileDescriptor = { path, mode ->
        Os.open(
            path,
            OsConstants.O_WRONLY or OsConstants.O_CREAT or OsConstants.O_EXCL or
                OsConstants.O_NOFOLLOW or androidCloexecFlag(),
            mode
        )
    },
    closeDescriptor: (FileDescriptor) -> Unit = Os::close,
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
