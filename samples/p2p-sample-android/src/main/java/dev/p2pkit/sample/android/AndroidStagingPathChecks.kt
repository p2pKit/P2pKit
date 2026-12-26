package dev.p2pkit.sample.android

import android.annotation.SuppressLint
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import dev.p2pkit.sample.diagnostics.cleanupStaleTransferPartsOnce
import java.io.File

internal sealed interface AndroidStagingLstatResult {
    data class Entry(
        val isDirectory: Boolean,
        val isRegularFile: Boolean,
        val isSymlink: Boolean,
        val uid: Int,
    ) : AndroidStagingLstatResult

    data object PermissionDenied : AndroidStagingLstatResult
    data object Failed : AndroidStagingLstatResult
}

/** Explicit API21+ syscalls: the shared JVM NIO adapter is not an API24 dependency. */
internal fun isPlainAndroidStagingPath(file: File): Boolean =
    isPlainAndroidStagingPathWithProbe(file, Os::getuid, ::androidStagingLstat)

internal fun isPlainAndroidStagingPathWithProbe(
    file: File,
    currentUid: () -> Int,
    lstat: (File) -> AndroidStagingLstatResult,
): Boolean {
    // Walk leaf-up on raw components without normalizing away `link/..` or `.`/`..` segments.
    // On Android 10+ SELinux policy can return EACCES for lstat() on restricted system parents
    // (`/`, `/data`, `/data/user`, `/data/user/<id>`, `/data/user_de`, `/data/user_de/<id>`);
    // tolerate EACCES ONLY on those exact strict ancestors above a verified app-owned directory.
    val prefixes = generateSequence(file.absoluteFile) { it.parentFile }.toList()
    if (prefixes.isEmpty()) return false
    var seenOwnedAppDir = false
    var resolvedUid: Int? = null
    for ((index, prefix) in prefixes.withIndex()) {
        val segmentName = prefix.name
        if (segmentName == "." || segmentName == "..") return false
        val isLeaf = index == 0
        when (val result = lstat(prefix)) {
            is AndroidStagingLstatResult.Entry -> {
                if (result.isSymlink) return false
                if (isLeaf) {
                    if (!result.isDirectory && !result.isRegularFile) return false
                } else {
                    if (!result.isDirectory) return false
                }
                if (result.isDirectory) {
                    val uid = resolvedUid ?: currentUid().also { resolvedUid = it }
                    if (result.uid == uid) seenOwnedAppDir = true
                }
            }
            AndroidStagingLstatResult.PermissionDenied -> {
                if (isLeaf || !seenOwnedAppDir || !isRestrictedAndroidSystemParent(prefix.path)) {
                    return false
                }
            }
            AndroidStagingLstatResult.Failed -> return false
        }
    }
    return true
}

private fun androidStagingLstat(file: File): AndroidStagingLstatResult = try {
    val stat = Os.lstat(file.path)
    val mode = stat.st_mode
    AndroidStagingLstatResult.Entry(
        isDirectory = OsConstants.S_ISDIR(mode),
        isRegularFile = OsConstants.S_ISREG(mode),
        isSymlink = OsConstants.S_ISLNK(mode),
        uid = stat.st_uid,
    )
} catch (error: ErrnoException) {
    if (error.errno == OsConstants.EACCES) {
        AndroidStagingLstatResult.PermissionDenied
    } else {
        AndroidStagingLstatResult.Failed
    }
} catch (_: SecurityException) {
    AndroidStagingLstatResult.Failed
}

@SuppressLint("SdCardPath") // Matches SELinux-restricted OS ancestor prefixes, never constructs app storage paths.
private fun isRestrictedAndroidSystemParent(path: String): Boolean =
    path == "/" ||
        path == "/data" ||
        path == "/data/user" ||
        path == "/data/user_de" ||
        isAndroidUserIdParent(path, "/data/user/") ||
        isAndroidUserIdParent(path, "/data/user_de/")

private fun isAndroidUserIdParent(path: String, prefix: String): Boolean {
    if (!path.startsWith(prefix)) return false
    val userId = path.substring(prefix.length)
    return userId.isNotEmpty() && userId.all { it in '0'..'9' }
}

internal fun cleanupAndroidStaleTransferPartsOnce(directory: File): Unit =
    cleanupStaleTransferPartsOnce(directory, ::isPlainAndroidStagingPath)
