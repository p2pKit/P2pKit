package dev.p2pkit.sample.diagnostics

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

internal data class JvmStagingPathAttributes(
    val isDirectory: Boolean,
    val isRegularFile: Boolean,
    val isSymbolicLink: Boolean,
    val isOther: Boolean,
)

internal interface JvmStagingPathProbe {
    fun readNoFollowAttributes(path: Path): JvmStagingPathAttributes
    fun fileStore(path: Path): Any
    fun toRealPath(path: Path, followLinks: Boolean): Path
}

/** JVM-only adapter: Android API24 uses its explicit Os.lstat adapter instead. */
internal fun isPlainJvmStagingPath(file: File): Boolean =
    isPlainJvmStagingPathWithProbe(
        file = file,
        operatingSystemName = System.getProperty("os.name").orEmpty(),
        probe = DefaultJvmStagingPathProbe,
    )

internal fun isPlainJvmStagingPathWithProbe(
    file: File,
    operatingSystemName: String,
    probe: JvmStagingPathProbe,
): Boolean {
    val path = file.toPath().toAbsolutePath()
    var prefix = path.root ?: return false
    val windows = operatingSystemName.startsWith("Windows", ignoreCase = true)
    return try {
        val root = probe.readNoFollowAttributes(prefix)
        if (!root.isDirectory || root.isSymbolicLink || (root.isOther && (!windows || path.nameCount == 0))) {
            return false
        }
        // Do not normalize or canonicalize away an original `link/..` prefix.
        for ((index, name) in path.withIndex()) {
            val segment = name.toString()
            if (segment == "." || segment == "..") return false
            val parent = prefix
            prefix = prefix.resolve(name)
            val attrs = probe.readNoFollowAttributes(prefix)
            val isLeaf = index == path.nameCount - 1
            if (attrs.isSymbolicLink) return false
            if (isLeaf) {
                if (attrs.isOther) return false
                if (!attrs.isDirectory && !attrs.isRegularFile) return false
            } else {
                if (!attrs.isDirectory) return false
                if (attrs.isOther && (!windows || !isVerifiedWindowsVolumeMountPoint(prefix, parent, probe))) {
                    return false
                }
            }
        }
        true
    } catch (_: IOException) {
        false
    } catch (_: SecurityException) {
        false
    }
}

private fun isVerifiedWindowsVolumeMountPoint(
    mountPoint: Path,
    parent: Path,
    probe: JvmStagingPathProbe,
): Boolean {
    // Windows folder-mounted volumes (e.g., Dev Drives) report isDirectory=true, isOther=true,
    // and cross a FileStore boundary while resolving either to themselves (no drive letter)
    // or to a volume root (nameCount == 0). Same-volume and cross-volume subdir junctions fail.
    if (probe.fileStore(mountPoint) == probe.fileStore(parent)) return false
    val realFollow = probe.toRealPath(mountPoint, followLinks = true)
    val realNoFollow = probe.toRealPath(mountPoint, followLinks = false)
    return realFollow == realNoFollow || realFollow.nameCount == 0
}

private object DefaultJvmStagingPathProbe : JvmStagingPathProbe {
    override fun readNoFollowAttributes(path: Path): JvmStagingPathAttributes {
        val attrs = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        return JvmStagingPathAttributes(
            isDirectory = attrs.isDirectory,
            isRegularFile = attrs.isRegularFile,
            isSymbolicLink = attrs.isSymbolicLink,
            isOther = attrs.isOther,
        )
    }

    override fun fileStore(path: Path): Any = Files.getFileStore(path)

    override fun toRealPath(path: Path, followLinks: Boolean): Path =
        if (followLinks) path.toRealPath() else path.toRealPath(LinkOption.NOFOLLOW_LINKS)
}
