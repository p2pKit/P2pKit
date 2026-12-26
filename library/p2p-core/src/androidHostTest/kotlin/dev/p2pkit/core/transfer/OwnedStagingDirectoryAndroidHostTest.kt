package dev.p2pkit.core.transfer

import java.io.File
import java.io.FileDescriptor
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import kotlinx.io.Buffer

/** Real files/atomic move; Android device-identity and fsync syscalls are explicit host seams. */
class OwnedStagingDirectoryAndroidHostTest {
    @Test
    fun sourceDirectorySyncFailurePreservesPublicationAndRetriesBothDirectories() = runBlocking {
        withDirectories { parent, stage ->
            val target = File(parent, "received.bin")
            val opened = mutableListOf<String>()
            var failStage = true
            var moves = 0
            val destination = AndroidDurableFileDestination(target, stagingDirectory = stage,
                sameFileSystem = { a, b -> Files.getFileStore(a.toPath()) == Files.getFileStore(b.toPath()) },
                isUnlinkedDirectory = ::isHostUnlinkedDirectory,
                lstat = ::hostAndroidLstat,
                chmod = { _, _ -> },
                rename = { from, to ->
                    moves += 1
                    Files.move(File(from).toPath(), File(to).toPath(),
                        StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                },
                openDirectory = { opened += it; FileDescriptor() },
                fsyncDirectory = {
                    if (opened.last() == stage.path && failStage) {
                        failStage = false
                        throw IOException("injected source directory barrier")
                    }
                },
                closeDirectory = {})
            val buffer = Buffer().apply { write(byteArrayOf(3, 4)) }
            destination.openSink().write(buffer, buffer.size)
            assertEquals(1, stage.listFiles()!!.size)
            assertFailsWith<IOException> { destination.commit() }
            assertContentEquals(byteArrayOf(3, 4), target.readBytes())
            destination.commit()
            destination.abort(null)
            assertEquals(1, moves, "published retry must never move/reopen payload again")
            assertEquals(listOf(parent.path, stage.path, parent.path, stage.path), opened)
            assertTrue(stage.listFiles()!!.isEmpty())
        }
    }

    @Test
    fun differentDeviceIsRejectedBeforeOpeningPayload() = withDirectories { parent, stage ->
        var checks = 0
        assertFailsWith<IllegalArgumentException> {
            AndroidDurableFileDestination(File(parent, "target"), stagingDirectory = stage,
                sameFileSystem = { a, b ->
                    assertEquals(parent, a)
                    assertEquals(stage, b)
                    checks += 1
                    false
                },
                isUnlinkedDirectory = ::isHostUnlinkedDirectory,
                lstat = ::hostAndroidLstat)
        }
        assertEquals(1, checks)
        assertTrue(stage.listFiles()!!.isEmpty())
    }

    @Test
    fun ancestorSymlinkComponentIsRejectedEvenWhenNormalized() = withDirectories { parent, stage ->
        val link = File(parent, "link")
        val unnormalized = File(File(link, ".."), stage.name)
        val visited = mutableListOf<String>()
        assertFailsWith<IllegalArgumentException> {
            requireAndroidUnlinkedDirectoryPath(unnormalized) { component ->
                visited += component.name
                component.name != "link"
            }
        }
        assertTrue("link" in visited, "unnormalized ancestor path must inspect link component before traversing")
    }

    @Test
    fun preexistingUnsafeTargetIsRejectedBeforeOpeningPayload() = withDirectories { parent, stage ->
        val symlinkTarget = File(parent, "target-symlink")
        assertFailsWith<IllegalArgumentException> {
            AndroidDurableFileDestination(
                target = symlinkTarget,
                stagingDirectory = stage,
                sameFileSystem = { _, _ -> true },
                lstat = { file ->
                    if (file == symlinkTarget) {
                        AndroidLstatOutcome.Entry(isDirectory = false, isSymlink = true, uid = APP_UID)
                    } else {
                        hostAndroidLstat(file)
                    }
                },
                currentUid = { APP_UID },
            )
        }

        val directoryTarget = File(parent, "target-dir").also { check(it.mkdir()) }
        assertFailsWith<IllegalArgumentException> {
            AndroidDurableFileDestination(
                target = directoryTarget,
                stagingDirectory = stage,
                sameFileSystem = { _, _ -> true },
                lstat = ::hostAndroidLstat,
                currentUid = { 0 },
            )
        }

        val specialTarget = File(parent, "target-fifo")
        assertFailsWith<IllegalArgumentException> {
            rejectUnsafeExistingAndroidTarget(specialTarget) {
                AndroidLstatOutcome.Entry(
                    isDirectory = false,
                    isSymlink = false,
                    uid = APP_UID,
                    isRegularFile = false
                )
            }
        }

        assertFailsWith<IllegalArgumentException> {
            rejectUnsafeExistingAndroidTarget(specialTarget) { AndroidLstatOutcome.PermissionDenied }
        }
        assertFailsWith<IllegalArgumentException> {
            rejectUnsafeExistingAndroidTarget(specialTarget) {
                AndroidLstatOutcome.OtherError(IOException("EIO"))
            }
        }
        // Absent or existing regular file targets are permitted.
        rejectUnsafeExistingAndroidTarget(specialTarget) { AndroidLstatOutcome.NotFound }
        rejectUnsafeExistingAndroidTarget(specialTarget) {
            AndroidLstatOutcome.Entry(isDirectory = false, isSymlink = false, uid = APP_UID, isRegularFile = true)
        }
        assertTrue(stage.listFiles()!!.isEmpty())
    }

    @Test
    fun androidLegacyDataPrefixRewritesSafelyForEaccesAndRootOrSystemSymlink() {
        val raw = "/data/data/com.example.app/no_backup/stage"
        val expected = "/data/user/0/com.example.app/no_backup/stage"
        val appEntries = mapOf(
            "/data/user/0/com.example.app" to ownedDir(APP_UID),
            "/data/user/0/com.example.app/no_backup" to ownedDir(APP_UID),
            expected to ownedDir(APP_UID),
            "/data/user/0" to AndroidLstatOutcome.PermissionDenied,
            "/data/user" to AndroidLstatOutcome.PermissionDenied,
            "/data" to AndroidLstatOutcome.PermissionDenied,
            "/" to AndroidLstatOutcome.PermissionDenied,
        )

        // SELinux EACCES on /data/data.
        val eaccesResolved = resolveAndroidStagingPath(
            rawPath = raw,
            lstat = { path ->
                if (path == "/data/data") AndroidLstatOutcome.PermissionDenied else appEntries.getValue(path)
            },
            readlink = { null },
            currentUid = { APP_UID },
            canonicalize = { path ->
                if (path == "/data/data/com.example.app") "/data/user/0/com.example.app" else path
            }
        )
        assertEquals(expected, eaccesResolved)

        // Root (0) or system (1000) symlink pointing to /data/user/0 or user/0.
        for (ownerUid in listOf(0, 1000)) {
            for (linkTarget in listOf("/data/user/0", "user/0")) {
                val resolved = resolveAndroidStagingPath(
                    rawPath = raw,
                    lstat = { path ->
                        if (path == "/data/data") {
                            AndroidLstatOutcome.Entry(isDirectory = false, isSymlink = true, uid = ownerUid)
                        } else {
                            appEntries.getValue(path)
                        }
                    },
                    readlink = { path -> if (path == "/data/data") linkTarget else null },
                    currentUid = { APP_UID },
                    canonicalize = { path ->
                        if (path == "/data/data/com.example.app") "/data/user/0/com.example.app" else path
                    }
                )
                assertEquals(expected, resolved)
            }
        }
    }

    @Test
    fun androidLegacyDataPrefixRejectsUntrustedSymlinkForeignOwnerTraversalAndTailLinks() {
        val raw = "/data/data/com.example.app/no_backup/stage"
        val expected = "/data/user/0/com.example.app/no_backup/stage"
        val baseEntries = mapOf(
            "/data/user/0/com.example.app" to ownedDir(APP_UID),
            "/data/user/0/com.example.app/no_backup" to ownedDir(APP_UID),
            expected to ownedDir(APP_UID),
            "/data/user/0" to AndroidLstatOutcome.PermissionDenied,
            "/data/user" to AndroidLstatOutcome.PermissionDenied,
            "/data" to AndroidLstatOutcome.PermissionDenied,
            "/" to AndroidLstatOutcome.PermissionDenied,
        )

        // Untrusted uid owning /data/data symlink -> rejected.
        assertFailsWith<IllegalArgumentException> {
            resolveAndroidStagingPath(
                rawPath = raw,
                lstat = { path ->
                    if (path == "/data/data") {
                        AndroidLstatOutcome.Entry(isDirectory = false, isSymlink = true, uid = 10999)
                    } else {
                        baseEntries[path] ?: ownedDir(APP_UID)
                    }
                },
                readlink = { "/data/user/0" },
                currentUid = { APP_UID },
                canonicalize = { path ->
                    if (path == "/data/data/com.example.app") "/data/user/0/com.example.app" else path
                }
            )
        }

        // Unexpected symlink target on /data/data -> rejected.
        assertFailsWith<IllegalArgumentException> {
            resolveAndroidStagingPath(
                rawPath = raw,
                lstat = { path ->
                    if (path == "/data/data") {
                        AndroidLstatOutcome.Entry(isDirectory = false, isSymlink = true, uid = 0)
                    } else {
                        baseEntries[path] ?: ownedDir(APP_UID)
                    }
                },
                readlink = { "/evil/user/0" },
                currentUid = { APP_UID },
                canonicalize = { path ->
                    if (path == "/data/data/com.example.app") "/data/user/0/com.example.app" else path
                }
            )
        }

        // /data/user/0/<pkg> owned by a different uid -> rejected.
        assertFailsWith<IllegalArgumentException> {
            resolveAndroidStagingPath(
                rawPath = raw,
                lstat = { path ->
                    when (path) {
                        "/data/data" -> AndroidLstatOutcome.PermissionDenied
                        "/data/user/0/com.example.app" -> ownedDir(10999)
                        else -> baseEntries[path] ?: ownedDir(10999)
                    }
                },
                readlink = { null },
                currentUid = { APP_UID },
                canonicalize = { path ->
                    if (path == "/data/data/com.example.app") "/data/user/0/com.example.app" else path
                }
            )
        }

        // Canonicalization mismatch -> rejected.
        assertFailsWith<IllegalArgumentException> {
            resolveAndroidStagingPath(
                rawPath = raw,
                lstat = { path ->
                    if (path == "/data/data") {
                        AndroidLstatOutcome.PermissionDenied
                    } else {
                        baseEntries[path] ?: ownedDir(APP_UID)
                    }
                },
                readlink = { null },
                currentUid = { APP_UID },
                canonicalize = { "/evil/com.example.app" }
            )
        }

        // Parent traversal right after <pkg> -> never rewritten, rejected.
        assertFailsWith<IllegalArgumentException> {
            resolveAndroidStagingPath(
                rawPath = "/data/data/com.example.app/../com.other/stage",
                lstat = { path ->
                    if (path == "/data/data") AndroidLstatOutcome.PermissionDenied else ownedDir(APP_UID)
                },
                readlink = { null },
                currentUid = { APP_UID },
                canonicalize = { "/data/user/0/com.other/stage" }
            )
        }

        // Symlink inside unnormalized tail -> tail never normalized, rejected.
        val visited = mutableListOf<String>()
        assertFailsWith<IllegalArgumentException> {
            resolveAndroidStagingPath(
                rawPath = "/data/data/com.example.app/no_backup/link/../stage",
                lstat = { path ->
                    visited += path
                    when (path) {
                        "/data/data" -> AndroidLstatOutcome.PermissionDenied
                        "/data/user/0/com.example.app/no_backup/link" ->
                            AndroidLstatOutcome.Entry(isDirectory = false, isSymlink = true, uid = APP_UID)
                        else -> baseEntries[path] ?: ownedDir(APP_UID)
                    }
                },
                readlink = { null },
                currentUid = { APP_UID },
                canonicalize = { path ->
                    if (path == "/data/data/com.example.app") "/data/user/0/com.example.app" else expected
                }
            )
        }
        assertTrue("/data/user/0/com.example.app/no_backup/link" in visited)
    }

    @Test
    fun androidSelinuxEaccesAllowlistToleratesOnlySystemAncestorsAboveOwnedAppDir() {
        // Multi-user /data/user/<digits> and Direct Boot /data/user_de/<digits> succeed.
        for (rootPrefix in listOf("/data/user/0", "/data/user/10", "/data/user_de/0", "/data/user_de/11")) {
            val stage = "$rootPrefix/com.example.app/files/stage"
            val parentPrefix = rootPrefix.substringBeforeLast('/')
            val resolved = resolveAndroidStagingPath(
                rawPath = stage,
                lstat = { path ->
                    when (path) {
                        "/", "/data", parentPrefix, rootPrefix -> AndroidLstatOutcome.PermissionDenied
                        else -> ownedDir(APP_UID)
                    }
                },
                readlink = { null },
                currentUid = { APP_UID },
                canonicalize = { it }
            )
            assertEquals(stage, resolved)
        }

        // EACCES on leaf itself -> rejected.
        assertFailsWith<IllegalArgumentException> {
            resolveAndroidStagingPath(
                rawPath = "/data/user/0",
                lstat = { AndroidLstatOutcome.PermissionDenied },
                readlink = { null },
                currentUid = { APP_UID },
                canonicalize = { it }
            )
        }

        // EACCES on /data/user/0 when no app directory owned by currentUid was seen -> rejected.
        assertFailsWith<IllegalArgumentException> {
            resolveAndroidStagingPath(
                rawPath = "/data/user/0/com.other.app/stage",
                lstat = { path ->
                    when (path) {
                        "/", "/data", "/data/user", "/data/user/0" -> AndroidLstatOutcome.PermissionDenied
                        else -> ownedDir(10999)
                    }
                },
                readlink = { null },
                currentUid = { APP_UID },
                canonicalize = { it }
            )
        }

        // EACCES on disallowed ancestor paths -> rejected.
        for (disallowed in listOf(
            "/data/user/0/com.example.app",
            "/data/data",
            "/data/local",
            "/data/user/abc",
            "/storage"
        )) {
            assertFalse(isAllowedAndroidSystemAncestorPath(disallowed), "must not allow $disallowed")
            assertFailsWith<IllegalArgumentException> {
                resolveAndroidStagingPath(
                    rawPath = "$disallowed/stage",
                    lstat = { path ->
                        if (path == disallowed) AndroidLstatOutcome.PermissionDenied else ownedDir(APP_UID)
                    },
                    readlink = { null },
                    currentUid = { APP_UID },
                    canonicalize = { it }
                )
            }
        }

        // A real symlink at /data/user/0 is NEVER tolerated (only EACCES is tolerated).
        assertFailsWith<IllegalArgumentException> {
            resolveAndroidStagingPath(
                rawPath = "/data/user/0/com.example.app/stage",
                lstat = { path ->
                    when (path) {
                        "/data/user/0" -> AndroidLstatOutcome.Entry(isDirectory = false, isSymlink = true, uid = 0)
                        "/", "/data", "/data/user" -> AndroidLstatOutcome.PermissionDenied
                        else -> ownedDir(APP_UID)
                    }
                },
                readlink = { null },
                currentUid = { APP_UID },
                canonicalize = { it }
            )
        }
    }

    private fun ownedDir(uid: Int): AndroidLstatOutcome.Entry =
        AndroidLstatOutcome.Entry(isDirectory = true, isSymlink = false, uid = uid, isRegularFile = false)

    private fun hostAndroidLstat(component: File): AndroidLstatOutcome = try {
        val attributes = Files.readAttributes(
            component.toPath(),
            BasicFileAttributes::class.java,
            LinkOption.NOFOLLOW_LINKS
        )
        AndroidLstatOutcome.Entry(
            isDirectory = attributes.isDirectory,
            isSymlink = attributes.isSymbolicLink,
            uid = 0,
            isRegularFile = attributes.isRegularFile
        )
    } catch (_: NoSuchFileException) {
        AndroidLstatOutcome.NotFound
    }

    private fun isHostUnlinkedDirectory(component: File): Boolean {
        val attributes = Files.readAttributes(
            component.toPath(),
            BasicFileAttributes::class.java,
            LinkOption.NOFOLLOW_LINKS
        )
        return attributes.isDirectory && !attributes.isSymbolicLink && !attributes.isOther
    }

    private inline fun withDirectories(block: (File, File) -> Unit) {
        val parent = Files.createTempDirectory("p2pkit-android-owned-stage-").toFile().canonicalFile
        val stage = File(parent, "owned").also { check(it.mkdir()) }
        try { block(parent, stage) } finally { parent.deleteRecursively() }
    }

    private companion object {
        const val APP_UID: Int = 10234
    }
}
