package dev.p2pkit.sample.android

import android.system.ErrnoException
import android.system.OsConstants
import android.system.StructStat
import android.system.StructTimespec
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.StandardCopyOption
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import kotlinx.io.Buffer
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowLinux

/** Actual default factory and file IO with API35 framework shadows, not ART durability evidence. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], manifest = Config.NONE, shadows = [AndroidIncomingDestinationTest.FileMovingLinux::class])
class AndroidIncomingDestinationTest {
    @Test
    fun defaultFactoryUsesAndroidFacadeAndAbortRetiresOnlyItsOwnedStaging() = runBlocking {
        withDirectory { directory ->
            val existing = File(directory, ".p2pkit-completed.part").also { it.writeText("keep") }
            val prepared = prepareIncomingDestination {
                IncomingFileLocation(uniqueDestination(directory, "incoming.bin"), "test-private")
            }
            try {
                assertAndroidDelegate(prepared)
                val sink = prepared.destination.openSink()
                val buffer = Buffer().apply { write(byteArrayOf(1, 2, 3)) }
                sink.write(buffer, 3)
                sink.flush()
                val parts = directory.walkTopDown().filter { it.isFile && it.name.endsWith(".part") }.toList()
                assertEquals(2, parts.size)
                assertTrue(parts.any { it != existing && it.parentFile != directory })
                cleanupAndroidStaleTransferPartsOnce(directory)
                assertTrue(parts.all { it.exists() }, "live leased staging must survive cleanup")
                prepared.destination.abort(null)
                assertFalse(prepared.location.file.exists())
                assertEquals(listOf(existing), directory.walkTopDown().filter { it.isFile }.toList())
                assertEquals("keep", existing.readText())
            } finally { prepared.destination.abort(null) }
        }
    }

    @Test
    fun defaultFactoryRetainsPublishedBytesWhenHostDirectorySyncIsUnavailable() = runBlocking {
        withDirectory { directory ->
            val prepared = prepareIncomingDestination {
                IncomingFileLocation(uniqueDestination(directory, ".p2pkit-completed.part"), "test-private")
            }
            try {
                assertAndroidDelegate(prepared)
                val bytes = ByteArray(257) { it.toByte() }
                val buffer = Buffer().apply { write(bytes) }
                prepared.destination.openSink().write(buffer, bytes.size.toLong())
                // ShadowLinux cannot open a directory. The real Android destination must report
                // that missing durability barrier, not claim a successful commit. Rename already
                // happened: abort must preserve the published bytes despite this terminal error.
                val failure = assertFailsWith<ErrnoException> { prepared.destination.commit() }
                assertEquals(OsConstants.EIO, failure.errno)
                assertTrue(failure.message.orEmpty().startsWith("open failed"))
                assertContentEquals(bytes, prepared.location.file.readBytes())
                prepared.destination.abort(null)
                cleanupAndroidStaleTransferPartsOnce(directory)
                assertContentEquals(bytes, prepared.location.file.readBytes())
                assertEquals(listOf(prepared.location.file), directory.walkTopDown().filter { it.isFile }.toList())
            } finally { prepared.destination.abort(null) }
        }
    }

    @Test
    fun androidAdapterRejectsRealLinksAndOriginalLinkedAncestors() = runBlocking {
        withDirectory { directory ->
            val target = File(directory, "target").also { check(it.mkdir()) }
            val file = File(target, "file").also { it.writeText("keep") }
            val link = File(directory, "link")
            Files.createSymbolicLink(link.toPath(), target.toPath())
            assertTrue(isPlainAndroidStagingPath(target))
            assertTrue(isPlainAndroidStagingPath(file))
            assertFalse(isPlainAndroidStagingPath(link))
            assertFalse(isPlainAndroidStagingPath(File(link, "file")))
            assertFalse(isPlainAndroidStagingPath(File(link, "../target")))
            assertFalse(isPlainAndroidStagingPath(File(file, "child")))
            assertFalse(isPlainAndroidStagingPath(File(directory, "missing")))
            assertEquals("keep", file.readText())
        }
    }

    @Test
    fun androidCleanupRefusesLinkedNamespaceWithoutTouchingItsReferent() = runBlocking {
        withDirectory { directory ->
            val outside = File(directory, "outside").also { check(it.mkdir()) }
            val payload = File(outside, ".p2pkit-keep.part").also { it.writeText("keep") }
            val root = File(directory, ".p2pkit-transfer-staging-v1")
            Files.createSymbolicLink(root.toPath(), outside.toPath())
            assertFailsWith<IOException> { cleanupAndroidStaleTransferPartsOnce(directory) }
            assertEquals("keep", payload.readText())
            assertTrue(FileMovingLinux.seen.any { it == root.path })
        }
    }

    @Test
    fun actualDefaultFactoryAndTerminalCleanupUseExplicitAndroidInspector() = runBlocking {
        withDirectory { directory ->
            val prepared = prepareIncomingDestination {
                IncomingFileLocation(uniqueDestination(directory, "target"), "test-private")
            }
            try {
                prepared.destination.openSink()
                cleanupAndroidStaleTransferPartsOnce(directory)
                prepared.destination.abort(null)
                assertFalse(prepared.location.file.exists())
                assertTrue(FileMovingLinux.seen.any { File(it).name == "ownership" })
                assertTrue(FileMovingLinux.seen.any { File(it).name == "lease" })
            } finally { prepared.destination.abort(null) }
        }
    }

    @Test
    fun androidStagingPathToleratesSelinuxEaccesOnRestrictedSystemParentsAboveOwnedAppDir() {
        val appUid = 10234
        val dirOwned = AndroidStagingLstatResult.Entry(
            isDirectory = true, isRegularFile = false, isSymlink = false, uid = appUid
        )
        val fileOwned = AndroidStagingLstatResult.Entry(
            isDirectory = false, isRegularFile = true, isSymlink = false, uid = appUid
        )
        val systemDir = AndroidStagingLstatResult.Entry(
            isDirectory = true, isRegularFile = false, isSymlink = false, uid = 1000
        )

        val userZeroEntries = mapOf(
            "/data/user/0/dev.p2pkit.sample.android/files/incoming/ownership" to fileOwned,
            "/data/user/0/dev.p2pkit.sample.android/files/incoming" to dirOwned,
            "/data/user/0/dev.p2pkit.sample.android/files" to dirOwned,
            "/data/user/0/dev.p2pkit.sample.android" to dirOwned,
            "/data/user/0" to AndroidStagingLstatResult.PermissionDenied,
            "/data/user" to AndroidStagingLstatResult.PermissionDenied,
            "/data" to AndroidStagingLstatResult.PermissionDenied,
            "/" to AndroidStagingLstatResult.PermissionDenied,
        )
        assertTrue(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user/0/dev.p2pkit.sample.android/files/incoming/ownership"),
                currentUid = { appUid },
                lstat = { userZeroEntries[it.path] ?: AndroidStagingLstatResult.Failed },
            )
        )
        assertTrue(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user/0/dev.p2pkit.sample.android"),
                currentUid = { appUid },
                lstat = { userZeroEntries[it.path] ?: AndroidStagingLstatResult.Failed },
            )
        )

        val multiUserDeEntries = mapOf(
            "/data/user_de/10/dev.p2pkit.sample.android/files/part" to fileOwned,
            "/data/user_de/10/dev.p2pkit.sample.android/files" to dirOwned,
            "/data/user_de/10/dev.p2pkit.sample.android" to dirOwned,
            "/data/user_de/10" to systemDir,
            "/data/user_de" to AndroidStagingLstatResult.PermissionDenied,
            "/data" to AndroidStagingLstatResult.PermissionDenied,
            "/" to systemDir,
        )
        assertTrue(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user_de/10/dev.p2pkit.sample.android/files/part"),
                currentUid = { appUid },
                lstat = { multiUserDeEntries[it.path] ?: AndroidStagingLstatResult.Failed },
            )
        )
    }

    @Test
    fun androidStagingPathRejectsEaccesWithoutOwnedAppDirOrOnUnrecognizedParentsOrSymlinks() {
        val appUid = 10234
        val otherUid = 10999
        val dirOwned = AndroidStagingLstatResult.Entry(
            isDirectory = true, isRegularFile = false, isSymlink = false, uid = appUid
        )
        val dirOther = AndroidStagingLstatResult.Entry(
            isDirectory = true, isRegularFile = false, isSymlink = false, uid = otherUid
        )
        val fileOwned = AndroidStagingLstatResult.Entry(
            isDirectory = false, isRegularFile = true, isSymlink = false, uid = appUid
        )
        val symlinkOwned = AndroidStagingLstatResult.Entry(
            isDirectory = false, isRegularFile = false, isSymlink = true, uid = appUid
        )

        // 1. Other app's directory (uid != currentUid) must not authorize tolerating EACCES.
        val unownedEntries = mapOf(
            "/data/user/0/other.app/files/part" to fileOwned,
            "/data/user/0/other.app/files" to dirOther,
            "/data/user/0/other.app" to dirOther,
            "/data/user/0" to AndroidStagingLstatResult.PermissionDenied,
            "/data/user" to AndroidStagingLstatResult.PermissionDenied,
            "/data" to AndroidStagingLstatResult.PermissionDenied,
            "/" to AndroidStagingLstatResult.PermissionDenied,
        )
        assertFalse(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user/0/other.app/files/part"),
                currentUid = { appUid },
                lstat = { unownedEntries[it.path] ?: AndroidStagingLstatResult.Failed },
            )
        )

        // 2. Regular file directly under /data/user/0 (no verified owned app dir) is rejected.
        assertFalse(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user/0/part"),
                currentUid = { appUid },
                lstat = {
                    if (it.path == "/data/user/0/part") fileOwned else AndroidStagingLstatResult.PermissionDenied
                },
            )
        )

        // 3. EACCES on the leaf itself is never tolerated.
        assertFalse(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user/0"),
                currentUid = { appUid },
                lstat = { AndroidStagingLstatResult.PermissionDenied },
            )
        )

        // 4. Unrecognized parents (/data/data, /data/user/abc, /tmp, app dir itself) reject EACCES.
        for (deniedParent in listOf(
            "/data/data/dev.p2pkit.sample.android/files/part",
            "/data/user/abc/dev.p2pkit.sample.android/files/part",
            "/tmp/dev.p2pkit.sample.android/files/part",
        )) {
            assertFalse(
                isPlainAndroidStagingPathWithProbe(
                    File(deniedParent),
                    currentUid = { appUid },
                    lstat = { path ->
                        when {
                            path.path == deniedParent -> fileOwned
                            path.path.endsWith("/files") || path.path.endsWith("/dev.p2pkit.sample.android") -> dirOwned
                            else -> AndroidStagingLstatResult.PermissionDenied
                        }
                    },
                ),
                "Expected rejection for unrecognized EACCES parent in $deniedParent",
            )
        }

        // 5. EACCES on the app dir itself (not a system parent) is rejected.
        assertFalse(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user/0/dev.p2pkit.sample.android/files/part"),
                currentUid = { appUid },
                lstat = { path ->
                    when (path.path) {
                        "/data/user/0/dev.p2pkit.sample.android/files/part" -> fileOwned
                        "/data/user/0/dev.p2pkit.sample.android/files" -> dirOwned
                        else -> AndroidStagingLstatResult.PermissionDenied
                    }
                },
            )
        )

        // 6. Non-EACCES failure on /data/user/0 fails closed.
        assertFalse(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user/0/dev.p2pkit.sample.android/files/part"),
                currentUid = { appUid },
                lstat = { path ->
                    when (path.path) {
                        "/data/user/0/dev.p2pkit.sample.android/files/part" -> fileOwned
                        "/data/user/0/dev.p2pkit.sample.android/files",
                        "/data/user/0/dev.p2pkit.sample.android" -> dirOwned
                        "/data/user/0" -> AndroidStagingLstatResult.Failed
                        else -> AndroidStagingLstatResult.PermissionDenied
                    }
                },
            )
        )

        // 7. Symlink beneath /data/user/0 is rejected even above owned dir and restricted parents.
        assertFalse(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user/0/dev.p2pkit.sample.android/link/part"),
                currentUid = { appUid },
                lstat = { path ->
                    when (path.path) {
                        "/data/user/0/dev.p2pkit.sample.android/link/part" -> fileOwned
                        "/data/user/0/dev.p2pkit.sample.android/link" -> symlinkOwned
                        "/data/user/0/dev.p2pkit.sample.android" -> dirOwned
                        else -> AndroidStagingLstatResult.PermissionDenied
                    }
                },
            )
        )

        // 8. Raw `..` traversal is rejected before tolerating any restricted parent.
        assertFalse(
            isPlainAndroidStagingPathWithProbe(
                File("/data/user/0/dev.p2pkit.sample.android/files/../files"),
                currentUid = { appUid },
                lstat = { dirOwned },
            )
        )
    }

    private fun assertAndroidDelegate(prepared: PreparedIncomingDestination) {
        // The wrapper is real: no injected destination or stand-in platform factory.
        val field = prepared.destination.javaClass.getDeclaredField("delegate")
        field.isAccessible = true
        assertEquals("dev.p2pkit.core.transfer.AndroidDurableFileDestination",
            field.get(prepared.destination).javaClass.name)
    }

    private suspend fun withDirectory(block: suspend (File) -> Unit) {
        val directory = Files.createTempDirectory("android-real-destination-").toFile().canonicalFile
        FileMovingLinux.seen.clear()
        try { block(directory) } finally { check(directory.deleteRecursively()) }
    }

    /** Host syscall seams: API35 rename is a no-op; default ShadowLinux.lstat incorrectly follows links. */
    @Implements(className = "libcore.io.Linux", isInAndroidSdk = false)
    class FileMovingLinux : ShadowLinux() {
        @Implementation
        protected fun rename(oldPath: String, newPath: String) {
            Files.move(File(oldPath).toPath(), File(newPath).toPath(),
                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        }

        @Implementation
        protected override fun lstat(path: String): StructStat {
            seen += path
            val attrs = try {
                Files.readAttributes(File(path).toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: IOException) {
                throw ErrnoException("lstat", OsConstants.ENOENT)
            }
            val mode = when {
                attrs.isSymbolicLink -> OsConstants.S_IFLNK
                attrs.isDirectory -> OsConstants.S_IFDIR
                attrs.isRegularFile -> OsConstants.S_IFREG
                else -> OsConstants.S_IFIFO
            }
            val time = StructTimespec(0, 0)
            return StructStat(0, 0, mode, 1, 0, 0, 0, attrs.size(), time, time, time, 0, 0)
        }

        companion object {
            val seen: MutableList<String> = mutableListOf()
        }
    }
}
