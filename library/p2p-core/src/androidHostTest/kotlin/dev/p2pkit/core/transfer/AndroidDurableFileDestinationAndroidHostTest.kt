package dev.p2pkit.core.transfer

import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import kotlinx.io.Buffer

/** Real staging streams and publication, with Android syscalls replaced at their host boundary. */
class AndroidDurableFileDestinationAndroidHostTest {
    @Test
    fun directoryFsyncFailureRemainsPrimaryAndCommitRetriesOnlyDirectoryPhase() = runBlocking {
        withTempDirectory("p2pkit-android-directory-retry-") { directory ->
            val target = File(directory, "received.bin").also { it.writeText("existing") }
            val payload = byteArrayOf(4, 5, 6)
            val events = mutableListOf<String>()
            val fsyncFailure = IOException("injected directory fsync failure")
            val closeFailure = IOException("injected directory close failure")
            var failFirstAttempt = true
            val destination = destinationWithHostDirectoryOperations(
                target = target,
                events = events,
                fsync = { if (failFirstAttempt) throw fsyncFailure },
                close = {
                    if (failFirstAttempt) {
                        failFirstAttempt = false
                        throw closeFailure
                    }
                }
            )
            try {
                val sink = destination.openSink()
                val buffer = Buffer().apply { write(payload) }
                sink.write(buffer, buffer.size)

                val failure = assertFailsWith<IOException> { destination.commit() }
                assertSame(fsyncFailure, failure)
                assertEquals(listOf(closeFailure), failure.suppressedExceptions)
                assertContentEquals(payload, target.readBytes())
                assertEquals(listOf("rename", "open", "fsync", "close"), events)

                destination.commit()
                destination.commit()
                assertEquals(listOf("rename", "open", "fsync", "close", "open", "fsync", "close"), events)
                assertEquals(listOf(target.name), directory.list()?.sorted())
            } finally {
                destination.abort(cause = null)
            }
            assertContentEquals(payload, target.readBytes())
        }
    }

    @Test
    fun directoryCloseOnlyFailureSurfacesAndAbortNeverDeletesPublishedTarget() = runBlocking {
        withTempDirectory("p2pkit-android-directory-close-") { directory ->
            val target = File(directory, "received.bin").also { it.writeText("existing") }
            val payload = byteArrayOf(7, 8, 9)
            val events = mutableListOf<String>()
            val closeFailure = IOException("injected directory close failure")
            val destination = destinationWithHostDirectoryOperations(
                target = target,
                events = events,
                close = { throw closeFailure }
            )
            try {
                val sink = destination.openSink()
                val buffer = Buffer().apply { write(payload) }
                sink.write(buffer, buffer.size)

                val failure = assertFailsWith<IOException> { destination.commit() }
                assertSame(closeFailure, failure)
                assertTrue(failure.suppressedExceptions.isEmpty())
                assertContentEquals(payload, target.readBytes())

                destination.abort(cause = null)
                destination.abort(cause = null)
                assertFailsWith<IllegalStateException> { destination.commit() }
                assertEquals(listOf("rename", "open", "fsync", "close"), events)
                assertEquals(listOf(target.name), directory.list()?.sorted())
                assertContentEquals(payload, target.readBytes())
            } finally {
                destination.abort(cause = null)
            }
        }
    }

    @Test
    fun tempPrefixPreservesUtf16SurrogateBoundaryAndAtomicStagingRetriesEexist() = runBlocking {
        val emojiAtBoundary = "${"a".repeat(47)}\uD83D\uDE00.bin"
        val prefix = tempPrefix(emojiAtBoundary)
        assertEquals(".p2pkit-${"a".repeat(47)}.", prefix)
        assertFalse(prefix.any { it.isHighSurrogate() || it.isLowSurrogate() })
        assertEquals(
            ".p2pkit-a_b_c_d_e_f_g_h_i_j_k_l_.",
            tempPrefix("a/b\\c:d*e?f\"g<h>i|j\u0000k\nl\u007F")
        )
        assertEquals(".p2pkit-a_b_c.", tempPrefix("a\uD83Db\uDE00c"))
        assertEquals(".p2pkit-doc-\uD83D\uDE00.bin.", tempPrefix("doc-\uD83D\uDE00.bin"))
        assertEquals(".p2pkit-file.", tempPrefix(""))

        withTempDirectory("p2pkit-android-atomic-open-") { directory ->
            var attempts = 0
            val modes = mutableListOf<Int>()
            val existingError = IOException("EEXIST")
            val (staging, stream) = createAndOpenAndroidStagingFile(
                stagingParent = directory,
                targetName = "received.bin",
                openExclusive = { path, mode ->
                    attempts += 1
                    modes += mode
                    if (attempts == 1) throw existingError
                    assertTrue(File(path).createNewFile())
                    FileDescriptor()
                },
                wrapDescriptor = { FileOutputStream(File(directory, "wrapped-$attempts.part"), false) },
                isAlreadyExists = { it === existingError }
            )
            stream.close()
            assertEquals(2, attempts)
            assertEquals(listOf(0x180, 0x180), modes)
            assertTrue(staging.name.startsWith(".p2pkit-received.bin.") && staging.name.endsWith(".part"))
        }
    }

    @Test
    fun stagingPermissionsAreAppliedBeforeOpeningPayloadStream() = runBlocking {
        withTempDirectory("p2pkit-android-permissions-") { directory ->
            val target = File(directory, "received.bin")
            val events = mutableListOf<String>()
            val destination = AndroidDurableFileDestination(
                target = target,
                lstat = ::hostAndroidLstat,
                chmod = { path, mode ->
                    events += "chmod"
                    chmodForHost(path, mode)
                },
                openStream = { staging ->
                    events += "open"
                    assertEquals(listOf("chmod", "open"), events)
                    val store = Files.getFileStore(directory.toPath())
                    assertEquals(store, Files.getFileStore(staging.toPath()))
                    if (store.supportsFileAttributeView(PosixFileAttributeView::class.java)) {
                        assertEquals(
                            PosixFilePermissions.fromString("rw-------"),
                            Files.getPosixFilePermissions(staging.toPath())
                        )
                    }
                    FileOutputStream(staging, false)
                }
            )
            try {
                val sink = destination.openSink()
                val buffer = Buffer().apply { write(byteArrayOf(1, 2, 3)) }
                sink.write(buffer, buffer.size)
                assertFalse(target.exists())
                assertEquals(1, directory.listFiles().orEmpty().size)
                assertEquals(listOf("chmod", "open"), events)
            } finally {
                destination.abort(cause = null)
            }
            assertTrue(directory.listFiles().isNullOrEmpty())
        }
    }

    @Test
    fun rejectedStagingPermissionsNeverOpenPayloadAndRetainCleanupOwnership() = runBlocking {
        withTempDirectory("p2pkit-android-permission-failure-") { directory ->
            val target = File(directory, "received.bin").also { it.writeText("existing") }
            val chmodFailure = IOException("injected chmod failure")
            var openAttempts = 0
            val destination = AndroidDurableFileDestination(
                target = target,
                lstat = ::hostAndroidLstat,
                chmod = { path, mode ->
                    assertEquals(0x180, mode)
                    assertTrue(File(path).isFile)
                    throw chmodFailure
                },
                openStream = {
                    openAttempts += 1
                    FileOutputStream(it, false)
                }
            )

            assertSame(chmodFailure, assertFailsWith<IOException> { destination.openSink() })
            assertEquals(0, openAttempts)
            assertEquals(0L, directory.listFiles().orEmpty().single { it.extension == "part" }.length())
            assertFailsWith<IllegalStateException> { destination.openSink() }
            assertFailsWith<IllegalStateException> { destination.commit() }
            destination.abort(cause = null)
            destination.abort(cause = null)

            assertEquals("existing", target.readText())
            assertEquals(listOf(target.name), directory.list()?.sorted())
        }
    }

    @Test
    fun abortBeforeOpenLeavesNoStagingAndPreservesTarget() = runBlocking {
        withTempDirectory("p2pkit-android-unused-") { directory ->
            val target = File(directory, "received.bin").also { it.writeText("existing") }
            val destination = AndroidDurableFileDestination(target, lstat = ::hostAndroidLstat)

            assertEquals(listOf(target.name), directory.list()?.sorted())
            destination.abort(cause = null)
            destination.abort(cause = null)

            assertFailsWith<IllegalStateException> { destination.openSink() }
            assertFailsWith<IllegalStateException> { destination.commit() }
            assertEquals("existing", target.readText())
            assertEquals(listOf(target.name), directory.list()?.sorted())
        }
    }

    @Test
    fun failedOpenRetainsStagingUntilAbort() = runBlocking {
        withTempDirectory("p2pkit-android-open-failure-") { directory ->
            val target = File(directory, "received.bin").also { it.writeText("existing") }
            val openFailure = IOException("injected staging open failure")
            var openAttempts = 0
            val destination = AndroidDurableFileDestination(
                target = target,
                lstat = ::hostAndroidLstat,
                chmod = ::chmodForHost,
                openStream = {
                    openAttempts += 1
                    assertTrue(it.isFile)
                    throw openFailure
                }
            )

            assertEquals(listOf(target.name), directory.list()?.sorted())
            assertSame(openFailure, assertFailsWith<IOException> { destination.openSink() })
            assertTrue(directory.listFiles().orEmpty().any { it.extension == "part" })
            assertFailsWith<IllegalStateException> { destination.openSink() }
            assertFailsWith<IllegalStateException> { destination.commit() }
            destination.abort(cause = null)
            destination.abort(cause = null)

            assertEquals(1, openAttempts)
            assertEquals("existing", target.readText())
            assertEquals(listOf(target.name), directory.list()?.sorted())
        }
    }

    @Test
    fun capacityPreflightRetainsConfiguredFreeSpace() = runBlocking {
        withTempDirectory("p2pkit-android-capacity-") { directory ->
            val accepted = AndroidDurableFileDestination(
                target = File(directory, "accepted.bin"),
                lstat = ::hostAndroidLstat,
                chmod = ::chmodForHost,
                usableSpace = { 9L },
                minimumFreeSpaceBytes = 5L
            )
            val rejected = AndroidDurableFileDestination(
                target = File(directory, "rejected.bin"),
                lstat = ::hostAndroidLstat,
                chmod = ::chmodForHost,
                usableSpace = { 9L },
                minimumFreeSpaceBytes = 5L
            )

            accepted.requireAvailableStorage(4L)
            val failure = assertFailsWith<IOException> {
                rejected.requireAvailableStorage(5L)
            }

            assertTrue(failure.message.orEmpty().contains("Insufficient usable space"))
            assertTrue(directory.listFiles().isNullOrEmpty(), "preflight must not create staging files")
            accepted.abort(cause = null)
            rejected.abort(cause = null)
            assertTrue(directory.listFiles().isNullOrEmpty())
        }
    }

    @Test
    fun abortReportsAllFailuresAndRetriesOnlyIncompleteCleanup() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-android-abort-retry-").toFile()
        try {
            val target = File(directory, "received.bin").also { it.writeText("existing") }
            val closeFailure = IOException("injected sink close failure")
            var closeAttempts = 0
            var deleteAttempts = 0
            val destination = AndroidDurableFileDestination(
                target = target,
                lstat = ::hostAndroidLstat,
                chmod = ::chmodForHost,
                closeSink = { opened ->
                    closeAttempts += 1
                    if (closeAttempts == 1) throw closeFailure
                    opened.close()
                },
                deleteTemp = { staging ->
                    deleteAttempts += 1
                    if (deleteAttempts == 1) false else staging.delete()
                }
            )
            val sink = destination.openSink()
            val buffer = Buffer().apply { write(byteArrayOf(1, 2, 3, 4)) }
            sink.write(buffer, buffer.size)

            val failure = assertFailsWith<IOException> { destination.abort(cause = null) }

            assertTrue(failure.message.orEmpty().contains("staging sink close"))
            assertTrue(failure.message.orEmpty().contains("staging file deletion"))
            assertSame(closeFailure, failure.cause)
            assertEquals(1, failure.suppressedExceptions.size)
            assertTrue(failure.suppressedExceptions.single().message.orEmpty().contains("still exists"))
            assertEquals(1, closeAttempts)
            assertEquals(1, deleteAttempts)
            assertTrue(directory.listFiles().orEmpty().any { it.extension == "part" })
            assertFailsWith<IllegalStateException> { destination.commit() }

            destination.abort(cause = null)
            destination.abort(cause = null)

            assertEquals(2, closeAttempts)
            assertEquals(2, deleteAttempts)
            assertEquals("existing", target.readText())
            assertEquals(listOf(target.name), directory.list()?.sorted())
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun successfulCloseIsNotRepeatedWhenOnlyDeletionNeedsRetry() = runBlocking {
        withTempDirectory("p2pkit-android-delete-retry-") { directory ->
            val target = File(directory, "received.bin")
            var closeAttempts = 0
            var deleteAttempts = 0
            val destination = AndroidDurableFileDestination(
                target = target,
                lstat = ::hostAndroidLstat,
                chmod = ::chmodForHost,
                closeSink = { opened ->
                    closeAttempts += 1
                    opened.close()
                },
                deleteTemp = { staging ->
                    deleteAttempts += 1
                    if (deleteAttempts == 1) false else staging.delete()
                }
            )
            destination.openSink()

            assertFailsWith<IOException> { destination.abort(cause = null) }
            assertEquals(1, closeAttempts)
            assertEquals(1, deleteAttempts)

            destination.abort(cause = null)
            assertEquals(1, closeAttempts)
            assertEquals(2, deleteAttempts)
            assertTrue(directory.listFiles().isNullOrEmpty())
        }
    }

    @Test
    fun successfulDeletionIsNotRepeatedWhenOnlyCloseNeedsRetry() = runBlocking {
        withTempDirectory("p2pkit-android-close-retry-") { directory ->
            val target = File(directory, "received.bin")
            val closeFailure = IOException("injected sink close failure")
            var closeAttempts = 0
            var deleteAttempts = 0
            val destination = AndroidDurableFileDestination(
                target = target,
                lstat = ::hostAndroidLstat,
                chmod = ::chmodForHost,
                closeSink = { opened ->
                    closeAttempts += 1
                    // Release the handle before reporting failure so deletion is real on Windows too.
                    opened.close()
                    if (closeAttempts == 1) throw closeFailure
                },
                deleteTemp = { staging ->
                    deleteAttempts += 1
                    staging.delete()
                }
            )
            val sink = destination.openSink()
            try {
                val failure = assertFailsWith<IOException> { destination.abort(cause = null) }
                assertSame(closeFailure, failure.cause)
                assertEquals(0, failure.suppressedExceptions.size)
                assertEquals(1, closeAttempts)
                assertEquals(1, deleteAttempts)
                assertTrue(directory.listFiles().isNullOrEmpty())

                destination.abort(cause = null)
                assertEquals(2, closeAttempts)
                assertEquals(1, deleteAttempts)
            } finally {
                sink.close()
            }
        }
    }

    private fun destinationWithHostDirectoryOperations(
        target: File,
        events: MutableList<String>,
        fsync: () -> Unit = {},
        close: () -> Unit = {}
    ): AndroidDurableFileDestination {
        var descriptor: FileDescriptor? = null
        return AndroidDurableFileDestination(
            target = target,
            lstat = ::hostAndroidLstat,
            chmod = ::chmodForHost,
            rename = { staging, published ->
                events += "rename"
                Files.move(
                    File(staging).toPath(),
                    File(published).toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            },
            openDirectory = { path ->
                events += "open"
                assertEquals(assertNotNull(target.parentFile).absolutePath, path)
                assertNull(descriptor)
                FileDescriptor().also { descriptor = it }
            },
            fsyncDirectory = {
                events += "fsync"
                assertSame(descriptor, it)
                fsync()
            },
            closeDirectory = {
                events += "close"
                assertSame(descriptor, it)
                descriptor = null
                close()
            }
        )
    }

    private fun chmodForHost(path: String, mode: Int) {
        assertEquals(0x180, mode, "Android must request owner-only read/write before payload open")
        val staging = File(path).toPath()
        assertTrue(Files.isRegularFile(staging))
        // This host fixture cannot execute android.system.Os. On POSIX hosts,
        // apply the requested mode so the file-backed state machine sees real permissions.
        if (Files.getFileStore(staging).supportsFileAttributeView(PosixFileAttributeView::class.java)) {
            Files.setPosixFilePermissions(staging, PosixFilePermissions.fromString("rw-------"))
        }
    }

    @Test
    fun openAndroidDirectoryForSyncVerifiesDirectoryAndClosesOnFailure() {
        val opened = FileDescriptor()
        var closeCount = 0
        val returned = openAndroidDirectoryForSync(
            path = "/fake/dir",
            openFd = { opened },
            isDirectoryFd = { true },
            closeFd = { closeCount += 1 },
        )
        assertSame(opened, returned)
        assertEquals(0, closeCount)

        val closeFailure = IOException("injected close failure")
        var closedNonDir = false
        val notDirError = assertFailsWith<IOException> {
            openAndroidDirectoryForSync(
                path = "/fake/file",
                openFd = { opened },
                isDirectoryFd = { false },
                closeFd = { fd ->
                    assertSame(opened, fd)
                    closedNonDir = true
                    throw closeFailure
                },
            )
        }
        assertTrue(closedNonDir)
        assertTrue(notDirError.message.orEmpty().contains("not a directory"))
        assertEquals(listOf(closeFailure), notDirError.suppressedExceptions)

        val fstatFailure = IOException("injected fstat failure")
        var closedOnFstatError = false
        val propagated = assertFailsWith<IOException> {
            openAndroidDirectoryForSync(
                path = "/fake/broken",
                openFd = { opened },
                isDirectoryFd = { throw fstatFailure },
                closeFd = { fd ->
                    assertSame(opened, fd)
                    closedOnFstatError = true
                },
            )
        }
        assertSame(fstatFailure, propagated)
        assertTrue(closedOnFstatError)
    }

    @Test
    fun durableFileDestinationRejectsPreexistingSymlinkBrokenSymlinkAndDirectoryTarget() = runBlocking {
        withTempDirectory("p2pkit-android-unsafe-target-") { directory ->
            val realFile = File(directory, "real.bin").also { it.writeText("keep") }
            val symlinkTarget = File(directory, "target-link")
            Files.createSymbolicLink(symlinkTarget.toPath(), realFile.toPath())
            assertFailsWith<IllegalArgumentException> {
                AndroidDurableFileDestination(symlinkTarget, lstat = ::hostAndroidLstat)
            }

            val brokenLink = File(directory, "broken-link")
            Files.createSymbolicLink(brokenLink.toPath(), File(directory, "missing.bin").toPath())
            assertFailsWith<IllegalArgumentException> {
                AndroidDurableFileDestination(brokenLink, lstat = ::hostAndroidLstat)
            }

            val dirTarget = File(directory, "subdir").also { check(it.mkdir()) }
            assertFailsWith<IllegalArgumentException> {
                AndroidDurableFileDestination(dirTarget, lstat = ::hostAndroidLstat)
            }
            assertEquals("keep", realFile.readText())
        }
    }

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

    private inline fun withTempDirectory(prefix: String, block: (File) -> Unit) {
        val directory = Files.createTempDirectory(prefix).toFile()
        try {
            block(directory)
        } finally {
            directory.deleteRecursively()
        }
    }
}
