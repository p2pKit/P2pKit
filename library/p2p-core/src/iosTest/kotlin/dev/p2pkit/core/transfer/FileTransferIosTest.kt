@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package dev.p2pkit.core.transfer

import dev.p2pkit.core.internal.security.sha256
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.runBlocking
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlinx.io.write
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSUUID
import platform.posix.O_CREAT
import platform.posix.O_TRUNC
import platform.posix.O_WRONLY
import platform.posix.S_IRUSR
import platform.posix.S_IWUSR
import platform.posix.close
import platform.posix.open
import platform.posix.stat
import platform.posix.write
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class FileTransferIosTest {

    private fun createTempDir(): String {
        val dir = "${NSTemporaryDirectory()}p2pkit-ios-ft-${NSUUID().UUIDString}"
        assertTrue(
            NSFileManager.defaultManager.createDirectoryAtPath(
                path = dir,
                withIntermediateDirectories = true,
                attributes = null,
                error = null
            )
        )
        return dir
    }

    private fun writeBytesToPath(path: String, bytes: ByteArray) {
        val fd = open(path, O_WRONLY or O_CREAT or O_TRUNC, S_IRUSR or S_IWUSR)
        assertTrue(fd >= 0)
        try {
            if (bytes.isNotEmpty()) {
                bytes.usePinned { pinned ->
                    var offset = 0
                    while (offset < bytes.size) {
                        val written = write(fd, pinned.addressOf(offset), (bytes.size - offset).toULong())
                        assertTrue(written > 0L)
                        offset += written.toInt()
                    }
                }
            }
        } finally {
            close(fd)
        }
    }

    @Test
    fun durableFileDestinationCommitsAtomicallyWithPrivatePermissionsAndSurrogateSafePrefix() = runBlocking {
        val emojiAtBoundary = "${"a".repeat(47)}\uD83D\uDE00.bin"
        val prefix = iosTempPrefix(emojiAtBoundary)
        assertEquals(".p2pkit-${"a".repeat(47)}.", prefix)
        assertFalse(prefix.any { it.isHighSurrogate() || it.isLowSurrogate() })

        val dir = createTempDir()
        try {
            val targetPath = "$dir/$emojiAtBoundary"
            val payload = ByteArray(100_000) { ((it * 19 + 5) and 0xFF).toByte() }
            val destination = durableFileDestination(targetPath, minimumFreeSpaceBytes = 0L)
            try {
                val sink = destination.openSink()
                val buffer = Buffer().apply { write(payload) }
                sink.write(buffer, buffer.size)
                sink.flush()
                destination.commit()
                destination.commit()
                destination.abort(cause = null)
            } finally {
                destination.abort(cause = null)
            }

            val mode = memScoped {
                val info = alloc<stat>()
                assertEquals(0, stat(targetPath, info.ptr))
                info.st_mode.toInt() and 0x1FF
            }
            assertEquals(0x180, mode)

            val prepared = prepareIosFileSource(targetPath)
            assertEquals(payload.size.toLong(), prepared.sizeBytes)
            assertEquals(sha256(payload), prepared.sha256)
            val source = prepared.open()
            val readBack = Buffer()
            try {
                while (source.readAtMostTo(readBack, 65_536L) != -1L) {
                    // drain
                }
            } finally {
                source.close()
            }
            assertContentEquals(payload, readBack.readByteArray())
        } finally {
            NSFileManager.defaultManager.removeItemAtPath(dir, error = null)
        }
    }

    @Test
    fun durableFileDestinationAbortRemovesStagingFileAndEnforcesFreeSpacePreflight() = runBlocking {
        val dir = createTempDir()
        try {
            val targetPath = "$dir/aborted.bin"
            val destination = durableFileDestination(targetPath, minimumFreeSpaceBytes = 0L)
            val sink = destination.openSink()
            val buffer = Buffer().apply { write(byteArrayOf(1, 2, 3, 4)) }
            sink.write(buffer, buffer.size)
            destination.abort(cause = null)
            destination.abort(cause = null)
            assertFalse(NSFileManager.defaultManager.fileExistsAtPath(targetPath))
            val remaining = NSFileManager.defaultManager.contentsOfDirectoryAtPath(dir, error = null).orEmpty()
            assertTrue(remaining.isEmpty())

            val tightDestination = IosDurableFileDestination(
                targetPath = "$dir/tight.bin",
                minimumFreeSpaceBytes = 1024L,
                usableSpaceProvider = { 1500L }
            )
            assertFailsWith<IOException> {
                tightDestination.requireAvailableStorage(expectedSizeBytes = 1000L)
            }
        } finally {
            NSFileManager.defaultManager.removeItemAtPath(dir, error = null)
        }
    }

    @Test
    fun prepareIosFileSourceDetectsInPlaceMutationAndGrowth() {
        val dir = createTempDir()
        try {
            val path = "$dir/source.bin"
            writeBytesToPath(path, byteArrayOf(1, 2, 3, 4))
            val prepared = prepareIosFileSource(path)

            writeBytesToPath(path, byteArrayOf(9, 2, 3, 4))
            assertFailsWith<PreparedSourceChangedException> { prepared.open() }

            writeBytesToPath(path, byteArrayOf(1, 2, 3, 4, 5))
            assertFailsWith<PreparedSourceChangedException> { prepared.open() }
        } finally {
            NSFileManager.defaultManager.removeItemAtPath(dir, error = null)
        }
    }
}
