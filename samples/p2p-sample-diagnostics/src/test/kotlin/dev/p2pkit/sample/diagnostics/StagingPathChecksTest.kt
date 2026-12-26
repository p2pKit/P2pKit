package dev.p2pkit.sample.diagnostics

import dev.p2pkit.core.transfer.durableFileDestination
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking

class StagingPathChecksTest {
    @Test
    fun plainFilesAndDirectoriesPassButMissingAndNonDirectoryAncestorsDoNot() = withInbox { inbox ->
        val payload = File(inbox, "payload").also { it.writeText("keep") }
        assertTrue(isPlainJvmStagingPath(inbox))
        assertTrue(isPlainJvmStagingPath(payload))
        assertFalse(isPlainJvmStagingPath(File(inbox, "missing")))
        assertFalse(isPlainJvmStagingPath(File(payload, "child")))
        assertEquals("keep", payload.readText())
    }

    @Test
    fun canonicalIdentityDoesNotAuthorizeAnActualSymbolicLink() = withInbox { inbox ->
        val target = File(inbox, "target").also { check(it.mkdir()) }
        val link = File(inbox, "link")
        Files.createSymbolicLink(link.toPath(), target.toPath())
        val opaque = CanonicalIdentityFile(link)
        assertEquals(opaque.absoluteFile, opaque.canonicalFile)
        assertTrue(opaque.isDirectory)
        assertFalse(isPlainJvmStagingPath(opaque))
    }

    @Test
    fun originalLinkedAncestorIncludingBeforeDotDotIsRejected() = withInbox { inbox ->
        val target = File(inbox, "target").also { check(it.mkdir()) }
        File(target, "nested").mkdir()
        val link = File(inbox, "link")
        Files.createSymbolicLink(link.toPath(), target.toPath())
        val nested = CanonicalIdentityFile(File(link, "nested"))
        val traversed = CanonicalIdentityFile(File(link, "../target"))
        assertTrue(nested.isDirectory && traversed.isDirectory)
        assertFalse(isPlainJvmStagingPath(nested))
        assertFalse(isPlainJvmStagingPath(traversed))
    }

    @Test
    fun linkedUuidDirectoryNeverAuthorizesDeletingItsExternalContents() = withInbox { inbox ->
        val root = File(inbox, ".p2pkit-transfer-staging-v1").also { check(it.mkdir()) }
        val token = UUID.randomUUID().toString()
        val outside = File(inbox, "not-owned").also { check(it.mkdir()) }
        recorded(outside, token)
        val part = File(outside, ".p2pkit-keep.part").also { it.writeText("keep outside namespace") }
        val link = File(root, token)
        Files.createSymbolicLink(link.toPath(), outside.toPath())
        cleanupStaleTransferPartsOnce(inbox)
        assertEquals("keep outside namespace", part.readText())
        assertTrue(File(outside, "ownership").exists())
        assertTrue(Files.isSymbolicLink(link.toPath()))
    }

    @Test
    fun linkedRecordLeaseOrPartIsNotCleanupAuthority() = withInbox { inbox ->
        val root = File(inbox, ".p2pkit-transfer-staging-v1").also { check(it.mkdir()) }
        for (name in listOf("ownership", "lease", ".p2pkit-linked.part")) {
            val token = UUID.randomUUID().toString()
            val directory = File(root, token).also { check(it.mkdir()) }
            recorded(directory, token)
            val original = File(directory, name)
            if (!original.exists()) original.writeText("linked payload")
            val outside = File(inbox, "outside-$name").also { it.writeBytes(original.readBytes()) }
            check(original.delete())
            Files.createSymbolicLink(original.toPath(), outside.toPath())
            val part = File(directory, ".p2pkit-keep.part").also { it.writeText("keep") }
            TransferStagingOwnership.reconcile(inbox)
            assertEquals("keep", part.readText())
            assertTrue(Files.isSymbolicLink(original.toPath()))
            assertTrue(outside.exists())
        }
    }

    @Test
    fun explicitPlatformInspectorIsUsedForAdmissionAndTerminalCleanup() = withInbox { inbox ->
        runBlocking {
            val seen = mutableSetOf<String>()
            val inspect: (File) -> Boolean = { seen += it.name; isPlainJvmStagingPath(it) }
            val target = File(inbox, "target").also { check(it.createNewFile()) }
            val destination = reservedFileDestination(target, inspect) { file, stage ->
                durableFileDestination(file, stage, 0)
            }
            destination.openSink()
            cleanupStaleTransferPartsOnce(inbox, inspect)
            destination.abort(null)
            assertFalse(target.exists())
            assertTrue("ownership" in seen && "lease" in seen)
            assertTrue(File(inbox, ".p2pkit-transfer-staging-v1").listFiles()!!.isEmpty())
        }
    }

    @Test
    fun failedPlatformInspectionRefusesAdmissionBeforeCreatingTheFactory() = withInbox { inbox ->
        val target = File(inbox, "target").also { check(it.createNewFile()) }
        var factories = 0
        assertFailsWith<IOException> {
            reservedFileDestination(target, { false }) { _, _ -> factories++; error("must not be called") }
        }
        assertEquals(0, factories)
        assertTrue(target.exists())
        assertEquals(listOf(target), inbox.listFiles()!!.toList())
    }

    @Test
    fun windowsAllowsVerifiedVolumeMountPointOnStrictAncestorOnly() = withInbox { inbox ->
        val work = File(inbox, "work")
        val devDrive = File(work, "devdrive")
        val sub = File(devDrive, "sub")
        val part = File(sub, "ownership")
        val mountPath = devDrive.toPath().toAbsolutePath()
        val rootPath = mountPath.root

        // 1. Genuine Windows volume mount point with no drive letter (realFollow == realNoFollow).
        val selfResolvingProbe = FakeJvmStagingPathProbe(
            mountPoint = mountPath,
            mountAttrs = JvmStagingPathAttributes(
                isDirectory = true, isRegularFile = false, isSymbolicLink = false, isOther = true
            ),
            mountStore = "store-devdrive",
            mountRealFollow = mountPath,
            leafPath = part.toPath().toAbsolutePath(),
        )
        assertTrue(isPlainJvmStagingPathWithProbe(part, "Windows 11", selfResolvingProbe))
        assertTrue(isPlainJvmStagingPathWithProbe(sub, "Windows 11", selfResolvingProbe))
        // Non-Windows platforms never accept isOther on any component.
        assertFalse(isPlainJvmStagingPathWithProbe(part, "Linux", selfResolvingProbe))
        assertFalse(isPlainJvmStagingPathWithProbe(part, "Mac OS X", selfResolvingProbe))
        // Volume mount point at the leaf itself is rejected even on Windows.
        assertFalse(isPlainJvmStagingPathWithProbe(devDrive, "Windows 11", selfResolvingProbe))

        // 2. Genuine Windows volume mount point resolving to a volume root (nameCount == 0).
        val rootResolvingProbe = selfResolvingProbe.copy(mountRealFollow = rootPath)
        assertTrue(isPlainJvmStagingPathWithProbe(part, "Windows 11", rootResolvingProbe))

        // 3. Same-volume directory junction (same FileStore as parent) is rejected on Windows.
        val sameVolumeJunction = selfResolvingProbe.copy(mountStore = "store-os")
        assertFalse(isPlainJvmStagingPathWithProbe(part, "Windows 11", sameVolumeJunction))

        // 4. Cross-volume subdirectory junction (realFollow != realNoFollow && nameCount > 0) is rejected.
        val crossVolumeSubdirJunction = selfResolvingProbe.copy(
            mountRealFollow = File(inbox, "other/subdir").toPath().toAbsolutePath()
        )
        assertFalse(isPlainJvmStagingPathWithProbe(part, "Windows 11", crossVolumeSubdirJunction))

        // 5. Symbolic link across a FileStore boundary is still rejected on Windows.
        val crossVolumeSymlink = selfResolvingProbe.copy(
            mountAttrs = JvmStagingPathAttributes(
                isDirectory = true, isRegularFile = false, isSymbolicLink = true, isOther = true
            )
        )
        assertFalse(isPlainJvmStagingPathWithProbe(part, "Windows 11", crossVolumeSymlink))

        // 6. Probe IOException during FileStore check fails closed.
        val throwingProbe = selfResolvingProbe.copy(failFileStore = true)
        assertFalse(isPlainJvmStagingPathWithProbe(part, "Windows 11", throwingProbe))

        // 7. Same-volume junction beneath a verified volume mount point is still rejected.
        val nestedJunction = File(devDrive, "junction")
        val nestedPart = File(nestedJunction, "ownership")
        val nestedJunctionProbe = selfResolvingProbe.copy(
            extraAttrs = mapOf(
                nestedJunction.toPath().toAbsolutePath() to JvmStagingPathAttributes(
                    isDirectory = true, isRegularFile = false, isSymbolicLink = false, isOther = true
                )
            ),
            leafPath = nestedPart.toPath().toAbsolutePath(),
        )
        assertFalse(isPlainJvmStagingPathWithProbe(nestedPart, "Windows 11", nestedJunctionProbe))
    }

    @Test
    fun windowsAllowsRootIsOtherWhileRejectingNonRootReparseAndNonWindowsRootIsOther() = withInbox { inbox ->
        val sub = File(inbox, "sub")
        val part = File(sub, "ownership")
        val partPath = part.toPath().toAbsolutePath()
        val rootPath = partPath.root
        val rootOtherAttrs = JvmStagingPathAttributes(
            isDirectory = true, isRegularFile = false, isSymbolicLink = false, isOther = true
        )

        val rootOtherProbe = FakeJvmStagingPathProbe(
            mountPoint = File(inbox, "unused-mount").toPath().toAbsolutePath(),
            mountAttrs = rootOtherAttrs,
            mountStore = "store-os",
            mountRealFollow = rootPath,
            leafPath = partPath,
            extraAttrs = mapOf(rootPath to rootOtherAttrs),
        )

        // Windows accepts isOther on the filesystem root for descendants (parity with durableFileDestination).
        assertTrue(isPlainJvmStagingPathWithProbe(part, "Windows 11", rootOtherProbe))
        assertTrue(isPlainJvmStagingPathWithProbe(sub, "Windows 11", rootOtherProbe))

        // Non-Windows platforms continue rejecting root.isOther.
        assertFalse(isPlainJvmStagingPathWithProbe(part, "Linux", rootOtherProbe))
        assertFalse(isPlainJvmStagingPathWithProbe(part, "Mac OS X", rootOtherProbe))

        // Root itself with isOther == true is still rejected when used as the leaf path.
        assertFalse(isPlainJvmStagingPathWithProbe(rootPath.toFile(), "Windows 11", rootOtherProbe))

        // Non-root same-volume junction or symlink beneath an isOther root is still rejected on Windows.
        val junction = File(inbox, "junction")
        val junctionPart = File(junction, "ownership")
        val junctionUnderRootOther = rootOtherProbe.copy(
            leafPath = junctionPart.toPath().toAbsolutePath(),
            extraAttrs = mapOf(
                rootPath to rootOtherAttrs,
                junction.toPath().toAbsolutePath() to rootOtherAttrs,
            ),
        )
        assertFalse(isPlainJvmStagingPathWithProbe(junctionPart, "Windows 11", junctionUnderRootOther))

        val symlinkUnderRootOther = rootOtherProbe.copy(
            leafPath = junctionPart.toPath().toAbsolutePath(),
            extraAttrs = mapOf(
                rootPath to rootOtherAttrs,
                junction.toPath().toAbsolutePath() to JvmStagingPathAttributes(
                    isDirectory = true, isRegularFile = false, isSymbolicLink = true, isOther = false
                ),
            ),
        )
        assertFalse(isPlainJvmStagingPathWithProbe(junctionPart, "Windows 11", symlinkUnderRootOther))
    }

    private data class FakeJvmStagingPathProbe(
        val mountPoint: Path,
        val mountAttrs: JvmStagingPathAttributes,
        val mountStore: Any,
        val mountRealFollow: Path,
        val leafPath: Path,
        val extraAttrs: Map<Path, JvmStagingPathAttributes> = emptyMap(),
        val failFileStore: Boolean = false,
    ) : JvmStagingPathProbe {
        override fun readNoFollowAttributes(path: Path): JvmStagingPathAttributes =
            extraAttrs[path] ?: when (path) {
                mountPoint -> mountAttrs
                leafPath -> JvmStagingPathAttributes(
                    isDirectory = false, isRegularFile = true, isSymbolicLink = false, isOther = false
                )
                else -> JvmStagingPathAttributes(
                    isDirectory = true, isRegularFile = false, isSymbolicLink = false, isOther = false
                )
            }

        override fun fileStore(path: Path): Any {
            if (failFileStore && path == mountPoint) throw IOException("simulated FileStore failure")
            return if (path.startsWith(mountPoint)) mountStore else "store-os"
        }

        override fun toRealPath(path: Path, followLinks: Boolean): Path =
            if (followLinks && path == mountPoint) mountRealFollow else path
    }

    private fun recorded(directory: File, token: String) {
        File(directory, "lease").writeText("")
        File(directory, "ownership").writeText("p2pkit-sample-transfer-staging-v1\n$token\n")
    }

    // Real filesystem/NIO, with only java.io canonical spelling modeled like Windows.
    private class CanonicalIdentityFile(file: File) : File(file.absolutePath) {
        override fun getAbsoluteFile(): File = this
        override fun getCanonicalFile(): File = this
    }

    private fun withInbox(block: (File) -> Unit) {
        val inbox = Files.createTempDirectory("p2pkit-no-follow-").toFile().canonicalFile
        try { block(inbox) } finally { check(inbox.deleteRecursively()) }
    }
}
