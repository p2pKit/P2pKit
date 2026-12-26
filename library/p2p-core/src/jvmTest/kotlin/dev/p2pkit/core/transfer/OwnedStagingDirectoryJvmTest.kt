package dev.p2pkit.core.transfer

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import kotlinx.io.Buffer

class OwnedStagingDirectoryJvmTest {
    @Test
    fun publicOverloadPublishesAtomicallyFromDistinctSameFilesystemDirectory() = runBlocking {
        withDirectories { parent, stage ->
            val target = File(parent, "target.bin").also { it.writeText("old") }
            val destination = durableFileDestination(target, stage, 0)
            val payload = byteArrayOf(1, 3, 5, 7)
            val buffer = Buffer().apply { write(payload) }
            destination.openSink().write(buffer, buffer.size)
            assertEquals("old", target.readText(), "staging must not alter the reserved target")
            assertEquals(1, stage.listFiles()!!.size)
            assertEquals(Files.getFileStore(parent.toPath()), Files.getFileStore(stage.toPath()))
            destination.commit()
            destination.abort(null)
            assertContentEquals(payload, target.readBytes())
            assertTrue(stage.listFiles()!!.isEmpty())
        }
    }

    @Test
    fun failedSourceDirectoryBarrierRetainsPublishedFileAndRetriesBothBarriers() = runBlocking {
        withDirectories { parent, stage ->
            val events = mutableListOf<File>()
            var failStage = true
            val target = File(parent, "target.bin")
            val destination = JvmDurableFileDestination(target, stagingDirectory = stage,
                operatingSystemName = "Linux", syncDirectory = {
                    events += it
                    if (it == stage && failStage) {
                        failStage = false
                        throw IOException("injected staging directory sync failure")
                    }
                })
            val buffer = Buffer().apply { write(byteArrayOf(8, 9)) }
            destination.openSink().write(buffer, buffer.size)
            assertFailsWith<IOException> { destination.commit() }
            assertContentEquals(byteArrayOf(8, 9), target.readBytes())
            destination.commit()
            destination.abort(null)
            assertEquals(listOf(parent, stage, parent, stage), events)
            assertContentEquals(byteArrayOf(8, 9), target.readBytes())
        }
    }

    @Test
    fun abortRemovesOnlyOwnedPartAndNeverDeletesExistingTarget() = runBlocking {
        withDirectories { parent, stage ->
            val target = File(parent, "target.bin").also { it.writeText("prior") }
            val destination = durableFileDestination(target, stage, 0)
            destination.openSink()
            destination.abort(null)
            assertEquals("prior", target.readText())
            assertTrue(stage.listFiles()!!.isEmpty())
        }
    }

    @Test
    fun symbolicLinkStagingIsRejectedBeforeOpeningPayload() = withDirectories { parent, stage ->
        val link = File(parent, "stage-link")
        Files.createSymbolicLink(link.toPath(), stage.toPath())
        assertFailsWith<IllegalArgumentException> { durableFileDestination(File(parent, "target"), link, 0) }
        assertTrue(stage.listFiles()!!.isEmpty())
    }

    @Test
    fun symbolicLinkIsRejectedEvenWhenCanonicalizationPreservesItsSpelling() = withDirectories { parent, stage ->
        val link = File(parent, "stage-link")
        Files.createSymbolicLink(link.toPath(), stage.toPath())
        assertTrue(Files.isSymbolicLink(link.toPath()))
        val directory = CanonicalIdentityFile(link)
        assertEquals(directory, directory.canonicalFile)
        assertFailsWith<IllegalArgumentException> { durableFileDestination(File(parent, "target"), directory, 0) }
        assertTrue(stage.listFiles()!!.isEmpty())
    }

    @Test
    fun symbolicLinkAncestorIsRejectedBeforeOpeningPayload() = withDirectories { parent, stage ->
        val nested = File(stage, "nested").also { check(it.mkdir()) }
        val link = File(parent, "stage-link")
        Files.createSymbolicLink(link.toPath(), stage.toPath())
        val directory = CanonicalIdentityFile(File(link, nested.name))
        assertTrue(directory.isDirectory)
        assertFailsWith<IllegalArgumentException> { durableFileDestination(File(parent, "target"), directory, 0) }
        assertTrue(nested.listFiles()!!.isEmpty())
    }

    @Test
    fun symbolicLinkBeforeParentTraversalIsNotNormalizedAway() = withDirectories { parent, stage ->
        val link = File(parent, "stage-link")
        Files.createSymbolicLink(link.toPath(), stage.toPath())
        val directory = CanonicalIdentityFile(File(link, "../${stage.name}"))
        assertTrue(directory.isDirectory)
        assertFailsWith<IllegalArgumentException> { durableFileDestination(File(parent, "target"), directory, 0) }
        assertTrue(stage.listFiles()!!.isEmpty())
    }

    @Test
    fun preexistingSymlinkBrokenSymlinkDirectoryAndSpecialTargetAreRejected() = withDirectories { parent, stage ->
        val realFile = File(parent, "real.bin").also { it.writeText("keep") }
        val symlinkTarget = File(parent, "target-link")
        Files.createSymbolicLink(symlinkTarget.toPath(), realFile.toPath())
        assertFailsWith<IllegalArgumentException> { durableFileDestination(symlinkTarget) }
        assertFailsWith<IllegalArgumentException> { durableFileDestination(symlinkTarget, stage, 0) }

        val brokenLink = File(parent, "broken-link")
        Files.createSymbolicLink(brokenLink.toPath(), File(parent, "does-not-exist").toPath())
        assertFailsWith<IllegalArgumentException> { durableFileDestination(brokenLink) }
        assertFailsWith<IllegalArgumentException> { durableFileDestination(brokenLink, stage, 0) }

        val directoryTarget = File(parent, "dir-target").also { check(it.mkdir()) }
        assertFailsWith<IllegalArgumentException> { durableFileDestination(directoryTarget) }
        assertFailsWith<IllegalArgumentException> { durableFileDestination(directoryTarget, stage, 0) }

        val junctionTarget = File(parent, "junction-target")
        val junctionProbe = FakeJvmPathProbe(
            attributes = mapOf(
                junctionTarget.toPath().toAbsolutePath() to JvmPathAttributes(
                    isDirectory = false,
                    isSymbolicLink = false,
                    isOther = true
                )
            )
        )
        assertFailsWith<IllegalArgumentException> {
            JvmDurableFileDestination(junctionTarget, pathProbe = junctionProbe)
        }
        assertEquals("keep", realFile.readText())
        assertTrue(stage.listFiles()!!.isEmpty())
    }

    @Test
    fun darwinRewritesVerifiedRootOwnedSystemPrefixesAndPreservesTail() = withDirectories { parent, _ ->
        val root = parent.toPath().root
        for (prefix in listOf("var", "tmp", "etc")) {
            for (linkTarget in listOf("private/$prefix", "/private/$prefix")) {
                for (osName in listOf("Mac OS X", "Darwin")) {
                    val raw = root.resolve(prefix).resolve("folders").resolve("ab").resolve("stage")
                    val rewritten = root.resolve("private").resolve(prefix)
                        .resolve("folders").resolve("ab").resolve("stage")
                    val targetParent = root.resolve("private").resolve(prefix)
                        .resolve("folders").resolve("ab")
                    val probe = darwinProbe(root, prefix, linkTarget, raw, rewritten, targetParent)
                    val resolved = resolveJvmStagingDirectory(
                        stagingDirectory = raw.toFile(),
                        parent = targetParent.toFile(),
                        operatingSystemName = osName,
                        probe = probe
                    )
                    assertEquals(rewritten.toFile(), resolved)
                }
            }
        }
    }

    @Test
    fun darwinRejectsUntrustedPrefixTraversalTailSymlinksAndLinuxNeverRewrites() = withDirectories { parent, _ ->
        val root = parent.toPath().root
        val raw = root.resolve("var").resolve("folders").resolve("ab").resolve("stage")
        val rewritten = root.resolve("private").resolve("var").resolve("folders").resolve("ab").resolve("stage")
        val targetParent = root.resolve("private").resolve("var").resolve("folders").resolve("ab")

        // Linux must never rewrite /var -> /private/var even when root-owned.
        val validDarwin = darwinProbe(root, "var", "private/var", raw, rewritten, targetParent)
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(raw.toFile(), targetParent.toFile(), "Linux", validDarwin)
        }

        // Non-root /var symlink rejected.
        val nonRootAlias = darwinProbe(root, "var", "private/var", raw, rewritten, targetParent, aliasUid = 501)
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(raw.toFile(), targetParent.toFile(), "Mac OS X", nonRootAlias)
        }

        // Unexpected /var symlink target rejected.
        val badTarget = darwinProbe(root, "var", "/evil/var", raw, rewritten, targetParent)
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(raw.toFile(), targetParent.toFile(), "Mac OS X", badTarget)
        }

        // /private owned by non-root or symlink rejected.
        val nonRootPrivate = darwinProbe(root, "var", "private/var", raw, rewritten, targetParent, privateUid = 501)
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(raw.toFile(), targetParent.toFile(), "Mac OS X", nonRootPrivate)
        }
        val symlinkPrivate = darwinProbe(
            root, "var", "private/var", raw, rewritten, targetParent,
            privateAttrs = JvmPathAttributes(isDirectory = false, isSymbolicLink = true, isOther = false)
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(raw.toFile(), targetParent.toFile(), "Mac OS X", symlinkPrivate)
        }

        // /private/var owned by non-root rejected.
        val nonRootPrivateFirst = darwinProbe(
            root, "var", "private/var", raw, rewritten, targetParent, privateFirstUid = 501
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(raw.toFile(), targetParent.toFile(), "Mac OS X", nonRootPrivateFirst)
        }

        // Parent traversal right after prefix (/var/../private/var/stage) must not rewrite.
        val immediateDotDot = root.resolve("var").resolve("..").resolve("private").resolve("var").resolve("stage")
        val immediateDotDotProbe = darwinProbe(
            root, "var", "private/var", immediateDotDot, rewritten, targetParent
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(
                immediateDotDot.toFile(), targetParent.toFile(), "Mac OS X", immediateDotDotProbe
            )
        }

        // Symlink inside tail (with or without `..`) must not be normalized away.
        val rawTailLink = root.resolve("var").resolve("folders").resolve("link").resolve("..").resolve("stage")
        val rewrittenTailLink = root.resolve("private").resolve("var")
            .resolve("folders").resolve("link").resolve("..").resolve("stage")
        val tailProbe = darwinProbe(
            root, "var", "private/var", rawTailLink, rewrittenTailLink, targetParent,
            extraAttributes = mapOf(
                root.resolve("private").resolve("var").resolve("folders").resolve("link") to
                    JvmPathAttributes(isDirectory = false, isSymbolicLink = true, isOther = false)
            )
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(rawTailLink.toFile(), targetParent.toFile(), "Mac OS X", tailProbe)
        }
    }

    @Test
    fun windowsAllowsShortNamesAndVerifiedVolumeMountPoints() = withDirectories { parent, stage ->
        val root = parent.toPath().root

        // 8.3 short path where realNoFollow == realFollow resolves to long canonical path.
        val shortPath = parent.toPath().resolve("RUNNER~1").resolve("stage")
        val longPath = parent.toPath().resolve("runneradmin").resolve("stage")
        val shortProbe = windowsProbe(
            path = shortPath,
            parentPath = parent.toPath(),
            stores = allAncestorsMap(shortPath, "vol-c") + mapOf(
                parent.toPath() to "vol-c",
                longPath to "vol-c"
            ),
            realFollow = mapOf(shortPath to longPath),
            realNoFollow = mapOf(shortPath to longPath),
        )
        assertEquals(
            longPath.toFile(),
            resolveJvmStagingDirectory(shortPath.toFile(), parent, "Windows 11", shortProbe)
        )

        // Folder-mounted Dev Drive where realFollow(mount) == realNoFollow(mount).
        val mount = parent.toPath().resolve("DevDrive")
        val mountedStage = mount.resolve("stage")
        val mountedParent = mount.resolve("downloads")
        val mountSameRealProbe = windowsProbe(
            path = mountedStage,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                mountedStage to "vol-dev",
                mountedParent to "vol-dev"
            ),
            realFollow = mapOf(mount to mount, mountedStage to mountedStage),
            realNoFollow = mapOf(mount to mount, mountedStage to mountedStage),
        )
        assertEquals(
            mountedStage.toFile(),
            resolveJvmStagingDirectory(mountedStage.toFile(), mountedParent.toFile(), "Windows 11", mountSameRealProbe)
        )

        // Folder-mounted volume whose realFollow resolves to a volume root (nameCount == 0).
        val volumeRootStage = root.resolve("stage")
        val mountVolumeRootProbe = windowsProbe(
            path = mountedStage,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                mountedStage to "vol-dev",
                mountedParent to "vol-dev",
                volumeRootStage to "vol-dev"
            ),
            realFollow = mapOf(mount to root, mountedStage to volumeRootStage),
            realNoFollow = mapOf(mount to mount, mountedStage to mountedStage),
        )
        assertEquals(
            volumeRootStage.toFile(),
            resolveJvmStagingDirectory(
                mountedStage.toFile(), mountedParent.toFile(), "Windows 11", mountVolumeRootProbe
            )
        )

        // Root component itself reporting isOther == true is allowed (component.parent == null).
        val rootOtherProbe = windowsProbe(
            path = stage.toPath(),
            parentPath = parent.toPath(),
            overrides = mapOf(
                root to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(stage.toPath(), "vol-c"),
            realFollow = mapOf(stage.toPath() to stage.toPath()),
            realNoFollow = mapOf(stage.toPath() to stage.toPath()),
        )
        assertEquals(
            stage,
            resolveJvmStagingDirectory(stage, parent, "Windows 11", rootOtherProbe)
        )
    }

    @Test
    fun windowsRejectsLeafMountPointJunctionsSymlinksAndMismatchedStores() = withDirectories { parent, _ ->
        val mount = parent.toPath().resolve("DevDrive")
        val mountedStage = mount.resolve("stage")
        val mountedParent = mount.resolve("downloads")

        // Leaf itself is isOther (mount point or junction) -> rejected.
        val leafMountProbe = windowsProbe(
            path = mount,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                mountedParent to "vol-dev"
            ),
            realFollow = mapOf(mount to mount),
            realNoFollow = mapOf(mount to mount),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(mount.toFile(), mountedParent.toFile(), "Windows 11", leafMountProbe)
        }

        // Same-volume directory junction on ancestor -> rejected.
        val sameVolumeJunctionProbe = windowsProbe(
            path = mountedStage,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(mountedStage, "vol-c") + mapOf(mountedParent to "vol-c"),
            realFollow = mapOf(mount to mount, mountedStage to mountedStage),
            realNoFollow = mapOf(mount to mount, mountedStage to mountedStage),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(
                mountedStage.toFile(), mountedParent.toFile(), "Windows 11", sameVolumeJunctionProbe
            )
        }

        // Cross-volume directory junction to a non-root subdirectory -> rejected.
        val redirectedTarget = parent.toPath().resolve("other-volume").resolve("subdir")
        val crossVolumeSubdirJunction = windowsProbe(
            path = mountedStage,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-d",
                mountedStage to "vol-d",
                mountedParent to "vol-d"
            ),
            realFollow = mapOf(mount to redirectedTarget, mountedStage to redirectedTarget.resolve("stage")),
            realNoFollow = mapOf(mount to mount, mountedStage to mountedStage),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(
                mountedStage.toFile(), mountedParent.toFile(), "Windows 11", crossVolumeSubdirJunction
            )
        }

        // Symlink above a valid volume mount point -> rejected.
        val symlinkAboveMount = windowsProbe(
            path = mountedStage,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true),
                parent.toPath() to JvmPathAttributes(isDirectory = true, isSymbolicLink = true, isOther = false)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                mountedStage to "vol-dev",
                mountedParent to "vol-dev"
            ),
            realFollow = mapOf(mount to mount, mountedStage to mountedStage),
            realNoFollow = mapOf(mount to mount, mountedStage to mountedStage),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(
                mountedStage.toFile(), mountedParent.toFile(), "Windows 11", symlinkAboveMount
            )
        }

        // Staging on mounted volume while target parent is on host volume -> rejected.
        val crossStoreTarget = windowsProbe(
            path = mountedStage,
            parentPath = parent.toPath(),
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                mountedStage to "vol-dev"
            ),
            realFollow = mapOf(mount to mount, mountedStage to mountedStage),
            realNoFollow = mapOf(mount to mount, mountedStage to mountedStage),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(mountedStage.toFile(), parent, "Windows 11", crossStoreTarget)
        }

        // Unflagged redirect (realNoFollow != realFollow with no mount point) -> rejected.
        val unflaggedRedirect = windowsProbe(
            path = mountedStage,
            parentPath = mountedParent,
            stores = allAncestorsMap(mountedStage, "vol-c") + mapOf(mountedParent to "vol-c"),
            realFollow = mapOf(mountedStage to redirectedTarget),
            realNoFollow = mapOf(mountedStage to mountedStage),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(mountedStage.toFile(), mountedParent.toFile(), "Windows 11", unflaggedRedirect)
        }
    }

    @Test
    fun windowsRootIsOtherStillRejectsDownstreamRedirectsAndLeafRoot() = withDirectories { parent, stage ->
        val root = parent.toPath().root
        val redirectedTarget = parent.toPath().resolve("escaped")

        // Root reporting isOther == true must NOT disable realNoFollow == realFollow downstream.
        val rootOtherWithRedirect = windowsProbe(
            path = stage.toPath(),
            parentPath = parent.toPath(),
            overrides = mapOf(
                root to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(stage.toPath(), "vol-c") + mapOf(redirectedTarget to "vol-c"),
            realFollow = mapOf(stage.toPath() to redirectedTarget),
            realNoFollow = mapOf(stage.toPath() to stage.toPath()),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(stage, parent, "Windows 11", rootOtherWithRedirect)
        }

        // Root itself reporting isOther == true cannot be used as the leaf staging directory.
        val leafRootOther = windowsProbe(
            path = root,
            parentPath = parent.toPath(),
            overrides = mapOf(
                root to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = mapOf(root to "vol-c", parent.toPath() to "vol-c"),
            realFollow = mapOf(root to root),
            realNoFollow = mapOf(root to root),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(root.toFile(), parent, "Windows 11", leafRootOther)
        }
    }

    @Test
    fun windowsVerifiedVolumeMountStillEnforcesSuffixAndAncestorEquivalence() = withDirectories { parent, _ ->
        val root = parent.toPath().root
        val mount = parent.toPath().resolve("DevDrive")
        val sub = mount.resolve("sub")
        val mountedStage = sub.resolve("stage")
        val mountedParent = mount.resolve("downloads")

        // 1. Unflagged redirect downstream of a root-resolving verified volume mount -> rejected.
        val escapedRootStage = root.resolve("escaped").resolve("stage")
        val downstreamRedirectRootMount = windowsProbe(
            path = mountedStage,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                sub to "vol-dev",
                mountedStage to "vol-dev",
                mountedParent to "vol-dev",
                escapedRootStage to "vol-dev",
            ),
            realFollow = mapOf(mount to root, mountedStage to escapedRootStage),
            realNoFollow = mapOf(mount to mount, mountedStage to mountedStage),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(
                mountedStage.toFile(), mountedParent.toFile(), "Windows 11", downstreamRedirectRootMount
            )
        }

        // 2. Unflagged redirect downstream of a self-resolving verified volume mount -> rejected.
        val escapedMountStage = mount.resolve("escaped").resolve("stage")
        val downstreamRedirectSameMount = windowsProbe(
            path = mountedStage,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                sub to "vol-dev",
                mountedStage to "vol-dev",
                mountedParent to "vol-dev",
                escapedMountStage to "vol-dev",
            ),
            realFollow = mapOf(mount to mount, mountedStage to escapedMountStage),
            realNoFollow = mapOf(mount to mount, mountedStage to mountedStage),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(
                mountedStage.toFile(), mountedParent.toFile(), "Windows 11", downstreamRedirectSameMount
            )
        }

        // 3. Unflagged redirect ABOVE a verified volume mount -> rejected.
        val redirectedParent = root.resolve("redirected-parent")
        val upstreamRedirectAboveMount = windowsProbe(
            path = mountedStage,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                sub to "vol-dev",
                mountedStage to "vol-dev",
                mountedParent to "vol-dev",
                root.resolve("sub").resolve("stage") to "vol-dev",
            ),
            realFollow = mapOf(
                parent.toPath() to redirectedParent,
                mount to root,
                mountedStage to root.resolve("sub").resolve("stage"),
            ),
            realNoFollow = mapOf(
                parent.toPath() to parent.toPath(),
                mount to mount,
                mountedStage to mountedStage,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(
                mountedStage.toFile(), mountedParent.toFile(), "Windows 11", upstreamRedirectAboveMount
            )
        }

        // 4. Short 8.3 names below a verified volume mount pass when suffix equivalence holds.
        val shortStage = mount.resolve("SUB~1").resolve("STAGE~1")
        val expandedNoFollow = mount.resolve("sub_long").resolve("stage_long")
        val expandedFollow = root.resolve("sub_long").resolve("stage_long")
        val shortBelowMountProbe = windowsProbe(
            path = shortStage,
            parentPath = mountedParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true)
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                mount.resolve("SUB~1") to "vol-dev",
                shortStage to "vol-dev",
                mountedParent to "vol-dev",
                expandedFollow to "vol-dev",
            ),
            realFollow = mapOf(mount to root, shortStage to expandedFollow),
            realNoFollow = mapOf(mount to mount, shortStage to expandedNoFollow),
        )
        assertEquals(
            expandedFollow.toFile(),
            resolveJvmStagingDirectory(
                shortStage.toFile(), mountedParent.toFile(), "Windows 11", shortBelowMountProbe
            )
        )

        // 5. Nested verified mounts accept matching suffix and reject redirects between mounts.
        val innerMount = sub.resolve("InnerDrive")
        val innerStage = innerMount.resolve("stage")
        val innerParent = innerMount.resolve("downloads")
        val nestedValidProbe = windowsProbe(
            path = innerStage,
            parentPath = innerParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true),
                innerMount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true),
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                sub to "vol-dev",
                innerMount to "vol-inner",
                innerStage to "vol-inner",
                innerParent to "vol-inner",
                root.resolve("stage") to "vol-inner",
            ),
            realFollow = mapOf(
                mount to root,
                sub to root.resolve("sub"),
                innerMount to root,
                innerStage to root.resolve("stage"),
            ),
            realNoFollow = mapOf(
                mount to mount,
                sub to sub,
                innerMount to innerMount,
                innerStage to innerStage,
            ),
        )
        assertEquals(
            root.resolve("stage").toFile(),
            resolveJvmStagingDirectory(
                innerStage.toFile(), innerParent.toFile(), "Windows 11", nestedValidProbe
            )
        )

        val nestedBetweenRedirectProbe = windowsProbe(
            path = innerStage,
            parentPath = innerParent,
            overrides = mapOf(
                mount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true),
                innerMount to JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = true),
            ),
            stores = allAncestorsMap(parent.toPath(), "vol-c") + mapOf(
                mount to "vol-dev",
                sub to "vol-dev",
                innerMount to "vol-inner",
                innerStage to "vol-inner",
                innerParent to "vol-inner",
                root.resolve("stage") to "vol-inner",
            ),
            realFollow = mapOf(
                mount to root,
                sub to root.resolve("escaped-between"),
                innerMount to root,
                innerStage to root.resolve("stage"),
            ),
            realNoFollow = mapOf(
                mount to mount,
                sub to sub,
                innerMount to innerMount,
                innerStage to innerStage,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            resolveJvmStagingDirectory(
                innerStage.toFile(), innerParent.toFile(), "Windows 11", nestedBetweenRedirectProbe
            )
        }
    }

    private fun darwinProbe(
        root: Path,
        prefix: String,
        linkTarget: String,
        rawPath: Path,
        rewrittenPath: Path,
        targetParent: Path,
        aliasUid: Int = 0,
        privateUid: Int = 0,
        privateFirstUid: Int = 0,
        privateAttrs: JvmPathAttributes = JvmPathAttributes(
            isDirectory = true, isSymbolicLink = false, isOther = false
        ),
        extraAttributes: Map<Path, JvmPathAttributes> = emptyMap(),
    ): FakeJvmPathProbe {
        val plainDir = JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = false)
        val aliasPath = root.resolve(prefix)
        val privatePath = root.resolve("private")
        val privateFirstPath = privatePath.resolve(prefix)
        val attrs = mutableMapOf<Path, JvmPathAttributes>()
        addAncestors(attrs, rawPath, plainDir)
        addAncestors(attrs, rewrittenPath, plainDir)
        attrs[aliasPath] = JvmPathAttributes(isDirectory = false, isSymbolicLink = true, isOther = false)
        attrs[privatePath] = privateAttrs
        attrs[privateFirstPath] = plainDir
        attrs.putAll(extraAttributes)
        val uids = mapOf(
            aliasPath to aliasUid,
            privatePath to privateUid,
            privateFirstPath to privateFirstUid
        )
        return FakeJvmPathProbe(
            attributes = attrs,
            uids = uids,
            symlinkTargets = mapOf(aliasPath to linkTarget),
            stores = mapOf(rewrittenPath to "apfs-root", targetParent to "apfs-root", rawPath to "apfs-root"),
            canonicalFiles = mapOf(rewrittenPath.toFile() to rewrittenPath.toFile()),
            posixRoot = true
        )
    }

    private fun windowsProbe(
        path: Path,
        parentPath: Path,
        overrides: Map<Path, JvmPathAttributes> = emptyMap(),
        stores: Map<Path, Any>,
        realFollow: Map<Path, Path>,
        realNoFollow: Map<Path, Path>,
    ): FakeJvmPathProbe {
        val plainDir = JvmPathAttributes(isDirectory = true, isSymbolicLink = false, isOther = false)
        val attrs = mutableMapOf<Path, JvmPathAttributes>()
        addAncestors(attrs, path, plainDir)
        addAncestors(attrs, parentPath, plainDir)
        attrs.putAll(overrides)
        return FakeJvmPathProbe(
            attributes = attrs,
            stores = stores,
            realFollow = realFollow,
            realNoFollow = realNoFollow,
        )
    }

    private fun addAncestors(
        target: MutableMap<Path, JvmPathAttributes>,
        path: Path,
        attributes: JvmPathAttributes,
    ) {
        var current: Path? = path
        while (current != null) {
            target[current] = attributes
            current = current.parent
        }
    }

    private fun allAncestorsMap(path: Path, store: Any): Map<Path, Any> {
        val result = mutableMapOf<Path, Any>()
        var current: Path? = path
        while (current != null) {
            result[current] = store
            current = current.parent
        }
        return result
    }

    private class FakeJvmPathProbe(
        private val attributes: Map<Path, JvmPathAttributes> = emptyMap(),
        private val uids: Map<Path, Int> = emptyMap(),
        private val symlinkTargets: Map<Path, String> = emptyMap(),
        private val stores: Map<Path, Any> = emptyMap(),
        private val realFollow: Map<Path, Path> = emptyMap(),
        private val realNoFollow: Map<Path, Path> = emptyMap(),
        private val canonicalFiles: Map<File, File> = emptyMap(),
        private val posixRoot: Boolean = false,
    ) : JvmStagingPathProbe {
        override fun readAttributesOrNull(path: Path): JvmPathAttributes? = attributes[path]
        override fun unixUidOrNull(path: Path): Int? = uids[path]
        override fun readSymbolicLinkTargetOrNull(path: Path): String? = symlinkTargets[path]
        override fun fileStoreIdentity(path: Path): Any =
            stores[path] ?: error("Unexpected fileStoreIdentity query: $path")
        override fun toRealPath(path: Path, followLinks: Boolean): Path =
            (if (followLinks) realFollow[path] else realNoFollow[path]) ?: path
        override fun canonicalFile(file: File): File = canonicalFiles[file] ?: file
        override fun isPosixRoot(root: Path): Boolean = posixRoot || root.toString() == "/"
    }

    // Model a platform whose File canonicalization keeps a real symbolic link's
    // spelling. NIO still reads the actual filesystem; no attribute result is faked.
    private class CanonicalIdentityFile(file: File) : File(file.absolutePath) {
        override fun getAbsoluteFile(): File = this
        override fun getCanonicalFile(): File = this
    }

    private inline fun withDirectories(block: (File, File) -> Unit) {
        val parent = Files.createTempDirectory("p2pkit-owned-stage-").toFile().canonicalFile
        val stage = File(parent, "owned").also { check(it.mkdir()) }
        try { block(parent, stage) } finally { parent.deleteRecursively() }
    }
}
