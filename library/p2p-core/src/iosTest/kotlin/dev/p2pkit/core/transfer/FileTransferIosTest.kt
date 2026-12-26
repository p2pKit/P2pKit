@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package dev.p2pkit.core.transfer

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ExplicitSecurityRisk
import dev.p2pkit.core.FileTransferFailureKind
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.internal.InMemoryPeerIdStorage
import dev.p2pkit.core.internal.security.sha256
import dev.p2pkit.core.testfixtures.CopyingRawConnection
import dev.p2pkit.core.testfixtures.FakeConnectionPair
import dev.p2pkit.core.testfixtures.FakeDataTransport
import dev.p2pkit.core.testfixtures.MemorySecureIdentityStorage
import dev.p2pkit.core.testfixtures.createSecureTestKit
import dev.p2pkit.core.testfixtures.createTestKit
import dev.p2pkit.core.testfixtures.peerForSecureKit
import dev.p2pkit.core.testfixtures.withTestKit
import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.core.transport.TransportDescriptor
import dev.p2pkit.core.transport.TransportFactory
import dev.p2pkit.core.transport.TransportPair
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSUUID
import platform.posix.O_CREAT
import platform.posix.O_TRUNC
import platform.posix.O_WRONLY
import platform.posix.S_IFDIR
import platform.posix.S_IFLNK
import platform.posix.S_IFREG
import platform.posix.S_IRUSR
import platform.posix.S_IWUSR
import platform.posix.close
import platform.posix.free
import platform.posix.open
import platform.posix.realpath
import platform.posix.stat
import platform.posix.symlink
import platform.posix.write
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(ExplicitSecurityRisk::class)
@Suppress("DEPRECATION")
class FileTransferIosTest {

    private fun canonicalizePath(path: String): String {
        val resolved = realpath(path, null) ?: error("Failed to canonicalize $path")
        return try {
            resolved.toKString()
        } finally {
            free(resolved)
        }
    }

    private fun readBytesFromPath(path: String): ByteArray {
        val source = prepareIosFileSource(path).open()
        val buffer = Buffer()
        try {
            while (source.readAtMostTo(buffer, 65_536L) != -1L) {
                // drain
            }
        } finally {
            source.close()
        }
        return buffer.readByteArray()
    }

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
    fun durableFileDestinationCommitsAtomicallyWithPrivatePermissionsAndSurrogateSafePrefix() = runBlocking<Unit> {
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
    fun durableFileDestinationAbortRemovesStagingFileAndEnforcesFreeSpacePreflight() = runBlocking<Unit> {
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

    @Test
    fun sendFileWithMimeTypeForwardsMetadataOnSecureAndLegacySessions() = runBlocking<Unit> {
        val dir = canonicalizePath(createTempDir())
        val stageDir = "$dir/stage"
        assertTrue(
            NSFileManager.defaultManager.createDirectoryAtPath(
                path = stageDir,
                withIntermediateDirectories = true,
                attributes = null,
                error = null
            )
        )
        try {
            val payload = ByteArray(2048) { ((it * 11 + 3) and 0xFF).toByte() }
            val sourcePath = "$dir/document.pdf"
            writeBytesToPath(sourcePath, payload)

            val securePair = FakeConnectionPair()
            val secureAppId = AppId("com.example.ios-ft-mime-secure")
            withTestKit(create = { recorder ->
                createSecureTestKit(
                    appId = secureAppId,
                    name = "Alice",
                    store = MemorySecureIdentityStorage(),
                    transport = FakeDataTransport(outgoingConnection = { CopyingRawConnection(securePair.a) }),
                    authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                ) { logger = recorder }
            }) { alice ->
                withTestKit(create = { recorder ->
                    createSecureTestKit(
                        appId = secureAppId,
                        name = "Bob",
                        store = MemorySecureIdentityStorage(),
                        transport = FakeDataTransport(
                            preStagedIncoming = listOf(CopyingRawConnection(securePair.b))
                        ),
                        authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                    ) { logger = recorder }
                }) { bob ->
                    val incomingSubscribed = CompletableDeferred<Unit>()
                    val incomingDeferred = async {
                        bob.incomingSessions.onSubscription { incomingSubscribed.complete(Unit) }.first()
                    }
                    incomingSubscribed.await()
                    val outgoingDeferred = async { alice.connect(peerForSecureKit(bob)) }
                    val incomingSession = withTimeout(5_000) { incomingDeferred.await() }
                    val outgoingSession = withTimeout(5_000) { outgoingDeferred.await() }

                    val typedTransfer = outgoingSession.sendFile(sourcePath, "application/pdf")
                    val typedOffer = withTimeout(5_000) {
                        incomingSession.pendingFileOffers.first { offers ->
                            offers.any { it.id == typedTransfer.id }
                        }.single { it.id == typedTransfer.id }
                    }
                    assertEquals("document.pdf", typedOffer.name)
                    assertEquals("application/pdf", typedOffer.mimeType)
                    assertEquals("application/pdf", typedTransfer.mimeType)

                    val targetPath = "$dir/received.pdf"
                    val typedIncoming = typedOffer.accept(
                        durableFileDestination(targetPath, stageDir, minimumFreeSpaceBytes = 0L)
                    )
                    withTimeout(5_000) { typedTransfer.state.first { it.isTerminal() } }
                    withTimeout(5_000) { typedIncoming.state.first { it.isTerminal() } }
                    assertIs<FileTransferState.Completed>(typedTransfer.state.value)
                    assertIs<FileTransferState.Completed>(typedIncoming.state.value)
                    assertContentEquals(payload, readBytesFromPath(targetPath))

                    val defaultTransfer = outgoingSession.sendFile(sourcePath)
                    val defaultOffer = withTimeout(5_000) {
                        incomingSession.pendingFileOffers.first { offers ->
                            offers.any { it.id == defaultTransfer.id }
                        }.single { it.id == defaultTransfer.id }
                    }
                    assertNull(defaultOffer.mimeType)
                    assertNull(defaultTransfer.mimeType)
                    defaultOffer.reject("done")
                    withTimeout(5_000) { defaultTransfer.state.first { it.isTerminal() } }

                    val invalidError = assertFailsWith<P2pError.FileTransferFailed> {
                        outgoingSession.sendFile(sourcePath, "application/pdf\ninvalid")
                    }
                    assertEquals(FileTransferFailureKind.INVALID_METADATA, invalidError.kind)
                }
            }

            val legacyPair = FakeConnectionPair()
            withTestKit(create = { recorder ->
                createTestKit {
                    logger = recorder
                    appId = AppId("com.example.ios-ft-mime-legacy")
                    deviceName = "Alice"
                    peerIdStorage = InMemoryPeerIdStorage(seed = PeerId("alice-ios-id"))
                    keepAlive {
                        pingIntervalMillis = 60_000
                        timeoutMillis = 120_000
                    }
                    transports {
                        register(IosFtFactoryFor(FakeDataTransport(outgoingConnection = { legacyPair.a })))
                    }
                }
            }) { alice ->
                withTestKit(create = { recorder ->
                    createTestKit {
                        logger = recorder
                        appId = AppId("com.example.ios-ft-mime-legacy")
                        deviceName = "Bob"
                        peerIdStorage = InMemoryPeerIdStorage(seed = PeerId("bob-ios-id"))
                        keepAlive {
                            pingIntervalMillis = 60_000
                            timeoutMillis = 120_000
                        }
                        transports {
                            register(
                                IosFtFactoryFor(
                                    FakeDataTransport(preStagedIncoming = listOf(legacyPair.b))
                                )
                            )
                        }
                    }
                }) { bob ->
                    val bobPeer = Peer(
                        id = PeerId("bob-ios-id"),
                        name = "Bob",
                        platform = Platform.IOS,
                        supportedTransports = setOf(TransportKind.LAN)
                    )
                    val incomingSubscribed = CompletableDeferred<Unit>()
                    val incomingDeferred = async {
                        bob.incomingSessions.onSubscription { incomingSubscribed.complete(Unit) }.first()
                    }
                    incomingSubscribed.await()
                    val outgoingDeferred = async { alice.connect(bobPeer) }
                    val incomingSession = withTimeout(5_000) { incomingDeferred.await() }
                    val outgoingSession = withTimeout(5_000) { outgoingDeferred.await() }

                    val transfer = outgoingSession.sendFile(sourcePath, "application/pdf")
                    val offer = withTimeout(5_000) {
                        incomingSession.pendingFileOffers.first { it.isNotEmpty() }.first()
                    }
                    assertEquals("application/pdf", offer.mimeType)
                    val sink = Buffer()
                    val incoming = offer.accept(sink)
                    withTimeout(5_000) { transfer.state.first { it.isTerminal() } }
                    withTimeout(5_000) { incoming.state.first { it.isTerminal() } }
                    assertIs<FileTransferState.Completed>(transfer.state.value)
                    assertContentEquals(payload, sink.readByteArray())
                }
            }
        } finally {
            NSFileManager.defaultManager.removeItemAtPath(dir, error = null)
        }
    }

    @Test
    fun durableDestinationThreeArgPublishesAtomicallyAndRetriesDualDirectorySync() = runBlocking<Unit> {
        val rawDir = createTempDir()
        val parent = canonicalizePath(rawDir)
        val stage = "$parent/owned-stage"
        assertTrue(
            NSFileManager.defaultManager.createDirectoryAtPath(
                path = stage,
                withIntermediateDirectories = true,
                attributes = null,
                error = null
            )
        )
        try {
            // Public 3-arg overload with distinct staging directory and pre-existing regular target.
            val targetPath = "$parent/target.bin"
            writeBytesToPath(targetPath, "old".encodeToByteArray())
            val destination = durableFileDestination(targetPath, stage, 0L)
            val payload = byteArrayOf(1, 3, 5, 7, 9)
            val sink = destination.openSink()
            val buffer = Buffer().apply { write(payload) }
            sink.write(buffer, buffer.size)

            assertContentEquals("old".encodeToByteArray(), readBytesFromPath(targetPath))
            val stageEntries = NSFileManager.defaultManager.contentsOfDirectoryAtPath(stage, error = null).orEmpty()
            assertEquals(1, stageEntries.size)

            destination.commit()
            destination.abort(cause = null)
            assertContentEquals(payload, readBytesFromPath(targetPath))
            assertTrue(
                NSFileManager.defaultManager.contentsOfDirectoryAtPath(stage, error = null).orEmpty().isEmpty()
            )

            // Retry both directory barriers when distinct staging-directory sync fails after publish.
            val syncedDirs = mutableListOf<String>()
            var failStageSync = true
            val retryTarget = "$parent/retry-target.bin"
            val retryDestination = IosDurableFileDestination(
                targetPath = retryTarget,
                minimumFreeSpaceBytes = 0L,
                stagingDirectoryPath = stage,
                syncDirectoryFn = { synced ->
                    syncedDirs += synced
                    if (synced == stage && failStageSync) {
                        failStageSync = false
                        throw IOException("injected staging directory fsync failure")
                    }
                }
            )
            val retrySink = retryDestination.openSink()
            val retryBuf = Buffer().apply { write(byteArrayOf(8, 9)) }
            retrySink.write(retryBuf, retryBuf.size)
            assertFailsWith<IOException> { retryDestination.commit() }
            assertContentEquals(byteArrayOf(8, 9), readBytesFromPath(retryTarget))

            retryDestination.commit()
            retryDestination.commit()
            retryDestination.abort(cause = null)
            assertEquals(listOf(parent, stage, parent, stage), syncedDirs)
            assertContentEquals(byteArrayOf(8, 9), readBytesFromPath(retryTarget))

            // Abort removes staging part and preserves pre-existing target.
            val preservedTarget = "$parent/preserved.bin"
            writeBytesToPath(preservedTarget, "prior".encodeToByteArray())
            val abortDest = durableFileDestination(preservedTarget, stage, 0L)
            abortDest.openSink()
            abortDest.abort(cause = null)
            assertContentEquals("prior".encodeToByteArray(), readBytesFromPath(preservedTarget))
            assertTrue(
                NSFileManager.defaultManager.contentsOfDirectoryAtPath(stage, error = null).orEmpty().isEmpty()
            )

            // Different filesystem device is rejected before creating any staging file.
            assertFailsWith<IllegalArgumentException> {
                IosDurableFileDestination(
                    targetPath = "$parent/cross-dev.bin",
                    minimumFreeSpaceBytes = 0L,
                    stagingDirectoryPath = stage,
                    sameFileSystem = { _, _ -> false }
                )
            }
            assertTrue(
                NSFileManager.defaultManager.contentsOfDirectoryAtPath(stage, error = null).orEmpty().isEmpty()
            )
        } finally {
            NSFileManager.defaultManager.removeItemAtPath(parent, error = null)
        }
    }

    @Test
    fun durableDestinationRejectsStagingSymlinksTraversalAndUnsafeTargets() = runBlocking<Unit> {
        val parent = canonicalizePath(createTempDir())
        val stage = "$parent/stage"
        val nested = "$stage/nested"
        assertTrue(
            NSFileManager.defaultManager.createDirectoryAtPath(
                path = nested,
                withIntermediateDirectories = true,
                attributes = null,
                error = null
            )
        )
        try {
            val stageLink = "$parent/stage-link"
            assertEquals(0, symlink(stage, stageLink))

            val regularFile = "$parent/not-a-dir.bin"
            writeBytesToPath(regularFile, byteArrayOf(1, 2))

            // Staging directory rejections.
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination("$parent/t1.bin", stageLink, 0L)
            }
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination("$parent/t2.bin", "$stageLink/nested", 0L)
            }
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination("$parent/t3.bin", "$stageLink/../stage", 0L)
            }
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination("$parent/t4.bin", "$parent/stage/../stage", 0L)
            }
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination("$parent/t5.bin", regularFile, 0L)
            }
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination("$parent/t6.bin", "$parent/missing-stage", 0L)
            }
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination("$parent/t7.bin", "relative/stage", 0L)
            }

            // Pre-existing target symlink (live and dangling) and directory rejections.
            val liveTargetLink = "$parent/live-target-link.bin"
            assertEquals(0, symlink(regularFile, liveTargetLink))
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination(liveTargetLink, 0L)
            }
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination(liveTargetLink, stage, 0L)
            }

            val danglingTargetLink = "$parent/dangling-target-link.bin"
            assertEquals(0, symlink("$parent/nonexistent-target.bin", danglingTargetLink))
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination(danglingTargetLink, 0L)
            }

            val existingDir = "$parent/existing-dir"
            assertTrue(
                NSFileManager.defaultManager.createDirectoryAtPath(
                    path = existingDir,
                    withIntermediateDirectories = true,
                    attributes = null,
                    error = null
                )
            )
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination(existingDir, 0L)
            }
            assertFailsWith<IllegalArgumentException> {
                durableFileDestination("$existingDir/", 0L)
            }
        } finally {
            NSFileManager.defaultManager.removeItemAtPath(parent, error = null)
        }
    }

    @Test
    fun validateIosStagingDirectoryPathHandlesDarwinSystemPrefixSafely() {
        fun dirInfo(uid: UInt = 0u) = IosLstatResult.Found(IosLstatInfo(S_IFDIR, uid, 1, 1uL))
        fun linkInfo(uid: UInt = 0u) = IosLstatResult.Found(IosLstatInfo(S_IFLNK, uid, 1, 2uL))
        fun regInfo(uid: UInt = 501u) = IosLstatResult.Found(IosLstatInfo(S_IFREG, uid, 1, 3uL))

        val baseLstat: Map<String, IosLstatResult> = mapOf(
            "/" to dirInfo(0u),
            "/private" to dirInfo(0u),
            "/private/var" to dirInfo(0u),
            "/private/var/folders" to dirInfo(0u),
            "/private/var/folders/stage" to dirInfo(501u),
            "/private/tmp" to dirInfo(0u),
            "/private/tmp/stage" to dirInfo(501u),
            "/private/etc" to dirInfo(0u),
            "/private/etc/stage" to dirInfo(0u),
            "/var" to linkInfo(0u),
            "/tmp" to linkInfo(0u),
            "/etc" to linkInfo(0u)
        )
        val baseReadlink: Map<String, String> = mapOf(
            "/var" to "private/var",
            "/tmp" to "/private/tmp",
            "/etc" to "private/etc"
        )

        assertEquals(
            "/private/var/folders/stage",
            validateIosStagingDirectoryPath(
                stagingDirectoryPath = "/var/folders/stage",
                lstatProbe = { baseLstat[it] ?: IosLstatResult.NotFound },
                readlinkProbe = { baseReadlink[it] },
                realpathProbe = { it }
            )
        )
        assertEquals(
            "/private/tmp/stage",
            validateIosStagingDirectoryPath(
                stagingDirectoryPath = "/tmp/stage/",
                lstatProbe = { baseLstat[it] ?: IosLstatResult.NotFound },
                readlinkProbe = { baseReadlink[it] },
                realpathProbe = { it }
            )
        )
        assertEquals(
            "/private/etc/stage",
            validateIosStagingDirectoryPath(
                stagingDirectoryPath = "/etc/stage",
                lstatProbe = { baseLstat[it] ?: IosLstatResult.NotFound },
                readlinkProbe = { baseReadlink[it] },
                realpathProbe = { it }
            )
        )

        // Reject `..` immediately after system prefix (must never rewrite `/var/..`).
        assertFailsWith<IllegalArgumentException> {
            validateIosStagingDirectoryPath(
                stagingDirectoryPath = "/var/../private/tmp/stage",
                lstatProbe = { baseLstat[it] ?: IosLstatResult.NotFound },
                readlinkProbe = { baseReadlink[it] },
                realpathProbe = { it }
            )
        }

        // Reject user symlink in tail and symlink-before-`..` without normalizing tail.
        val tailLinkLstat = baseLstat + ("/private/var/folders/user-link" to linkInfo(501u))
        assertFailsWith<IllegalArgumentException> {
            validateIosStagingDirectoryPath(
                stagingDirectoryPath = "/var/folders/user-link/../stage",
                lstatProbe = { tailLinkLstat[it] ?: IosLstatResult.NotFound },
                readlinkProbe = { baseReadlink[it] },
                realpathProbe = { it }
            )
        }

        // Reject non-root symlink at `/var`.
        val nonRootAlias = baseLstat + ("/var" to linkInfo(501u))
        assertFailsWith<IllegalArgumentException> {
            validateIosStagingDirectoryPath(
                stagingDirectoryPath = "/var/folders/stage",
                lstatProbe = { nonRootAlias[it] ?: IosLstatResult.NotFound },
                readlinkProbe = { baseReadlink[it] },
                realpathProbe = { it }
            )
        }

        // Reject root symlink at `/var` pointing to an unexpected target.
        assertFailsWith<IllegalArgumentException> {
            validateIosStagingDirectoryPath(
                stagingDirectoryPath = "/var/folders/stage",
                lstatProbe = { baseLstat[it] ?: IosLstatResult.NotFound },
                readlinkProbe = { if (it == "/var") "/evil/var" else baseReadlink[it] },
                realpathProbe = { it }
            )
        }

        // Reject non-root `/private` or `/private/var`.
        val nonRootPrivate = baseLstat + ("/private" to dirInfo(501u))
        assertFailsWith<IllegalArgumentException> {
            validateIosStagingDirectoryPath(
                stagingDirectoryPath = "/var/folders/stage",
                lstatProbe = { nonRootPrivate[it] ?: IosLstatResult.NotFound },
                readlinkProbe = { baseReadlink[it] },
                realpathProbe = { it }
            )
        }

        // Reject regular file leaf.
        val fileLeaf = baseLstat + ("/private/var/folders/file" to regInfo(501u))
        assertFailsWith<IllegalArgumentException> {
            validateIosStagingDirectoryPath(
                stagingDirectoryPath = "/var/folders/file",
                lstatProbe = { fileLeaf[it] ?: IosLstatResult.NotFound },
                readlinkProbe = { baseReadlink[it] },
                realpathProbe = { it }
            )
        }
    }
}

private class IosFtFactoryFor(private val transport: FakeDataTransport) : TransportFactory {
    override val descriptor: TransportDescriptor =
        TransportDescriptor.dataOnly(transport.type)

    override fun build(context: TransportContext): TransportPair =
        TransportPair(data = transport, discovery = null)
}
