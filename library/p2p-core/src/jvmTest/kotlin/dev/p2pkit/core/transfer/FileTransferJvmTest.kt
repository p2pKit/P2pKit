package dev.p2pkit.core.transfer

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ExplicitSecurityRisk
import dev.p2pkit.core.FileTransferFailureKind
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.internal.InMemoryPeerIdStorage
import dev.p2pkit.core.testfixtures.CopyingRawConnection
import dev.p2pkit.core.testfixtures.FakeConnectionPair
import dev.p2pkit.core.testfixtures.FakeDataTransport
import dev.p2pkit.core.testfixtures.MemorySecureIdentityStorage
import dev.p2pkit.core.testfixtures.createSecureTestKit
import dev.p2pkit.core.testfixtures.peerForSecureKit
import dev.p2pkit.core.testfixtures.withTestKit
import dev.p2pkit.core.transport.RawConnection
import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.core.transport.TransportFactory
import dev.p2pkit.core.transport.TransportPair
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.Buffer
import kotlinx.io.readByteArray
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

@OptIn(ExplicitSecurityRisk::class)
@Suppress("DEPRECATION")
class FileTransferJvmTest {

    private val tempFiles: MutableList<File> = mutableListOf()

    @AfterTest
    fun cleanup() {
        tempFiles.forEach { file ->
            runCatching {
                if (file.isDirectory) file.deleteRecursively() else file.delete()
            }
        }
        tempFiles.clear()
    }

    private fun outgoingKit(name: String, outgoing: RawConnection, recording: P2pLogger): P2pKit = P2pKit.create {
        logger = recording
        appId = AppId("com.example.jvm-ft")
        deviceName = name
        security { mode = SecurityMode.NoneForMvp }
        peerIdStorage = InMemoryPeerIdStorage(seed = PeerId("alice-id"))
        keepAlive {
            pingIntervalMillis = 60_000
            timeoutMillis = 120_000
        }
        transports {
            register(JvmFtFactoryFor(FakeDataTransport(outgoingConnection = { outgoing })))
        }
    }

    private fun incomingKit(name: String, incoming: RawConnection, recording: P2pLogger): P2pKit = P2pKit.create {
        logger = recording
        appId = AppId("com.example.jvm-ft")
        deviceName = name
        security { mode = SecurityMode.NoneForMvp }
        // Match the dialed id ("bob-id") so the outgoing handshake's peerId
        // verification passes (mirrors production discovery).
        peerIdStorage = InMemoryPeerIdStorage(seed = PeerId("bob-id"))
        keepAlive {
            pingIntervalMillis = 60_000
            timeoutMillis = 120_000
        }
        transports {
            register(JvmFtFactoryFor(FakeDataTransport(preStagedIncoming = listOf(incoming))))
        }
    }

    private fun syntheticPeer(id: String, name: String): Peer = Peer(
        id = PeerId(id),
        name = name,
        platform = Platform.JVM_DESKTOP,
        supportedTransports = setOf(TransportKind.LAN)
    )

    private fun tempFile(content: ByteArray, name: String = "blob.bin"): File {
        val f = Files.createTempFile("p2pkit-jvmft-", "-$name").toFile()
        tempFiles.add(f)
        f.writeBytes(content)
        return f
    }

    @Test
    fun sendFilePopulatesNameAndSizeFromFile() = runBlocking {
        val pair = FakeConnectionPair()
        withTestKit(
            create = { recorder ->
                outgoingKit("Alice", pair.a, recording = recorder)
            }
        ) { alice ->
            withTestKit(
                create = { recorder ->
                    incomingKit("Bob", pair.b, recording = recorder)
                }
            ) { bob ->
                val outgoingDeferred = async { alice.connect(syntheticPeer("bob-id", "Bob")) }
                val incomingSession = withTimeout(5_000) { bob.incomingSessions.first() }
                val outgoing = withTimeout(5_000) { outgoingDeferred.await() }

                val payload = ByteArray(2048) { (it and 0xFF).toByte() }
                val file = tempFile(payload, "data.bin")

                val offerDeferred = async {
                    incomingSession.pendingFileOffers.first { it.isNotEmpty() }.first()
                }

                val transfer = outgoing.sendFile(file)
                val offer = withTimeout(5_000) { offerDeferred.await() }
                assertEquals(file.name, offer.name)
                assertEquals(payload.size.toLong(), offer.sizeBytes)

                val sink = Buffer()
                val incoming = offer.accept(sink)
                withTimeout(5_000) {
                    transfer.state.first { it is FileTransferState.Completed || it is FileTransferState.Failed }
                }
                withTimeout(5_000) {
                    incoming.state.first { it is FileTransferState.Completed || it is FileTransferState.Failed }
                }
                assertIs<FileTransferState.Completed>(transfer.state.value)
                assertContentEquals(payload, sink.readByteArray())
            }
        }
    }

    @Test
    fun sendFileWithMimeTypeForwardsMetadataOnLegacyAndSecureSessions() = runBlocking {
        // Legacy session path: explicit mimeType and explicit null both forward accurately.
        val legacyPair = FakeConnectionPair()
        withTestKit(create = { recorder -> outgoingKit("Alice", legacyPair.a, recording = recorder) }) { alice ->
            withTestKit(create = { recorder -> incomingKit("Bob", legacyPair.b, recording = recorder) }) { bob ->
                val outgoingDeferred = async { alice.connect(syntheticPeer("bob-id", "Bob")) }
                val incomingSession = withTimeout(5_000) { bob.incomingSessions.first() }
                val outgoing = withTimeout(5_000) { outgoingDeferred.await() }

                val payload = ByteArray(1024) { ((it * 7 + 3) and 0xFF).toByte() }
                val pdfFile = tempFile(payload, "report.pdf")
                val typedTransfer = outgoing.sendFile(pdfFile, "application/pdf")
                val typedOffer = withTimeout(5_000) {
                    incomingSession.pendingFileOffers.first { offers ->
                        offers.any { it.id == typedTransfer.id }
                    }.single { it.id == typedTransfer.id }
                }
                assertEquals("application/pdf", typedOffer.mimeType)
                assertEquals("application/pdf", typedTransfer.mimeType)

                val sink = Buffer()
                val typedIncoming = typedOffer.accept(sink)
                withTimeout(5_000) { typedTransfer.state.first { it.isTerminal() } }
                withTimeout(5_000) { typedIncoming.state.first { it.isTerminal() } }
                assertIs<FileTransferState.Completed>(typedTransfer.state.value)
                assertContentEquals(payload, sink.readByteArray())

                val nullMimeTransfer = outgoing.sendFile(pdfFile, null)
                val nullMimeOffer = withTimeout(5_000) {
                    incomingSession.pendingFileOffers.first { offers ->
                        offers.any { it.id == nullMimeTransfer.id }
                    }.single { it.id == nullMimeTransfer.id }
                }
                assertNull(nullMimeOffer.mimeType)
                assertNull(nullMimeTransfer.mimeType)
                nullMimeOffer.reject("done")
                withTimeout(5_000) { nullMimeTransfer.state.first { it.isTerminal() } }
            }
        }

        // Secure authenticated v2 session path: mimeType, 1-arg null default, and invalid MIME rejection.
        val securePair = FakeConnectionPair()
        val appId = AppId("com.example.jvm-ft-mime-secure")
        val targetDir = Files.createTempDirectory("p2pkit-jvmft-mime-dst-").toFile()
        tempFiles.add(targetDir)
        withTestKit(create = { recorder ->
            createSecureTestKit(
                appId = appId,
                name = "Alice",
                store = MemorySecureIdentityStorage(),
                transport = FakeDataTransport(outgoingConnection = { CopyingRawConnection(securePair.a) }),
                authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
            ) { logger = recorder }
        }) { alice ->
            withTestKit(create = { recorder ->
                createSecureTestKit(
                    appId = appId,
                    name = "Bob",
                    store = MemorySecureIdentityStorage(),
                    transport = FakeDataTransport(preStagedIncoming = listOf(CopyingRawConnection(securePair.b))),
                    authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                ) { logger = recorder }
            }) { bob ->
                val outgoingDeferred = async { alice.connect(peerForSecureKit(bob)) }
                val incomingSession = withTimeout(5_000) { bob.incomingSessions.first() }
                val outgoing = withTimeout(5_000) { outgoingDeferred.await() }

                val payload = ByteArray(2048) { ((it * 13 + 1) and 0xFF).toByte() }
                val pdfFile = tempFile(payload, "invoice.pdf")
                val transfer = outgoing.sendFile(pdfFile, "application/pdf")
                val offer = withTimeout(5_000) {
                    incomingSession.pendingFileOffers.first { offers ->
                        offers.any { it.id == transfer.id }
                    }.single { it.id == transfer.id }
                }
                assertEquals("application/pdf", offer.mimeType)
                assertEquals("application/pdf", transfer.mimeType)

                val receivedFile = File(targetDir, "invoice.pdf")
                val incoming = offer.accept(durableFileDestination(receivedFile, minimumFreeSpaceBytes = 0L))
                withTimeout(5_000) { transfer.state.first { it.isTerminal() } }
                withTimeout(5_000) { incoming.state.first { it.isTerminal() } }
                assertIs<FileTransferState.Completed>(transfer.state.value)
                assertIs<FileTransferState.Completed>(incoming.state.value)
                assertContentEquals(payload, receivedFile.readBytes())

                val defaultTransfer = outgoing.sendFile(pdfFile)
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
                    outgoing.sendFile(pdfFile, "application/pdf\ninvalid")
                }
                assertEquals(FileTransferFailureKind.INVALID_METADATA, invalidError.kind)
            }
        }
    }

    @Test
    fun sendFileRejectsMissingFile() = runBlocking<Unit> {
        val pair = FakeConnectionPair()
        withTestKit(
            create = { recorder ->
                outgoingKit("Alice", pair.a, recording = recorder)
            }
        ) { alice ->
            withTestKit(
                create = { recorder ->
                    incomingKit("Bob", pair.b, recording = recorder)
                }
            ) { bob ->
                val outgoingDeferred = async { alice.connect(syntheticPeer("bob-id", "Bob")) }
                withTimeout(5_000) { bob.incomingSessions.first() }
                val outgoing = withTimeout(5_000) { outgoingDeferred.await() }
                val nonexistent = File(System.getProperty("java.io.tmpdir"), "p2pkit-does-not-exist.bin")
                assertFailsWith<IllegalArgumentException> { outgoing.sendFile(nonexistent) }
            }
        }
    }

    @Test
    fun sendFileRejectsDirectory() = runBlocking<Unit> {
        val pair = FakeConnectionPair()
        withTestKit(
            create = { recorder ->
                outgoingKit("Alice", pair.a, recording = recorder)
            }
        ) { alice ->
            withTestKit(
                create = { recorder ->
                    incomingKit("Bob", pair.b, recording = recorder)
                }
            ) { bob ->
                val outgoingDeferred = async { alice.connect(syntheticPeer("bob-id", "Bob")) }
                withTimeout(5_000) { bob.incomingSessions.first() }
                val outgoing = withTimeout(5_000) { outgoingDeferred.await() }
                val dir = Files.createTempDirectory("p2pkit-jvmft-dir-").toFile()
                tempFiles.add(dir)
                assertFailsWith<IllegalArgumentException> { outgoing.sendFile(dir) }
            }
        }
    }

    @Test
    fun sendFileExecutesFilesystemChecksOffCallerThread() = runBlocking<Unit> {
        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "p2pkit-jvm-sendfile-caller")
        }
        val callerDispatcher = executor.asCoroutineDispatcher()
        try {
            val payload = ByteArray(512) { (it and 0xFF).toByte() }
            val realFile = tempFile(payload, "off-caller.bin")
            val missingPath = File(realFile.parentFile, "${realFile.name}.missing").absolutePath

            fun observedFile(path: String, recordedThreads: MutableList<Thread>): File = object : File(path) {
                override fun exists(): Boolean {
                    recordedThreads += Thread.currentThread()
                    return super.exists()
                }

                override fun isFile(): Boolean {
                    recordedThreads += Thread.currentThread()
                    return super.isFile()
                }
            }

            // 1. Legacy session path (valid file + missing file).
            val legacyPair = FakeConnectionPair()
            withTestKit(create = { recorder -> outgoingKit("Alice", legacyPair.a, recording = recorder) }) { alice ->
                withTestKit(create = { recorder -> incomingKit("Bob", legacyPair.b, recording = recorder) }) { bob ->
                    val outgoingDeferred = async { alice.connect(syntheticPeer("bob-id", "Bob")) }
                    val incomingSession = withTimeout(5_000) { bob.incomingSessions.first() }
                    val outgoing = withTimeout(5_000) { outgoingDeferred.await() }

                    withContext(callerDispatcher) {
                        val callerThread = Thread.currentThread()

                        val missingThreads = CopyOnWriteArrayList<Thread>()
                        assertFailsWith<IllegalArgumentException> {
                            outgoing.sendFile(observedFile(missingPath, missingThreads))
                        }
                        assertTrue(missingThreads.isNotEmpty())
                        assertTrue(missingThreads.none { it === callerThread })

                        val legacyThreads = CopyOnWriteArrayList<Thread>()
                        val transfer = outgoing.sendFile(observedFile(realFile.absolutePath, legacyThreads))
                        assertTrue(legacyThreads.size >= 2)
                        assertTrue(legacyThreads.none { it === callerThread })

                        val offer = withTimeout(5_000) {
                            incomingSession.pendingFileOffers.first { offers ->
                                offers.any { it.id == transfer.id }
                            }.single { it.id == transfer.id }
                        }
                        offer.reject("done")
                        withTimeout(5_000) { transfer.state.first { it.isTerminal() } }
                    }
                }
            }

            // 2. Secure session path (valid file + missing file).
            val securePair = FakeConnectionPair()
            val appId = AppId("com.example.jvm-ft-off-caller-secure")
            withTestKit(create = { recorder ->
                createSecureTestKit(
                    appId = appId,
                    name = "Alice",
                    store = MemorySecureIdentityStorage(),
                    transport = FakeDataTransport(outgoingConnection = { CopyingRawConnection(securePair.a) }),
                    authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                ) { logger = recorder }
            }) { alice ->
                withTestKit(create = { recorder ->
                    createSecureTestKit(
                        appId = appId,
                        name = "Bob",
                        store = MemorySecureIdentityStorage(),
                        transport = FakeDataTransport(preStagedIncoming = listOf(CopyingRawConnection(securePair.b))),
                        authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                    ) { logger = recorder }
                }) { bob ->
                    val outgoingDeferred = async { alice.connect(peerForSecureKit(bob)) }
                    val incomingSession = withTimeout(5_000) { bob.incomingSessions.first() }
                    val outgoing = withTimeout(5_000) { outgoingDeferred.await() }

                    withContext(callerDispatcher) {
                        val callerThread = Thread.currentThread()

                        val missingThreads = CopyOnWriteArrayList<Thread>()
                        assertFailsWith<IllegalArgumentException> {
                            outgoing.sendFile(observedFile(missingPath, missingThreads))
                        }
                        assertTrue(missingThreads.isNotEmpty())
                        assertTrue(missingThreads.none { it === callerThread })

                        val secureThreads = CopyOnWriteArrayList<Thread>()
                        val transfer = outgoing.sendFile(observedFile(realFile.absolutePath, secureThreads))
                        assertTrue(secureThreads.size >= 2)
                        assertTrue(secureThreads.none { it === callerThread })

                        val offer = withTimeout(5_000) {
                            incomingSession.pendingFileOffers.first { offers ->
                                offers.any { it.id == transfer.id }
                            }.single { it.id == transfer.id }
                        }
                        offer.reject("done")
                        withTimeout(5_000) { transfer.state.first { it.isTerminal() } }
                    }
                }
            }
        } finally {
            callerDispatcher.close()
        }
    }

    @Test
    fun durableDestinationPublishesOnlyAfterCommitAndCommitIsIdempotent() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-destination-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin")
        val payload = ByteArray(4096) { (it * 17).toByte() }
        val destination = durableFileDestination(target)
        val sink = destination.openSink()
        val buffer = Buffer().apply { write(payload) }

        sink.write(buffer, buffer.size)
        assertFalse(target.exists())

        destination.commit()
        destination.commit()

        assertContentEquals(payload, target.readBytes())
        assertEquals(listOf(target.name), directory.list()?.sorted())
    }

    @Test
    fun durableDestinationPreservesUtf16SurrogateBoundaryInStagingPrefix() = runBlocking {
        val emojiAtBoundary = "${"a".repeat(47)}\uD83D\uDE00.bin"
        val prefix = tempPrefix(emojiAtBoundary)
        assertEquals(".p2pkit-${"a".repeat(47)}.", prefix)
        assertFalse(prefix.any { it.isHighSurrogate() || it.isLowSurrogate() })

        val directory = Files.createTempDirectory("p2pkit-durable-surrogate-").toFile()
        tempFiles.add(directory)
        val target = File(directory, emojiAtBoundary)
        val destination = durableFileDestination(target)
        try {
            val sink = destination.openSink()
            val buffer = Buffer().apply { write(byteArrayOf(42)) }
            sink.write(buffer, buffer.size)
            destination.commit()
            assertContentEquals(byteArrayOf(42), target.readBytes())
        } finally {
            destination.abort(cause = null)
        }
    }

    @Test
    fun durableDestinationUsesSiblingStagingAndPrivatePosixPermissions() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-permissions-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin")
        val destination = durableFileDestination(target)
        try {
            val sink = destination.openSink()
            val buffer = Buffer().apply { write(byteArrayOf(1, 2, 3)) }
            sink.write(buffer, buffer.size)
            val staging = directory.listFiles().orEmpty().single()
            val store = Files.getFileStore(directory.toPath())

            assertFalse(target.exists())
            assertTrue(staging.name.startsWith(".p2pkit-") && staging.extension == "part")
            assertEquals(store, Files.getFileStore(staging.toPath()))
            if (store.supportsFileAttributeView(PosixFileAttributeView::class.java)) {
                assertEquals(
                    PosixFilePermissions.fromString("rw-------"),
                    Files.getPosixFilePermissions(staging.toPath())
                )
            }
        } finally {
            destination.abort(cause = null)
        }
        assertTrue(directory.listFiles().isNullOrEmpty())
    }

    @Test
    fun durableDestinationAbortBeforeOpenLeavesNoStagingAndPreservesTarget() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-unused-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin").also { it.writeText("existing") }
        val destination = durableFileDestination(target)

        assertEquals(listOf(target.name), directory.list()?.sorted())
        destination.abort(cause = null)
        destination.abort(cause = null)

        assertFailsWith<IllegalStateException> { destination.openSink() }
        assertFailsWith<IllegalStateException> { destination.commit() }
        assertEquals("existing", target.readText())
        assertEquals(listOf(target.name), directory.list()?.sorted())
    }

    @Test
    fun durableDestinationFailedOpenRetainsStagingUntilAbort() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-open-failure-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin").also { it.writeText("existing") }
        val openFailure = IOException("injected staging open failure")
        var openAttempts = 0
        val destination = JvmDurableFileDestination(
            target = target,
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

    @Test
    fun durableDestinationPreflightRetainsConfiguredFreeSpace() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-capacity-").toFile()
        tempFiles.add(directory)
        val accepted = JvmDurableFileDestination(
            target = File(directory, "accepted.bin"),
            usableSpace = { 9L },
            minimumFreeSpaceBytes = 5L
        )
        val rejected = JvmDurableFileDestination(
            target = File(directory, "rejected.bin"),
            usableSpace = { 9L },
            minimumFreeSpaceBytes = 5L
        )

        accepted.requireAvailableStorage(4L)
        val failure = assertFailsWith<IOException> { rejected.requireAvailableStorage(5L) }

        assertTrue(failure.message.orEmpty().contains("Insufficient usable space"))
        assertTrue(directory.listFiles().isNullOrEmpty(), "preflight must not create staging files")
        accepted.abort(cause = null)
        rejected.abort(cause = null)
        assertTrue(directory.listFiles().isNullOrEmpty())
    }

    @Test
    fun durableDestinationSkipsUnsupportedWindowsDirectorySync() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-windows-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin")
        var directorySyncAttempts = 0
        val destination = JvmDurableFileDestination(
            target = target,
            operatingSystemName = "Windows 11",
            syncDirectory = {
                directorySyncAttempts += 1
                throw IOException("Windows directories cannot be opened as FileChannel")
            }
        )
        val payload = byteArrayOf(1, 2, 3, 4)
        val sink = destination.openSink()
        val buffer = Buffer().apply { write(payload) }
        sink.write(buffer, buffer.size)

        destination.commit()
        destination.commit()

        assertEquals(0, directorySyncAttempts)
        assertContentEquals(payload, target.readBytes())
        assertEquals(listOf(target.name), directory.list()?.sorted())
    }

    @Test
    fun durableDestinationStillFailsAndRetriesWhenPosixDirectorySyncFails() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-posix-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin")
        var directorySyncAttempts = 0
        val destination = JvmDurableFileDestination(
            target = target,
            operatingSystemName = "Linux",
            syncDirectory = {
                directorySyncAttempts += 1
                if (directorySyncAttempts == 1) throw IOException("injected directory fsync failure")
            }
        )
        val payload = byteArrayOf(5, 6, 7, 8)
        val sink = destination.openSink()
        val buffer = Buffer().apply { write(payload) }
        sink.write(buffer, buffer.size)

        val failure = assertFailsWith<IOException> { destination.commit() }
        assertEquals("injected directory fsync failure", failure.message)
        assertContentEquals(payload, target.readBytes())

        destination.commit()
        destination.commit()

        assertEquals(2, directorySyncAttempts)
        assertContentEquals(payload, target.readBytes())
        assertEquals(listOf(target.name), directory.list()?.sorted())
    }

    @Test
    fun durableDestinationAbortRemovesPartialAndPreservesExistingTarget() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-abort-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin").also { it.writeText("existing") }
        val destination = durableFileDestination(target)
        val sink = destination.openSink()
        val buffer = Buffer().apply { write(byteArrayOf(1, 2, 3, 4)) }
        sink.write(buffer, buffer.size)

        destination.abort(cause = null)
        destination.abort(cause = null)

        assertEquals("existing", target.readText())
        assertEquals(listOf(target.name), directory.list()?.sorted())
    }

    @Test
    fun durableDestinationAbortReportsAllFailuresAndRetriesOnlyIncompleteCleanup() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-abort-retry-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin").also { it.writeText("existing") }
        val closeFailure = IOException("injected sink close failure")
        var closeAttempts = 0
        var deleteAttempts = 0
        val destination = JvmDurableFileDestination(
            target = target,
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
    }

    @Test
    fun durableDestinationDoesNotCloseAgainWhenOnlyDeletionNeedsRetry() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-delete-retry-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin")
        var closeAttempts = 0
        var deleteAttempts = 0
        val destination = JvmDurableFileDestination(
            target = target,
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

    @Test
    fun durableDestinationDoesNotDeleteAgainWhenOnlyCloseNeedsRetry() = runBlocking {
        val directory = Files.createTempDirectory("p2pkit-durable-close-retry-").toFile()
        tempFiles.add(directory)
        val target = File(directory, "received.bin")
        val closeFailure = IOException("injected sink close failure")
        var closeAttempts = 0
        var deleteAttempts = 0
        val destination = JvmDurableFileDestination(
            target = target,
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

private class JvmFtFactoryFor(private val transport: FakeDataTransport) : TransportFactory {
    override val descriptor =
        dev.p2pkit.core.transport.TransportDescriptor.dataOnly(transport.type)

    override fun build(context: TransportContext): TransportPair =
        TransportPair(data = transport, discovery = null)
}
