package dev.p2pkit.core.transfer

import android.content.Context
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
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.android.P2pKitAndroid
import dev.p2pkit.core.internal.InMemoryPeerIdStorage
import dev.p2pkit.core.permission.NoOpP2pPermissionManager
import dev.p2pkit.core.testfixtures.CopyingRawConnection
import dev.p2pkit.core.testfixtures.FakeConnectionPair
import dev.p2pkit.core.testfixtures.FakeDataTransport
import dev.p2pkit.core.testfixtures.FakeNetworkPathObserver
import dev.p2pkit.core.testfixtures.MemorySecureIdentityStorage
import dev.p2pkit.core.testfixtures.createSecureTestKit
import dev.p2pkit.core.testfixtures.createTestKit
import dev.p2pkit.core.testfixtures.peerForSecureKit
import dev.p2pkit.core.testfixtures.withTestKit
import dev.p2pkit.core.transport.RawConnection
import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.core.transport.TransportDescriptor
import dev.p2pkit.core.transport.TransportFactory
import dev.p2pkit.core.transport.TransportPair
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import kotlinx.io.readByteArray
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

/** Host JVM tests for Android `P2pSession.sendFile(File)` and `sendFile(File, mimeType)`. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], manifest = Config.NONE)
@OptIn(ExplicitSecurityRisk::class)
@Suppress("DEPRECATION")
class FileTransferAndroidFileAndroidHostTest {

    private var originalContext: Context? = null
    private val tempFiles: MutableList<File> = mutableListOf()

    @BeforeTest
    fun setUp() {
        originalContext = ReflectionHelpers.getStaticField<Context?>(
            P2pKitAndroid::class.java,
            "registeredContext"
        )
        P2pKitAndroid.initialize(RuntimeEnvironment.getApplication())
    }

    @AfterTest
    fun cleanup() {
        ReflectionHelpers.setStaticField(
            P2pKitAndroid::class.java,
            "registeredContext",
            originalContext
        )
        tempFiles.forEach { file ->
            runCatching {
                if (file.isDirectory) file.deleteRecursively() else file.delete()
            }
        }
        tempFiles.clear()
    }

    private fun tempFile(content: ByteArray, name: String = "blob.bin"): File {
        val dir = Files.createTempDirectory("p2pkit-android-file-").toFile()
        tempFiles.add(dir)
        return File(dir, name).also { it.writeBytes(content) }
    }

    private fun legacyOutgoingKit(outgoing: RawConnection, recording: P2pLogger): P2pKit = createTestKit {
        logger = recording
        appId = AppId("com.example.android-ft")
        deviceName = "Alice"
        peerIdStorage = InMemoryPeerIdStorage(seed = PeerId("alice-id"))
        permissionManager = NoOpP2pPermissionManager()
        lifecycle { networkPathObserver = FakeNetworkPathObserver() }
        keepAlive {
            pingIntervalMillis = 60_000
            timeoutMillis = 120_000
        }
        transports {
            register(AndroidFileFtFactoryFor(FakeDataTransport(outgoingConnection = { outgoing })))
        }
    }

    private fun legacyIncomingKit(incoming: RawConnection, recording: P2pLogger): P2pKit = createTestKit {
        logger = recording
        appId = AppId("com.example.android-ft")
        deviceName = "Bob"
        peerIdStorage = InMemoryPeerIdStorage(seed = PeerId("bob-id"))
        permissionManager = NoOpP2pPermissionManager()
        lifecycle { networkPathObserver = FakeNetworkPathObserver() }
        keepAlive {
            pingIntervalMillis = 60_000
            timeoutMillis = 120_000
        }
        transports {
            register(AndroidFileFtFactoryFor(FakeDataTransport(preStagedIncoming = listOf(incoming))))
        }
    }

    @Test
    fun sendFileForwardsMimeTypeAndNullDefaultOnSecureSession() = runBlocking<Unit> {
        val pair = FakeConnectionPair()
        val appId = AppId("com.example.android-ft-secure")
        withTestKit(create = { recorder ->
            createSecureTestKit(
                appId = appId,
                name = "Alice",
                store = MemorySecureIdentityStorage(),
                transport = FakeDataTransport(outgoingConnection = { CopyingRawConnection(pair.a) }),
                authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
            ) {
                logger = recorder
                permissionManager = NoOpP2pPermissionManager()
                lifecycle { networkPathObserver = FakeNetworkPathObserver() }
            }
        }) { alice ->
            withTestKit(create = { recorder ->
                createSecureTestKit(
                    appId = appId,
                    name = "Bob",
                    store = MemorySecureIdentityStorage(),
                    transport = FakeDataTransport(preStagedIncoming = listOf(CopyingRawConnection(pair.b))),
                    authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                ) {
                    logger = recorder
                    permissionManager = NoOpP2pPermissionManager()
                    lifecycle { networkPathObserver = FakeNetworkPathObserver() }
                }
            }) { bob ->
                val incomingReady = CompletableDeferred<Unit>()
                val incomingDeferred = async {
                    withTimeout(5_000) {
                        bob.incomingSessions
                            .onSubscription { incomingReady.complete(Unit) }
                            .first()
                    }
                }
                incomingReady.await()
                val outgoingSession = withTimeout(5_000) { alice.connect(peerForSecureKit(bob)) }
                val incomingSession = incomingDeferred.await()

                val payload = ByteArray(4096) { ((it * 29 + 7) and 0xFF).toByte() }
                val pngFile = tempFile(payload, "avatar.png")

                val typedTransfer = outgoingSession.sendFile(pngFile, "image/png")
                val typedOffer = withTimeout(5_000) {
                    incomingSession.pendingFileOffers.first { offers ->
                        offers.any { it.id == typedTransfer.id }
                    }.single { it.id == typedTransfer.id }
                }
                assertEquals("avatar.png", typedOffer.name)
                assertEquals(payload.size.toLong(), typedOffer.sizeBytes)
                assertEquals("image/png", typedOffer.mimeType)
                assertEquals("image/png", typedTransfer.mimeType)

                val typedDestination = InMemoryAndroidFileDestination()
                val typedIncoming = typedOffer.accept(typedDestination)
                withTimeout(5_000) { typedTransfer.state.first { it.isTerminal() } }
                withTimeout(5_000) { typedIncoming.state.first { it.isTerminal() } }
                assertIs<FileTransferState.Completed>(typedTransfer.state.value)
                assertIs<FileTransferState.Completed>(typedIncoming.state.value)
                assertTrue(typedDestination.committed)
                assertContentEquals(payload, typedDestination.committedBytes)

                val untypedFile = tempFile(byteArrayOf(9, 8, 7), "raw.bin")
                val untypedTransfer = outgoingSession.sendFile(untypedFile)
                val untypedOffer = withTimeout(5_000) {
                    incomingSession.pendingFileOffers.first { offers ->
                        offers.any { it.id == untypedTransfer.id }
                    }.single { it.id == untypedTransfer.id }
                }
                assertNull(untypedOffer.mimeType)
                assertNull(untypedTransfer.mimeType)
                val untypedDestination = InMemoryAndroidFileDestination()
                val untypedIncoming = untypedOffer.accept(untypedDestination)
                withTimeout(5_000) { untypedTransfer.state.first { it.isTerminal() } }
                withTimeout(5_000) { untypedIncoming.state.first { it.isTerminal() } }
                assertIs<FileTransferState.Completed>(untypedTransfer.state.value)
                assertContentEquals(byteArrayOf(9, 8, 7), untypedDestination.committedBytes)

                val invalidError = assertFailsWith<P2pError.FileTransferFailed> {
                    outgoingSession.sendFile(pngFile, "image/png\ninjected")
                }
                assertEquals(FileTransferFailureKind.INVALID_METADATA, invalidError.kind)
            }
        }
    }

    @Test
    fun sendFileForwardsMimeTypeAndRejectsMissingOrDirectoryOnLegacySession() = runBlocking<Unit> {
        val pair = FakeConnectionPair()
        withTestKit(create = { recorder -> legacyOutgoingKit(pair.a, recorder) }) { alice ->
            withTestKit(create = { recorder -> legacyIncomingKit(pair.b, recorder) }) { bob ->
                val bobPeer = Peer(
                    id = PeerId("bob-id"),
                    name = "Bob",
                    platform = Platform.ANDROID,
                    supportedTransports = setOf(TransportKind.LAN)
                )
                val incomingReady = CompletableDeferred<Unit>()
                val incomingDeferred = async {
                    withTimeout(5_000) {
                        bob.incomingSessions
                            .onSubscription { incomingReady.complete(Unit) }
                            .first()
                    }
                }
                incomingReady.await()
                val outgoingSession = withTimeout(5_000) { alice.connect(bobPeer) }
                val incomingSession = incomingDeferred.await()

                val payload = "hello android file".encodeToByteArray()
                val file = tempFile(payload, "note.txt")
                val transfer = outgoingSession.sendFile(file, "text/plain")
                val offer = withTimeout(5_000) {
                    incomingSession.pendingFileOffers.first { it.isNotEmpty() }.first()
                }
                assertEquals("note.txt", offer.name)
                assertEquals(payload.size.toLong(), offer.sizeBytes)
                assertEquals("text/plain", offer.mimeType)

                val sink = Buffer()
                val incoming = offer.accept(sink)
                withTimeout(5_000) { transfer.state.first { it.isTerminal() } }
                withTimeout(5_000) { incoming.state.first { it.isTerminal() } }
                assertIs<FileTransferState.Completed>(transfer.state.value)
                assertContentEquals(payload, sink.readByteArray())

                val missing = File(file.parentFile, "does-not-exist.bin")
                assertFailsWith<IllegalArgumentException> { outgoingSession.sendFile(missing) }
                assertFailsWith<IllegalArgumentException> { outgoingSession.sendFile(missing, "text/plain") }
                assertFailsWith<IllegalArgumentException> { outgoingSession.sendFile(file.parentFile!!) }
                assertFailsWith<IllegalArgumentException> {
                    outgoingSession.sendFile(file.parentFile!!, "text/plain")
                }
            }
        }
    }

    @Test
    fun sendFileExecutesFilesystemChecksOffCallerThread() = runBlocking<Unit> {
        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "p2pkit-android-sendfile-caller")
        }
        val callerDispatcher = executor.asCoroutineDispatcher()
        try {
            val payload = ByteArray(512) { ((it * 5 + 1) and 0xFF).toByte() }
            val realFile = tempFile(payload, "android-off-caller.bin")
            val missingPath = File(realFile.parentFile, "missing-android-off-caller.bin").absolutePath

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
            withTestKit(create = { recorder -> legacyOutgoingKit(legacyPair.a, recorder) }) { alice ->
                withTestKit(create = { recorder -> legacyIncomingKit(legacyPair.b, recorder) }) { bob ->
                    val bobPeer = Peer(
                        id = PeerId("bob-id"),
                        name = "Bob",
                        platform = Platform.ANDROID,
                        supportedTransports = setOf(TransportKind.LAN)
                    )
                    val incomingReady = CompletableDeferred<Unit>()
                    val incomingDeferred = async {
                        withTimeout(5_000) {
                            bob.incomingSessions
                                .onSubscription { incomingReady.complete(Unit) }
                                .first()
                        }
                    }
                    incomingReady.await()
                    val outgoingSession = withTimeout(5_000) { alice.connect(bobPeer) }
                    val incomingSession = incomingDeferred.await()

                    withContext(callerDispatcher) {
                        val callerThread = Thread.currentThread()

                        val missingThreads = CopyOnWriteArrayList<Thread>()
                        assertFailsWith<IllegalArgumentException> {
                            outgoingSession.sendFile(observedFile(missingPath, missingThreads))
                        }
                        assertTrue(missingThreads.isNotEmpty())
                        assertTrue(missingThreads.none { it === callerThread })

                        val legacyThreads = CopyOnWriteArrayList<Thread>()
                        val transfer = outgoingSession.sendFile(observedFile(realFile.absolutePath, legacyThreads))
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
            val appId = AppId("com.example.android-ft-off-caller-secure")
            withTestKit(create = { recorder ->
                createSecureTestKit(
                    appId = appId,
                    name = "Alice",
                    store = MemorySecureIdentityStorage(),
                    transport = FakeDataTransport(outgoingConnection = { CopyingRawConnection(securePair.a) }),
                    authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                ) {
                    logger = recorder
                    permissionManager = NoOpP2pPermissionManager()
                    lifecycle { networkPathObserver = FakeNetworkPathObserver() }
                }
            }) { alice ->
                withTestKit(create = { recorder ->
                    createSecureTestKit(
                        appId = appId,
                        name = "Bob",
                        store = MemorySecureIdentityStorage(),
                        transport = FakeDataTransport(preStagedIncoming = listOf(CopyingRawConnection(securePair.b))),
                        authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                    ) {
                        logger = recorder
                        permissionManager = NoOpP2pPermissionManager()
                        lifecycle { networkPathObserver = FakeNetworkPathObserver() }
                    }
                }) { bob ->
                    val incomingReady = CompletableDeferred<Unit>()
                    val incomingDeferred = async {
                        withTimeout(5_000) {
                            bob.incomingSessions
                                .onSubscription { incomingReady.complete(Unit) }
                                .first()
                        }
                    }
                    incomingReady.await()
                    val outgoingSession = withTimeout(5_000) { alice.connect(peerForSecureKit(bob)) }
                    val incomingSession = incomingDeferred.await()

                    withContext(callerDispatcher) {
                        val callerThread = Thread.currentThread()

                        val missingThreads = CopyOnWriteArrayList<Thread>()
                        assertFailsWith<IllegalArgumentException> {
                            outgoingSession.sendFile(observedFile(missingPath, missingThreads))
                        }
                        assertTrue(missingThreads.isNotEmpty())
                        assertTrue(missingThreads.none { it === callerThread })

                        val secureThreads = CopyOnWriteArrayList<Thread>()
                        val transfer = outgoingSession.sendFile(observedFile(realFile.absolutePath, secureThreads))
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
    fun prepareAndroidFileSourceDetectsMutationGrowthShrinkageAndClosesDescriptor() {
        val file = tempFile(byteArrayOf(1, 2, 3, 4), "source.bin")
        val streams = mutableListOf<ObservedAndroidFileInputStream>()
        val prepared = prepareAndroidFileSource(file) {
            ObservedAndroidFileInputStream(file).also(streams::add)
        }
        assertEquals(1, streams.size)
        assertTrue(streams.single().wasClosed)
        assertEquals(4L, prepared.sizeBytes)

        prepared.open().use { source ->
            assertContentEquals(byteArrayOf(1, 2, 3, 4), readAll(source))
            assertFalse(streams.last().wasClosed)
        }
        assertTrue(streams.last().wasClosed)

        file.writeBytes(byteArrayOf(9, 2, 3, 4))
        assertFailsWith<PreparedSourceChangedException> { prepared.open() }
        assertTrue(streams.last().wasClosed)

        file.writeBytes(byteArrayOf(1, 2, 3))
        assertFailsWith<PreparedSourceChangedException> { prepared.open() }
        assertTrue(streams.last().wasClosed)

        file.writeBytes(byteArrayOf(1, 2, 3, 4) + ByteArray(64 * 1024))
        assertFailsWith<PreparedSourceChangedException> { prepared.open() }
        assertEquals(5, streams.last().bytesRead)
        assertTrue(streams.last().wasClosed)

        file.writeBytes(byteArrayOf(1, 2, 3, 4))
        val readFailure = IOException("synthetic read failure")
        val closeFailure = IOException("synthetic close failure")
        var opens = 0
        val failing = prepareAndroidFileSource(file) {
            ObservedAndroidFileInputStream(
                file = file,
                readFailure = if (opens++ > 0) readFailure else null,
                closeFailure = closeFailure.takeIf { opens > 1 }
            )
        }
        assertSame(readFailure, assertFailsWith<IOException> { failing.open() })
        assertEquals(listOf(closeFailure), readFailure.suppressed.toList())
    }

    private fun readAll(source: RawSource): ByteArray {
        val buffer = Buffer()
        while (source.readAtMostTo(buffer, 64 * 1024) != -1L) {
            // Drain synthetic source.
        }
        return buffer.readByteArray()
    }
}

private class InMemoryAndroidFileDestination : FileTransferDestination {
    private val buffer = Buffer()
    var committed: Boolean = false
        private set
    var committedBytes: ByteArray = ByteArray(0)
        private set

    override fun openSink(): RawSink = buffer

    override suspend fun commit() {
        if (!committed) {
            committed = true
            committedBytes = buffer.readByteArray()
        }
    }

    override suspend fun abort(cause: P2pError.FileTransferFailed?) {
        buffer.clear()
    }
}

private class ObservedAndroidFileInputStream(
    file: File,
    private val readFailure: IOException? = null,
    private val closeFailure: IOException? = null
) : FileInputStream(file) {
    var bytesRead: Int = 0
        private set
    var wasClosed: Boolean = false
        private set

    override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
        readFailure?.let { throw it }
        return super.read(bytes, offset, length).also { if (it > 0) bytesRead += it }
    }

    override fun close() {
        if (wasClosed) return
        wasClosed = true
        super.close()
        closeFailure?.let { throw it }
    }
}

private class AndroidFileFtFactoryFor(private val transport: FakeDataTransport) : TransportFactory {
    override val descriptor: TransportDescriptor =
        TransportDescriptor.dataOnly(transport.type)

    override fun build(context: TransportContext): TransportPair =
        TransportPair(data = transport, discovery = null)
}
