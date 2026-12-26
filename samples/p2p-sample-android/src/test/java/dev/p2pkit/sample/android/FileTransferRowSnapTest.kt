package dev.p2pkit.sample.android

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import dev.p2pkit.sample.diagnostics.SessionTransferKey
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], manifest = Config.NONE)
class FileTransferRowSnapTest {

    @Test
    fun synchronouslyCompletedIncomingTransferSnapsFinalByteCount() = runTest {
        withSampleViewModel {
            val payload = ByteArray(65_536) { (it and 0xFF).toByte() }
            val tempDir = Files.createTempDirectory("p2pkit-android-snap-test-").toFile()
            val destFile = File(tempDir, "uita-accept.bin").apply { writeBytes(payload) }
            try {
                val transfer = SyntheticTransfer(
                    id = "tx-completed",
                    name = "uita-accept.bin",
                    sizeBytes = payload.size.toLong(),
                    initialBytes = payload.size.toLong(),
                    initialState = FileTransferState.Completed
                )
                vm.registerIncomingTransfer(
                    transfer = transfer,
                    sessionId = "sess-1",
                    peerName = "UitaLivePeer",
                    destination = IncomingFileLocation(destFile, "app-private"),
                    scope = backgroundScope
                )
                runCurrent()

                val row = vm.fileTransfers.single()
                assertEquals(FileTransferState.Completed, row.state)
                assertEquals(
                    payload.size.toLong(),
                    row.bytesTransferred,
                    "completed transfer must snap bytesTransferred instead of staying at 0"
                )
            } finally {
                tempDir.deleteRecursively()
            }
        }
    }

    @Test
    fun cancelledTransferAppendsTimelineSystemMessage() = runTest {
        withSampleViewModel {
            val tempDir = Files.createTempDirectory("p2pkit-android-cancel-test-").toFile()
            val destFile = File(tempDir, "uita-cancel.bin")
            try {
                val transfer = SyntheticTransfer(
                    id = "tx-cancelled",
                    name = "uita-cancel.bin",
                    sizeBytes = 2_097_152L,
                    initialBytes = 16_384L,
                    initialState = FileTransferState.Sending(0.01f)
                )
                vm.registerIncomingTransfer(
                    transfer = transfer,
                    sessionId = "sess-2",
                    peerName = "UitaLivePeer",
                    destination = IncomingFileLocation(destFile, "app-private"),
                    scope = backgroundScope
                )
                runCurrent()

                transfer.state.value = FileTransferState.Cancelled("user cancelled")
                runCurrent()

                assertTrue(
                    vm.roomMessages.any {
                        it.direction == RoomMessage.Direction.System &&
                            it.body.contains("uita-cancel.bin") &&
                            it.body.contains("cancelled")
                    },
                    "cancelled transfer must record a Timeline [system] entry"
                )
            } finally {
                tempDir.deleteRecursively()
            }
        }
    }

    @Test
    fun inFlightOfferDecisionGuardsDuplicateClicksAndSnapshotResurrection() = runTest {
        withSampleViewModel {
            vm.start()
            runCurrent()
            val rejectGate = barrier()
            val firstOffer = GatedIncomingOffer(id = "a".repeat(32), rejectGate = rejectGate)
            val secondOffer = GatedIncomingOffer(id = "b".repeat(32))
            val session = OfferTestSession()
            room.sessions.value = listOf(session)
            runCurrent()
            session.pendingFileOffers.value = listOf(firstOffer)
            runCurrent()

            val firstKey = SessionTransferKey(session.id, firstOffer.id)
            assertEquals(listOf(firstKey), vm.pendingFileOffers.map { it.key })

            vm.rejectFileOffer(firstKey)
            runCurrent()
            assertEquals(1, firstOffer.rejectCalls)
            assertTrue(firstKey in vm.inFlightOfferDecisions.value)
            assertTrue(vm.pendingFileOffers.isEmpty())

            // Duplicate tap while decision is in flight must be ignored.
            vm.rejectFileOffer(firstKey)
            runCurrent()
            assertEquals(1, firstOffer.rejectCalls)

            // A pending-offer snapshot refresh containing firstOffer must not resurrect it.
            session.pendingFileOffers.value = listOf(firstOffer, secondOffer)
            runCurrent()
            val secondKey = SessionTransferKey(session.id, secondOffer.id)
            assertEquals(listOf(secondKey), vm.pendingFileOffers.map { it.key })

            rejectGate.complete(Unit)
            runCurrent()
            assertFalse(firstKey in vm.inFlightOfferDecisions.value)

            room.sessions.value = emptyList()
            runCurrent()
        }
    }

    @Test
    fun exportDiagnosticEvidenceAsyncWritesArchiveAndAppendsSystemMessage() = runTest {
        withSampleViewModel {
            val archive = assertNotNull(vm.exportDiagnosticEvidenceAsync())
            assertTrue(archive.isFile && archive.length() > 0L)
            assertTrue(vm.roomMessages.any { it.body.contains("evidence exported:") })
        }
    }
}

private class SyntheticTransfer(
    override val id: String,
    override val name: String,
    override val sizeBytes: Long,
    initialBytes: Long,
    initialState: FileTransferState
) : P2pFileTransfer {
    override val mimeType: String? = null
    override val peer: Peer = Peer(
        id = PeerId("peer-uita-1"),
        name = "UitaLivePeer",
        platform = Platform.JVM_DESKTOP,
        supportedTransports = setOf(TransportKind.LAN)
    )
    override val state: MutableStateFlow<FileTransferState> = MutableStateFlow(initialState)
    override val bytesTransferred: MutableStateFlow<Long> = MutableStateFlow(initialBytes)
    override suspend fun cancel(reason: String?) {
        state.value = FileTransferState.Cancelled(reason)
    }
}

@Suppress("OVERRIDE_DEPRECATION")
private class OfferTestSession : P2pSession {
    override val id: String = "sess-offer-guard"
    override val peer: Peer = Peer(
        id = PeerId("peer-uita-offer"),
        name = "UitaLivePeer",
        platform = Platform.JVM_DESKTOP,
        supportedTransports = setOf(TransportKind.LAN)
    )
    override val state: MutableStateFlow<ConnectionState> = MutableStateFlow(ConnectionState.Connected)
    override val incoming: MutableSharedFlow<P2pMessage> = MutableSharedFlow()
    override val pendingFileOffers: MutableStateFlow<List<P2pFileOffer>> = MutableStateFlow(emptyList())
    override val incomingFiles: MutableSharedFlow<P2pFileOffer> = MutableSharedFlow()
    override suspend fun send(message: P2pMessage): Unit = error("not used")
    override suspend fun sendFile(
        name: String,
        sizeBytes: Long,
        mimeType: String?,
        source: RawSource
    ): P2pFileTransfer = error("not used")
    override suspend fun close() {
        state.value = ConnectionState.Closed
    }
}

private class GatedIncomingOffer(
    override val id: String,
    private val rejectGate: CompletableDeferred<Unit>? = null
) : P2pFileOffer {
    override val peer: Peer = Peer(
        id = PeerId("peer-uita-offer"),
        name = "UitaLivePeer",
        platform = Platform.JVM_DESKTOP,
        supportedTransports = setOf(TransportKind.LAN)
    )
    override val name: String = "offer.bin"
    override val sizeBytes: Long = 16L
    override val mimeType: String? = "application/octet-stream"
    var rejectCalls: Int = 0

    @Deprecated("Legacy flush-only transfer")
    override suspend fun accept(sink: RawSink): P2pFileTransfer = error("not used")

    override suspend fun reject(reason: String?) {
        rejectCalls++
        rejectGate?.await()
    }
}
