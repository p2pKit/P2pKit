package dev.p2pkit.sample.android

import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.P2pFileTransfer
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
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
