package dev.p2pkit.core.protocol

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.transfer.Sha256Digest
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class DeepAuditSecurityAndProtocolRegressionTest {

    @Test
    fun jsonWireValidationRejectsExcessiveNestingMismatchedAndUnclosedContainers() {
        val tooDeep = "{".repeat(MAX_WIRE_JSON_NESTING_DEPTH + 1) +
            "}".repeat(MAX_WIRE_JSON_NESTING_DEPTH + 1)
        assertFailsWith<IllegalArgumentException> {
            rejectDuplicateTopLevelJsonFields(tooDeep, "HELLO")
        }

        val atLimit = "{".repeat(MAX_WIRE_JSON_NESTING_DEPTH) +
            "}".repeat(MAX_WIRE_JSON_NESTING_DEPTH)
        rejectDuplicateTopLevelJsonFields(atLimit, "HELLO")

        assertFailsWith<IllegalArgumentException> {
            rejectDuplicateTopLevelJsonFields("{\"a\":[1,2}", "HELLO")
        }
        assertFailsWith<IllegalArgumentException> {
            rejectDuplicateTopLevelJsonFields("{\"a\":1", "HELLO")
        }
    }

    @Test
    fun secureV2FailsClosedOnMalformedDuplicateHelloField() = runTest {
        val malformedHello = (
            "{\"appId\":\"test\",\"\\u0061ppId\":\"test\",\"peerId\":\"p1\"," +
                "\"deviceName\":\"d\",\"platform\":\"JVM\",\"supportedTransports\":[\"LAN\"]," +
                "\"protocolVersion\":2}"
            ).encodeToByteArray()
        val rawFrame = FrameCodec.encode(
            Frame(
                version = ProtocolConstants.SECURE_VERSION,
                type = PacketType.HELLO,
                flags = FrameFlags.LAST_CHUNK.toByte(),
                messageId = MessageId(ByteArray(16) { 1 }),
                chunkIndex = 0,
                totalChunks = 1,
                payload = malformedHello,
            )
        )
        val fakeConnection = object : RawConnection {
            override val state: StateFlow<ConnectionState> = MutableStateFlow(ConnectionState.Connected)
            override suspend fun write(bytes: ByteArray) = Unit
            override fun read(): Flow<ByteArray> = flowOf(rawFrame)
            override suspend fun close() = Unit
        }
        val protocol = DefaultP2pProtocol(clock = { 0L }, version = ProtocolConstants.SECURE_VERSION)
        val secureState = ProtocolSessionState(
            localPeerId = "local",
            secure = true,
            localFeatures = ProtocolFeatures.SECURE_V2,
        )
        assertFailsWith<P2pError.ProtocolError> {
            protocol.events(fakeConnection, secureState).toList()
        }
    }

    @Test
    fun sha256DigestConstantTimeEqualsAndSliceComparison() {
        val bytesA = ByteArray(Sha256Digest.SIZE_BYTES) { it.toByte() }
        val bytesB = bytesA.copyOf()
        val bytesC = bytesA.copyOf().also { it[31] = (it[31].toInt() xor 1).toByte() }
        val digestA = Sha256Digest(bytesA)
        val digestB = Sha256Digest(bytesB)
        val digestC = Sha256Digest(bytesC)

        assertEquals(digestA, digestB)
        assertNotEquals(digestA, digestC)

        val padded = ByteArray(40)
        bytesA.copyInto(padded, destinationOffset = 4)
        assertTrue(digestA.contentEqualsSlice(padded, 4))
        assertFalse(digestC.contentEqualsSlice(padded, 4))
        assertFalse(digestA.contentEqualsSlice(padded, -1))
        assertFalse(digestA.contentEqualsSlice(padded, 9))
    }
}
