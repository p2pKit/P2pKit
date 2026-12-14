package dev.p2pkit.rpc

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.rpc.internal.RpcBodyCodec
import dev.p2pkit.rpc.internal.RpcWire
import dev.p2pkit.rpc.internal.WireKind
import dev.p2pkit.rpc.internal.WireMessage
import dev.p2pkit.rpc.internal.ZERO_ID
import dev.p2pkit.rpc.internal.newWireId
import dev.p2pkit.rpc.internal.secureRpcBytes
import kotlinx.serialization.builtins.serializer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Apple-target regression suite for `:p2p-rpc` iOS platform factory, randomness, and wire codecs. */
class AppleRpcPlatformTest {

    @Test
    fun iosPlatformFactoryAndSecureRandomnessWorkDeterministically() {
        assertNotNull(RpcPlatform.ios())
        val first = newWireId()
        val second = newWireId()
        assertEquals(32, first.length)
        assertEquals(32, second.length)
        assertNotEquals(first, second)
        assertNotEquals(ZERO_ID, first)
        assertTrue(first.all { it in '0'..'9' || it in 'a'..'f' })
        assertEquals(16, secureRpcBytes(16).size)
    }

    @Test
    fun appleRpcWireAndBodyCodecRoundTripReleasesBudget() {
        val budget = PayloadBudget(1_048_576)
        val encodedBody = RpcBodyCodec.encode(String.serializer(), "ios-rpc-payload", 1_024, budget)
        val wire = RpcWire.encode(
            WireMessage(
                kind = WireKind.Invoke,
                requestId = newWireId(),
                hostIncarnation = newWireId(),
                name = "ping",
                version = 1,
                deadlineMs = 5_000L,
                generation = 1L,
                body = encodedBody
            )
        )
        encodedBody.release()
        val decoded = RpcWire.decode(wire, budget)
        try {
            assertEquals("ping", decoded.name)
            assertEquals(
                "ios-rpc-payload",
                RpcBodyCodec.decode(String.serializer(), assertNotNull(decoded.body), 1_024, budget)
            )
        } finally {
            decoded.release()
        }
        assertEquals(0L, budget.retainedBytes.value)
    }
}
