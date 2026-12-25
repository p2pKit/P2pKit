package dev.p2pkit.core.internal

import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.protocol.AppMessageEnvelope
import dev.p2pkit.core.protocol.FrameTrace
import dev.p2pkit.core.protocol.MessageId
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class Wave3PerformanceRegressionTest {
    @Test
    fun immutableSnapshotsPreserveOrderO1LookupAndDefensiveCopy() {
        val mutableSet = linkedSetOf("alpha", "beta", "gamma")
        val setSnapshot = immutableSetSnapshot(mutableSet)
        mutableSet.add("delta")
        assertEquals(3, setSnapshot.size)
        assertTrue("beta" in setSnapshot)
        assertFalse("delta" in setSnapshot)
        assertEquals(listOf("alpha", "beta", "gamma"), setSnapshot.toList())

        val mutableMap = linkedMapOf("k1" to 1, "k2" to 2, "k3" to 3)
        val mapSnapshot = immutableMapSnapshot(mutableMap)
        mutableMap["k4"] = 4
        mutableMap["k1"] = 99
        assertEquals(3, mapSnapshot.size)
        assertEquals(1, mapSnapshot["k1"])
        assertEquals(2, mapSnapshot["k2"])
        assertNull(mapSnapshot["k4"])
        assertTrue(mapSnapshot.containsKey("k3"))
        assertFalse(mapSnapshot.containsKey("k4"))
        assertEquals(listOf("k1" to 1, "k2" to 2, "k3" to 3), mapSnapshot.entries.map { it.key to it.value })
    }

    @Test
    fun bitPackedApplicationQueueTracksLargeByteChargesAndIdempotentReleases() {
        val budget = PayloadBudget(16L * 1_048_576)
        val queue = ApplicationMessageQueue(maxMessages = 64, maxBytes = 8L * 1_048_576)
        val largeCharge = 4L * 1_048_576
        val firstLease = assertNotNull(budget.tryReserve(largeCharge))
        val secondLease = assertNotNull(budget.tryReserve(largeCharge))
        assertTrue(queue.trySend(P2pMessage.Binary(byteArrayOf(1)), largeCharge, firstLease))
        assertTrue(queue.trySend(P2pMessage.Binary(byteArrayOf(2)), largeCharge, secondLease))
        assertEquals(2 to (8L * 1_048_576), queue.backlog)

        val rejectedLease = assertNotNull(budget.tryReserve(1))
        assertFalse(queue.trySend(P2pMessage.Binary(byteArrayOf(3)), 1, rejectedLease))
        rejectedLease.release()

        queue.close()
        queue.drain()
        queue.drain()
        assertEquals(0 to 0L, queue.backlog)
        assertEquals(0L, budget.retainedBytes.value)
    }

    @Test
    fun appMessageEnvelopeHeaderReserveMatchesUnreservedPayloadExactly() {
        val id = MessageId(ByteArray(MessageId.SIZE) { (it + 1).toByte() })
        val message = P2pMessage.Binary(
            bytes = ByteArray(1024) { (it * 31).toByte() },
            metadata = mapOf("z" to "last", "a" to "first")
        )
        val plain = AppMessageEnvelope.encode(
            message = message,
            messageId = id,
            sequence = 42L,
            senderPeerId = "peer-sender",
            recipientPeerId = "peer-receiver"
        )
        val reserve = 25
        val reserved = AppMessageEnvelope.encode(
            message = message,
            messageId = id,
            sequence = 42L,
            senderPeerId = "peer-sender",
            recipientPeerId = "peer-receiver",
            headerReserveBytes = reserve
        )
        assertEquals(reserve + plain.size, reserved.size)
        assertContentEquals(plain, reserved.copyOfRange(reserve, reserved.size))
    }

    @Test
    fun frameTraceEmitSkipsLazyEvaluationWhenDisabled() {
        val previous = FrameTrace.enabled
        try {
            FrameTrace.enabled = false
            var evaluated = false
            FrameTrace.emit {
                evaluated = true
                "should-not-evaluate"
            }
            assertFalse(evaluated)
        } finally {
            FrameTrace.enabled = previous
        }
    }
}
