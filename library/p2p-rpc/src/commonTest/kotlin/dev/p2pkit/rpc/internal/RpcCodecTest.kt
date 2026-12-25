package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.encoding.Encoder
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class RpcCodecTest {
    @Test
    fun streamingEncoderBoundsBodiesAndReleasesReservationsOnRefusal() {
        val budget = PayloadBudget(2L * 1_048_576)
        assertFailsWith<RpcFailure> { RpcBodyCodec.encode(String.serializer(), "x".repeat(131_072), 32, budget) }
        assertEquals(0L, budget.retainedBytes.value)
        val body = RpcBodyCodec.encode(String.serializer(), "stock", 32, budget)
        assertEquals("stock", RpcBodyCodec.decode(String.serializer(), body, 32, budget))
        body.release()
        assertEquals(0L, budget.retainedBytes.value)
    }

    @Test
    fun serializerErrorReleasesEveryOwnedEncodingReservationAndPreservesTheError() {
        val marker = AssertionError("Serializer fixture failure")
        val serializer = object : KSerializer<String> by String.serializer() {
            override fun serialize(encoder: Encoder, value: String) {
                encoder.encodeString(value)
                throw marker
            }
        }
        for (preReserved in listOf(false, true)) {
            val budget = PayloadBudget(1_048_576)
            val reservation = if (preReserved) budget.tryReserve(RpcBodyCodec.encodingAllowance(64)) else null
            if (preReserved) assertNotNull(reservation)
            assertSame(marker, assertFailsWith<AssertionError> {
                RpcBodyCodec.encode(serializer, "fixture", 64, budget, reservation)
            })
            assertEquals(0L, budget.retainedBytes.value)
            val body = RpcBodyCodec.encode(String.serializer(), "next", 64, budget)
            assertEquals("next", RpcBodyCodec.decode(String.serializer(), body, 64, budget))
            body.release()
            assertEquals(0L, budget.retainedBytes.value)
        }
    }

    @Test
    fun strictJsonRejectsDuplicateEscapedKeysDepthMalformedAndTrailingInput() {
        val rejected = listOf(
            "{\"a\":1,\"a\":2}", "{\"a\":1,\"\\u0061\":2}", "[".repeat(34) + "0" + "]".repeat(34),
            "[1,]", "{\"a\":01}", "true false", "\"bad\nstring\"", "{\"x\":NaN}",
            "\"\\uD800\"", "\"\\uD83Dabc\"", "\"\\uDC00\"", "\"\\uDC00\\uD800\"", "\"\\uD800\\uD800\"",
        )
        for (input in rejected) assertFailsWith<RpcFailure>(input) { JsonPreflight(input).validate() }
        JsonPreflight("{\"a\":[true,false,null,-1.5e+2],\"b\":\"ok\",\"c\":\"\\uD83D\\uDE00\"}").validate()
        // Verify inline key unescaping handles all JSON escapes, surrogate pairs, and duplicate detection.
        JsonPreflight(
            "{\"plain\":1,\"esc\\b\\f\\n\\r\\t\\\"\\\\\\/\":2,\"\\uD83D\\uDE00\":3}"
        ).validate()
        val rejectedKeys = listOf(
            "{\"a\\nb\":1,\"a\\u000Ab\":2}",
            "{\"\\uD800\":1}",
            "{\"\\uDC00\":1}",
            "{\"${"k".repeat(257)}\":1}",
            "{\"a\\x\":1}",
        )
        for (input in rejectedKeys) assertFailsWith<RpcFailure>(input) { JsonPreflight(input).validate() }
        for (input in rejected + rejectedKeys) {
            assertFailsWith<RpcFailure>(input) { JsonBytePreflight(input.encodeToByteArray()).validate() }
        }
    }

    @Test
    fun jsonBytePreflightMatchesStrictUtf8AndMultiKeyObjectRules() {
        val valid = listOf(
            "{}",
            "{\"only\":1}",
            "{\"a\":1,\"b\":2,\"c\":3}",
            "{\"utf8\":\"caf\u00e9 \u2603 \uD83D\uDE00\",\"\u00e9\":true,\"\uD83D\uDE00\":null}",
            "{\"plain\":1,\"esc\\b\\f\\n\\r\\t\\\"\\\\\\/\":2,\"\\uD83D\\uDE00\":3}",
            (0 until 128).joinToString(prefix = "{", postfix = "}") { "\"k$it\":$it" },
        )
        for (input in valid) {
            JsonPreflight(input).validate()
            JsonBytePreflight(input.encodeToByteArray()).validate()
        }
        val tooManyKeys = (0 until 129).joinToString(prefix = "{", postfix = "}") { "\"k$it\":$it" }
        assertFailsWith<RpcFailure> { JsonPreflight(tooManyKeys).validate() }
        assertFailsWith<RpcFailure> { JsonBytePreflight(tooManyKeys.encodeToByteArray()).validate() }

        val invalidUtf8: List<ByteArray> = listOf(
            byteArrayOf('"'.code.toByte(), 0x80.toByte(), '"'.code.toByte()),
            byteArrayOf('"'.code.toByte(), 0xC0.toByte(), 0xAF.toByte(), '"'.code.toByte()),
            byteArrayOf('"'.code.toByte(), 0xED.toByte(), 0xA0.toByte(), 0x80.toByte(), '"'.code.toByte()),
            byteArrayOf(
                '"'.code.toByte(), 0xF4.toByte(), 0x90.toByte(), 0x80.toByte(), 0x80.toByte(), '"'.code.toByte()
            ),
            byteArrayOf('"'.code.toByte(), 0xE2.toByte(), 0x82.toByte(), '"'.code.toByte()),
        )
        for (raw in invalidUtf8) {
            assertFailsWith<RpcFailure> { JsonBytePreflight(raw).validate() }
        }
    }

    @Test
    fun binaryWireLengthAndCompatibilityValidationPrecedeBodyAllocation() {
        val budget = PayloadBudget(1024)
        val body = testBody("\"q\"", budget)
        val original = WireMessage(WireKind.Invoke, TEST_REQUEST, TEST_INCARNATION, "echo", 1, 1000, 1, body = body)
        val wire = RpcWire.encode(original)
        original.release()
        val decoded = RpcWire.decode(wire, budget)
        assertEquals("echo", decoded.name)
        assertContentEquals("\"q\"".encodeToByteArray(), assertNotNull(decoded.body).bytes)
        decoded.release()
        assertEquals(0L, budget.retainedBytes.value)
        for (invalid in listOf(wire.copyOf(55), wire.copyOf().also { it[52] = 0x7f },
            wire.copyOf().also { it[6] = 1 }, wire + byteArrayOf(0))) {
            assertFailsWith<RpcFailure> { RpcWire.decode(invalid, budget) }
            assertEquals(0L, budget.retainedBytes.value)
        }
        val unsupported = wire.copyOf().also { it[4] = 99 }
        assertEquals(RpcFailureKind.IncompatibleVersion,
            assertFailsWith<RpcFailure> { RpcWire.decode(unsupported, budget) }.kind)
    }

    @Test
    fun maximumBodyRoundTripIsSeparateFromCapacityQualification() {
        val budget = PayloadBudget(16L * 1_048_576)
        val value = "a".repeat(1_048_574) // Quotes make exactly 1 MiB encoded JSON, not peak-rate qualification.
        val encoded = RpcBodyCodec.encode(String.serializer(), value, 1_048_576, budget)
        assertEquals(1_048_576, encoded.size)
        val message = WireMessage(WireKind.Success, TEST_REQUEST, TEST_INCARNATION, "large", 1, body = encoded)
        val decoded = RpcWire.decode(RpcWire.encode(message), budget)
        assertEquals(value, RpcBodyCodec.decode(String.serializer(), assertNotNull(decoded.body), 1_048_576, budget))
        decoded.release()
        message.release()
        assertEquals(0L, budget.retainedBytes.value)
    }

    @Test
    fun cancelledQueueTicketsNeverTransmitAndSharedHandlesReleaseOnlyTheirOwnReference() {
        val budget = PayloadBudget(1024)
        val body = testBody("q", budget)
        val other = body.retain()
        val ticket = SendTicket(WireMessage(WireKind.Notify, TEST_REQUEST, TEST_INCARNATION,
            "notice", 1, body = body), 1000, 1, true)
        assertTrue(ticket.cancelQueued())
        assertFalse(ticket.begin())
        assertEquals(257L, budget.retainedBytes.value)
        other.release()
        other.release()
        assertEquals(0L, budget.retainedBytes.value)
    }
}
