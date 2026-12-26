package dev.p2pkit.core.security

import dev.p2pkit.core.protocol.MessageId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PlatformSecureRandomTest {

    @Test
    fun messageIdRandomProducesDistinctNonZeroValuesFromPlatformCsprng() {
        val sampleCount = 256
        val ids = HashSet<MessageId>(sampleCount)
        val byteOrMask = ByteArray(MessageId.SIZE)
        val byteAndMask = ByteArray(MessageId.SIZE) { 0xFF.toByte() }
        repeat(sampleCount) {
            val id = MessageId.random()
            val bytes = id.bytes
            assertEquals(MessageId.SIZE, bytes.size)
            assertTrue(bytes.any { it != 0.toByte() }, "CSPRNG MessageId should not be all zeros")
            for (i in bytes.indices) {
                byteOrMask[i] = (byteOrMask[i].toInt() or bytes[i].toInt()).toByte()
                byteAndMask[i] = (byteAndMask[i].toInt() and bytes[i].toInt()).toByte()
            }
            ids += id
        }
        assertEquals(sampleCount, ids.size, "Expected $sampleCount distinct 128-bit MessageIds")
        for (i in 0 until MessageId.SIZE) {
            assertTrue(
                byteOrMask[i] != byteAndMask[i],
                "Byte position $i never varied across $sampleCount CSPRNG samples",
            )
        }
    }

    @Test
    fun nextBytesSlicePreservesSurroundingSentinelsAndValidatesBounds() {
        val sentinel = 0x5A.toByte()
        val buffer = ByteArray(48) { sentinel }
        val returned = PlatformSecureRandom.nextBytes(buffer, fromIndex = 8, toIndex = 40)
        assertTrue(returned === buffer)
        for (i in 0 until 8) assertEquals(sentinel, buffer[i])
        for (i in 40 until buffer.size) assertEquals(sentinel, buffer[i])
        assertTrue(
            buffer.copyOfRange(8, 40).any { it != sentinel },
            "Filled CSPRNG slice must overwrite sentinel bytes",
        )

        // Empty slice leaves buffer completely untouched.
        val untouched = ByteArray(16) { sentinel }
        PlatformSecureRandom.nextBytes(untouched, fromIndex = 4, toIndex = 4)
        PlatformSecureRandom.nextBytes(untouched, fromIndex = 16, toIndex = 16)
        assertTrue(untouched.all { it == sentinel })

        assertFailsWith<IllegalArgumentException> { PlatformSecureRandom.nextBytes(buffer, -1, 4) }
        assertFailsWith<IllegalArgumentException> { PlatformSecureRandom.nextBytes(buffer, 10, 8) }
        assertFailsWith<IllegalArgumentException> { PlatformSecureRandom.nextBytes(buffer, 0, buffer.size + 1) }
    }

    @Test
    fun nextBitsHonorsBitWidthBoundsAndZeroBitCount() {
        assertEquals(0, PlatformSecureRandom.nextBits(0))
        val observedOneBit = HashSet<Int>()
        val observedThirtyTwoBit = HashSet<Int>()
        repeat(64) {
            val bit = PlatformSecureRandom.nextBits(1)
            assertTrue(bit == 0 || bit == 1, "nextBits(1) out of range: $bit")
            observedOneBit += bit
            val byteVal = PlatformSecureRandom.nextBits(8)
            assertTrue(byteVal in 0..255, "nextBits(8) out of range: $byteVal")
            observedThirtyTwoBit += PlatformSecureRandom.nextBits(32)
        }
        assertEquals(setOf(0, 1), observedOneBit, "Expected both 0 and 1 across 64 CSPRNG single-bit draws")
        assertTrue(observedThirtyTwoBit.size >= 60, "Expected high distinctness in 32-bit CSPRNG outputs")
        assertFailsWith<IllegalArgumentException> { PlatformSecureRandom.nextBits(-1) }
        assertFailsWith<IllegalArgumentException> { PlatformSecureRandom.nextBits(33) }
    }
}
