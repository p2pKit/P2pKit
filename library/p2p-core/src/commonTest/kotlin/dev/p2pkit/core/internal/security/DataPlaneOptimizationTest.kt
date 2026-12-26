package dev.p2pkit.core.internal.security

import dev.p2pkit.core.internal.security.noise.NOISE_AEAD_TAG_SIZE_BYTES
import dev.p2pkit.core.internal.security.noise.NoiseAuthenticationException
import dev.p2pkit.core.internal.security.noise.NoiseCipherState
import dev.p2pkit.core.internal.security.noise.NoiseProtocolException
import dev.p2pkit.core.internal.security.noise.SECURE_RECORD_HEADER_SIZE_BYTES
import dev.p2pkit.core.internal.security.noise.SECURE_RECORD_MAX_CIPHERTEXT_BYTES
import dev.p2pkit.core.internal.security.noise.SECURE_RECORD_MAX_PLAINTEXT_BYTES
import dev.p2pkit.core.internal.security.noise.SecureRecordFrame
import dev.p2pkit.core.protocol.Frame
import dev.p2pkit.core.protocol.FrameCodec
import dev.p2pkit.core.protocol.FrameFlags
import dev.p2pkit.core.protocol.FrameReader
import dev.p2pkit.core.protocol.MessageId
import dev.p2pkit.core.protocol.PacketType
import dev.p2pkit.core.protocol.ProtocolConstants
import dev.p2pkit.core.security.platformSecurityCryptography
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull

class DataPlaneOptimizationTest {

    @Test
    fun sha256HasherMatchesFipsVectorsAndChunkedUpdates() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            sha256(ByteArray(0)).toString()
        )
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            sha256("abc".encodeToByteArray()).toString()
        )

        val payload = ByteArray(150_000) { ((it * 31 + 7) and 0xFF).toByte() }
        val oneShot = sha256(payload)
        val streaming = Sha256Hasher()
        var offset = 0
        val stepSizes = intArrayOf(1, 63, 64, 65, 1_024, 16_384, 65_536)
        var stepIdx = 0
        while (offset < payload.size) {
            val len = minOf(stepSizes[stepIdx % stepSizes.size], payload.size - offset)
            streaming.update(payload, offset, len)
            offset += len
            stepIdx++
        }
        assertEquals(oneShot, streaming.finish())
        assertFailsWith<IllegalStateException> { streaming.update(byteArrayOf(1)) }
        assertFailsWith<IllegalStateException> { streaming.finish() }
    }

    @Test
    fun noiseAeadCipherEncryptsLengthPrefixedFramesAcrossSlices() {
        val crypto = platformSecurityCryptography()
        val key = ByteArray(32) { (it + 1).toByte() }
        val sender = NoiseCipherState(crypto).apply { initializeKey(key) }
        val receiver = NoiseCipherState(crypto).apply { initializeKey(key) }
        try {
            val backing = ByteArray(SECURE_RECORD_MAX_PLAINTEXT_BYTES + 32) { ((it * 17 + 3) and 0xFF).toByte() }
            val cases = listOf(
                0 to 0,
                7 to 19,
                16 to SECURE_RECORD_MAX_PLAINTEXT_BYTES,
            )
            for ((offset, length) in cases) {
                val frame = sender.encryptIntoLengthPrefixedFrame(
                    associatedData = ByteArray(0),
                    plaintext = backing,
                    plaintextOffset = offset,
                    plaintextLength = length,
                )
                val ciphertext = SecureRecordFrame.decode(frame)
                val decrypted = receiver.decryptWithAd(ByteArray(0), ciphertext)
                assertContentEquals(backing.copyOfRange(offset, offset + length), decrypted)
            }
            assertNotNull(crypto.newChaCha20Poly1305Cipher(key)).destroy()
        } finally {
            sender.destroy()
            receiver.destroy()
        }
    }

    @Test
    fun noiseAeadCipherInPlaceFramesAndOffsetDecryptPreserveSentinelsAndRejectTampering() {
        val crypto = platformSecurityCryptography()
        val key = ByteArray(32) { (0x80 + it).toByte() }
        val sender = NoiseCipherState(crypto).apply { initializeKey(key) }
        val receiver = NoiseCipherState(crypto).apply { initializeKey(key) }
        try {
            val backing = ByteArray(SECURE_RECORD_MAX_PLAINTEXT_BYTES + 64) { ((it * 29 + 11) and 0xFF).toByte() }
            val aads = listOf(ByteArray(0), "slice-aad".encodeToByteArray())
            val cases = listOf(
                0 to 0,
                backing.size to 0,
                9 to 1,
                13 to 257,
                21 to SECURE_RECORD_MAX_PLAINTEXT_BYTES,
            )
            for (aad in aads) {
                for ((offset, length) in cases) {
                    val outOffset = 11
                    val expectedFrameLen = SECURE_RECORD_HEADER_SIZE_BYTES + length + NOISE_AEAD_TAG_SIZE_BYTES
                    val out = ByteArray(outOffset + expectedFrameLen + 7) { 0x5A.toByte() }
                    val written = sender.encryptIntoLengthPrefixedFrame(
                        associatedData = aad,
                        plaintext = backing,
                        plaintextOffset = offset,
                        plaintextLength = length,
                        output = out,
                        outputOffset = outOffset,
                    )
                    assertEquals(expectedFrameLen, written)
                    for (i in 0 until outOffset) assertEquals(0x5A.toByte(), out[i])
                    for (i in (outOffset + written) until out.size) assertEquals(0x5A.toByte(), out[i])

                    val ctOffset = outOffset + SECURE_RECORD_HEADER_SIZE_BYTES
                    val ctLength = length + NOISE_AEAD_TAG_SIZE_BYTES
                    val decrypted = receiver.decryptWithAd(aad, out, ctOffset, ctLength)
                    assertContentEquals(backing.copyOfRange(offset, offset + length), decrypted)
                }
            }

            // Tampered tag and tampered AAD must fail authentication.
            val sampleFrame = sender.encryptIntoLengthPrefixedFrame(
                associatedData = "auth-aad".encodeToByteArray(),
                plaintext = "tamper-target".encodeToByteArray(),
            )
            val ct = SecureRecordFrame.decode(sampleFrame)
            val tamperedTag = ct.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 0x01).toByte() }
            val tagProbeReceiver = NoiseCipherState(crypto).apply { initializeKey(key) }
            val aadProbeReceiver = NoiseCipherState(crypto).apply { initializeKey(key) }
            try {
                // Advance nonces to match sender's current nonce (aads.size * cases.size).
                repeat(aads.size * cases.size) {
                    tagProbeReceiver.encryptWithAd(ByteArray(0), ByteArray(0))
                    aadProbeReceiver.encryptWithAd(ByteArray(0), ByteArray(0))
                }
                assertFailsWith<NoiseAuthenticationException> {
                    tagProbeReceiver.decryptWithAd("auth-aad".encodeToByteArray(), tamperedTag)
                }
                assertFailsWith<NoiseAuthenticationException> {
                    aadProbeReceiver.decryptWithAd("wrong-aad".encodeToByteArray(), ct)
                }
            } finally {
                tagProbeReceiver.destroy()
                aadProbeReceiver.destroy()
            }
        } finally {
            sender.destroy()
            receiver.destroy()
        }
    }

    @Test
    fun frameReaderFastPathDecodesContiguousAndSplitFramesIdentically() {
        val f1 = Frame(
            type = PacketType.DATA,
            flags = 0,
            messageId = MessageId(ByteArray(MessageId.SIZE) { 1 }),
            chunkIndex = 0,
            totalChunks = 2,
            payload = ByteArray(256) { it.toByte() },
            version = ProtocolConstants.SECURE_VERSION,
        )
        val f2 = Frame(
            type = PacketType.FILE_DATA,
            flags = FrameFlags.LAST_CHUNK.toByte(),
            messageId = MessageId(ByteArray(MessageId.SIZE) { 2 }),
            chunkIndex = 1,
            totalChunks = 2,
            payload = ByteArray(4_096) { (it * 3).toByte() },
            version = ProtocolConstants.SECURE_VERSION,
        )
        val encoded1 = FrameCodec.encode(f1)
        val encoded2 = FrameCodec.encode(f2)
        val combined = ByteArray(encoded1.size + encoded2.size)
        encoded1.copyInto(combined, 0)
        encoded2.copyInto(combined, encoded1.size)

        val fastReader = FrameReader(expectedVersion = ProtocolConstants.SECURE_VERSION)
        val fastDecoded = fastReader.feed(combined)
        assertEquals(2, fastDecoded.size)
        assertEquals(0L, fastReader.relocatedBytes)
        assertContentEquals(f1.payload, fastDecoded[0].payload)
        assertContentEquals(f2.payload, fastDecoded[1].payload)

        val splitPoint = encoded1.size + ProtocolConstants.HEADER_SIZE + 17
        val splitReader = FrameReader(expectedVersion = ProtocolConstants.SECURE_VERSION)
        val firstBatch = splitReader.feed(combined.copyOfRange(0, splitPoint))
        val secondBatch = splitReader.feed(combined.copyOfRange(splitPoint, combined.size))
        val splitDecoded = firstBatch + secondBatch
        assertEquals(2, splitDecoded.size)
        assertContentEquals(f1.payload, splitDecoded[0].payload)
        assertContentEquals(f2.payload, splitDecoded[1].payload)
    }

    @Test
    fun encryptIntoLengthPrefixedFrameValidatesLengthsBeforeWritingHeader() {
        val crypto = platformSecurityCryptography()
        val key = ByteArray(32) { (0x21 + it).toByte() }
        val nonce = ByteArray(12) { (0x05 + it).toByte() }
        val cipher = assertNotNull(crypto.newChaCha20Poly1305Cipher(key))
        try {
            val sentinel = 0x5A.toByte()
            val output = ByteArray(
                10 + SECURE_RECORD_HEADER_SIZE_BYTES + SECURE_RECORD_MAX_CIPHERTEXT_BYTES + 10
            ) { sentinel }
            val oversized = ByteArray(SECURE_RECORD_MAX_PLAINTEXT_BYTES + 1) { 0x11 }

            assertFailsWith<IllegalArgumentException> {
                cipher.encryptIntoLengthPrefixedFrame(nonce, ByteArray(0), oversized, 0, -1, output, 4)
            }
            assertFailsWith<IllegalArgumentException> {
                cipher.encryptIntoLengthPrefixedFrame(nonce, ByteArray(0), oversized, 0, -1)
            }
            assertFailsWith<NoiseProtocolException> {
                cipher.encryptIntoLengthPrefixedFrame(nonce, ByteArray(0), oversized, 0, oversized.size, output, 4)
            }
            assertFailsWith<NoiseProtocolException> {
                cipher.encryptIntoLengthPrefixedFrame(nonce, ByteArray(0), oversized, 0, oversized.size)
            }
            assertFails {
                cipher.encryptIntoLengthPrefixedFrame(nonce, ByteArray(0), oversized, 0, Int.MAX_VALUE, output, 4)
            }
            assertFails {
                cipher.encryptIntoLengthPrefixedFrame(nonce, ByteArray(0), oversized, 0, Int.MAX_VALUE)
            }
            assertFails {
                cipher.encryptIntoLengthPrefixedFrame(nonce, ByteArray(0), oversized, oversized.size, 1, output, 4)
            }
            for (byte in output) {
                assertEquals(sentinel, byte, "output header/body must remain untouched when validation fails")
            }

            cipher.destroy()
            assertFailsWith<IllegalStateException> {
                cipher.encryptIntoLengthPrefixedFrame(nonce, ByteArray(0), oversized, 0, 16, output, 4)
            }
            for (byte in output) {
                assertEquals(sentinel, byte, "output header must remain untouched on destroyed cipher")
            }
        } finally {
            cipher.destroy()
        }
    }
}
