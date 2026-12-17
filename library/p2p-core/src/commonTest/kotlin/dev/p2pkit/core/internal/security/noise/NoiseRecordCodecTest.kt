package dev.p2pkit.core.internal.security.noise

import dev.p2pkit.core.security.platformSecurityCryptography
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class NoiseRecordCodecTest {
    @Test
    fun fragmentedAndBatchedRecordsDecodeExactlyOnce() {
        val first = ByteArray(16) { it.toByte() }
        val second = ByteArray(257) { (it * 3).toByte() }
        val stream = SecureRecordFrame.encode(first) + SecureRecordFrame.encode(second)
        val decoder = SecureRecordDecoder()
        val records = mutableListOf<ByteArray>()

        stream.forEach { byte -> records += decoder.feed(byteArrayOf(byte)) }
        decoder.finish()

        assertEquals(2, records.size)
        assertContentEquals(first, records[0])
        assertContentEquals(second, records[1])
    }

    @Test
    fun invalidLengthFailsAsSoonAsHeaderArrivesAndDecoderBecomesTerminal() {
        val decoder = SecureRecordDecoder()
        assertFailsWith<NoiseProtocolException> {
            decoder.feed(byteArrayOf(0, 15))
        }
        assertFailsWith<IllegalStateException> {
            decoder.feed(SecureRecordFrame.encode(ByteArray(16)))
        }
    }

    @Test
    fun oversizedLengthAndTruncatedEofFailPrecisely() {
        val oversized = SECURE_RECORD_MAX_CIPHERTEXT_BYTES + 1
        assertFailsWith<NoiseProtocolException> {
            SecureRecordDecoder().feed(
                byteArrayOf((oversized ushr 8).toByte(), oversized.toByte()),
            )
        }

        val decoder = SecureRecordDecoder()
        decoder.feed(byteArrayOf(0, 16, 1, 2, 3))
        assertFailsWith<NoiseTransportEofException> { decoder.finish() }
        assertFailsWith<IllegalStateException> { decoder.finish() }
    }

    @Test
    fun plaintextBoundaryMapsToExactCiphertextBoundary() {
        val minimum = ByteArray(SECURE_RECORD_MIN_CIPHERTEXT_BYTES)
        val maximum = ByteArray(SECURE_RECORD_MAX_CIPHERTEXT_BYTES)
        assertContentEquals(minimum, SecureRecordFrame.decode(SecureRecordFrame.encode(minimum)))
        assertContentEquals(maximum, SecureRecordFrame.decode(SecureRecordFrame.encode(maximum)))
        assertFailsWith<NoiseProtocolException> {
            SecureRecordFrame.encode(ByteArray(SECURE_RECORD_MIN_CIPHERTEXT_BYTES - 1))
        }
        assertFailsWith<NoiseProtocolException> {
            SecureRecordFrame.encode(ByteArray(SECURE_RECORD_MAX_CIPHERTEXT_BYTES + 1))
        }
    }

    @Test
    fun inPlaceLengthPrefixedBatchMatchesSingleRecordWireFormat() {
        val crypto = platformSecurityCryptography()
        val key = ByteArray(32) { (it + 7).toByte() }
        val payload = ByteArray(65_572) { ((it * 31) and 0xFF).toByte() }
        val ad = ByteArray(0)

        val singleCipher = NoiseCipherState(crypto, key)
        val batchCipher = NoiseCipherState(crypto, key)
        val recvCipher = NoiseCipherState(crypto, key)
        try {
            val expectedParts = mutableListOf<ByteArray>()
            var offset = 0
            while (offset < payload.size) {
                val len = minOf(SECURE_RECORD_MAX_PLAINTEXT_BYTES, payload.size - offset)
                expectedParts += singleCipher.encryptIntoLengthPrefixedFrame(ad, payload, offset, len)
                offset += len
            }
            val expectedWire = ByteArray(expectedParts.sumOf { it.size })
            var expectedCursor = 0
            for (part in expectedParts) {
                part.copyInto(expectedWire, expectedCursor)
                expectedCursor += part.size
            }

            val actualWire = ByteArray(expectedWire.size)
            var inCursor = 0
            var outCursor = 0
            while (inCursor < payload.size) {
                val len = minOf(SECURE_RECORD_MAX_PLAINTEXT_BYTES, payload.size - inCursor)
                outCursor += batchCipher.encryptIntoLengthPrefixedFrame(
                    associatedData = ad,
                    plaintext = payload,
                    plaintextOffset = inCursor,
                    plaintextLength = len,
                    output = actualWire,
                    outputOffset = outCursor,
                )
                inCursor += len
            }
            assertEquals(expectedWire.size, outCursor)
            assertContentEquals(expectedWire, actualWire)

            val decoder = SecureRecordDecoder()
            val decodedRecords = decoder.feed(actualWire)
            decoder.finish()
            assertEquals(5, decodedRecords.size)
            val reconstructed = ByteArray(payload.size)
            var decCursor = 0
            for (rec in decodedRecords) {
                val plain = recvCipher.decryptWithAd(ad, rec, 0, rec.size)
                plain.copyInto(reconstructed, decCursor)
                decCursor += plain.size
            }
            assertEquals(payload.size, decCursor)
            assertContentEquals(payload, reconstructed)
        } finally {
            singleCipher.destroy()
            batchCipher.destroy()
            recvCipher.destroy()
        }
    }
}
