package dev.p2pkit.core.security

import dev.p2pkit.core.internal.security.noise.NOISE_AEAD_KEY_SIZE_BYTES
import dev.p2pkit.core.internal.security.noise.NOISE_AEAD_TAG_SIZE_BYTES
import dev.p2pkit.core.internal.security.noise.SECURE_RECORD_HEADER_SIZE_BYTES
import dev.p2pkit.core.internal.security.noise.SECURE_RECORD_MAX_PLAINTEXT_BYTES
import dev.p2pkit.core.internal.security.noise.readU16BigEndian
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class IosCryptoKitSliceAeadTest {

    private val crypto: PlatformSecurityCryptography = platformSecurityCryptography()

    @Test
    fun cryptoKitSliceBridgeIsActiveAndMatchesRfc8439AndRekeyMaxNonceVectors() {
        assertTrue(
            isIosCryptoKitSliceBridgeActive(),
            "iOS CryptoKit direct slice AEAD bridge must pass self-probe and be active",
        )
        assertTrue(probeIosCryptoKitSliceChaCha20Poly1305())

        val key = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { it.toByte() }
        val maxNonce = byteArrayOf(
            0x00, 0x00, 0x00, 0x00,
            0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte(),
            0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte(),
        )
        val expectedKey1 =
            "50835543a205b22c9323f2022bc4f67d838f90e61d5ccf33c4513e01f85b5042".hexBytes()
        val cipher = assertNotNull(crypto.newChaCha20Poly1305Cipher(key))
        try {
            val out = cipher.encrypt(maxNonce, ByteArray(0), ByteArray(NOISE_AEAD_KEY_SIZE_BYTES))
            assertEquals(NOISE_AEAD_KEY_SIZE_BYTES + NOISE_AEAD_TAG_SIZE_BYTES, out.size)
            assertContentEquals(expectedKey1, out.copyOfRange(0, NOISE_AEAD_KEY_SIZE_BYTES))
        } finally {
            cipher.destroy()
        }
    }

    @Test
    fun sliceBridgeHandlesEmptyNonZeroOffsetsBoundariesLargeFramesAndMatchesOneShotParity() {
        val key = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { (0x41 + it).toByte() }
        val cipher = assertNotNull(crypto.newChaCha20Poly1305Cipher(key))
        try {
            val aads = listOf(ByteArray(0), "ios-cryptokit-aad".encodeToByteArray())
            val sizes = listOf(0, 1, 15, 16, 17, 257, SECURE_RECORD_MAX_PLAINTEXT_BYTES, 65_536)
            var counter = 0
            for (aad in aads) {
                for (size in sizes) {
                    val nonce = ByteArray(12)
                    nonce[4] = (counter and 0xFF).toByte()
                    nonce[5] = ((counter ushr 8) and 0xFF).toByte()
                    counter += 1

                    val prefixPad = 13
                    val suffixPad = 9
                    val backing = ByteArray(prefixPad + size + suffixPad) { ((it * 37 + 5) and 0xFF).toByte() }
                    val plainSlice = backing.copyOfRange(prefixPad, prefixPad + size)

                    // 1. Direct slice encrypt matches one-shot encrypt byte-for-byte.
                    val directCt = cipher.encrypt(nonce, aad, backing, prefixPad, size)
                    val oneShotCt = crypto.chacha20Poly1305Encrypt(key, nonce, aad, plainSlice)
                    assertContentEquals(oneShotCt, directCt)

                    // 2. Decrypt from non-zero ciphertext offset with sentinel padding.
                    val ctOffset = 7
                    val paddedCt = ByteArray(ctOffset + directCt.size + 5) { 0xA5.toByte() }
                    directCt.copyInto(paddedCt, destinationOffset = ctOffset)
                    val decryptedSlice = cipher.decrypt(nonce, aad, paddedCt, ctOffset, directCt.size)
                    assertContentEquals(plainSlice, decryptedSlice)
                    assertContentEquals(plainSlice, crypto.chacha20Poly1305Decrypt(key, nonce, aad, directCt))

                    // 3. In-place length-prefixed framing for records <= 16 KiB preserves sentinels.
                    if (size <= SECURE_RECORD_MAX_PLAINTEXT_BYTES) {
                        val outOffset = 11
                        val expectedFrameLen = SECURE_RECORD_HEADER_SIZE_BYTES + directCt.size
                        val outBuf = ByteArray(outOffset + expectedFrameLen + 6) { 0x5A.toByte() }
                        val written = cipher.encryptIntoLengthPrefixedFrame(
                            nonce = nonce,
                            associatedData = aad,
                            plaintext = backing,
                            plaintextOffset = prefixPad,
                            plaintextLength = size,
                            output = outBuf,
                            outputOffset = outOffset,
                        )
                        assertEquals(expectedFrameLen, written)
                        for (i in 0 until outOffset) assertEquals(0x5A.toByte(), outBuf[i])
                        for (i in (outOffset + written) until outBuf.size) assertEquals(0x5A.toByte(), outBuf[i])
                        assertEquals(directCt.size, readU16BigEndian(outBuf[outOffset], outBuf[outOffset + 1]))
                        assertContentEquals(
                            directCt,
                            outBuf.copyOfRange(
                                outOffset + SECURE_RECORD_HEADER_SIZE_BYTES,
                                outOffset + expectedFrameLen,
                            ),
                        )

                        val allocatedFrame = cipher.encryptIntoLengthPrefixedFrame(
                            nonce = nonce,
                            associatedData = aad,
                            plaintext = backing,
                            plaintextOffset = prefixPad,
                            plaintextLength = size,
                        )
                        assertContentEquals(
                            outBuf.copyOfRange(outOffset, outOffset + expectedFrameLen),
                            allocatedFrame,
                        )
                    }
                }
            }

            // Empty slice at exact end-of-array offset must not crash pinning.
            val nonEmpty = byteArrayOf(1, 2, 3, 4)
            val endOffsetNonce = ByteArray(12) { 0x77 }
            val endOffsetCt = cipher.encrypt(endOffsetNonce, ByteArray(0), nonEmpty, nonEmpty.size, 0)
            assertEquals(NOISE_AEAD_TAG_SIZE_BYTES, endOffsetCt.size)
            assertContentEquals(ByteArray(0), cipher.decrypt(endOffsetNonce, ByteArray(0), endOffsetCt))
        } finally {
            cipher.destroy()
        }
    }

    @Test
    fun sliceBridgeRejectsTamperedTagCiphertextAadAndPostDestroyCalls() {
        val key = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { (0x90 + it).toByte() }
        val nonce = ByteArray(12) { (0x10 + it).toByte() }
        val aad = "authenticated-header".encodeToByteArray()
        val plaintext = "sensitive-payload".encodeToByteArray()
        val cipher = assertNotNull(crypto.newChaCha20Poly1305Cipher(key))
        try {
            val ct = cipher.encrypt(nonce, aad, plaintext)
            val tamperedTag = ct.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 0x01).toByte() }
            val tamperedBody = ct.copyOf().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
            val tamperedAad = aad.copyOf().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }

            assertFails { cipher.decrypt(nonce, aad, tamperedTag) }
            assertFails { cipher.decrypt(nonce, aad, tamperedBody) }
            assertFails { cipher.decrypt(nonce, tamperedAad, ct) }
            assertFails { cipher.decrypt(nonce, aad, ct, 0, NOISE_AEAD_TAG_SIZE_BYTES - 1) }

            cipher.destroy()
            assertFails { cipher.encrypt(nonce, aad, plaintext) }
            assertFails { cipher.decrypt(nonce, aad, ct) }
        } finally {
            cipher.destroy()
        }
    }
}

private fun String.hexBytes(): ByteArray {
    require(length % 2 == 0)
    return ByteArray(length / 2) { index ->
        val high = this[index * 2].digitToInt(16)
        val low = this[index * 2 + 1].digitToInt(16)
        ((high shl 4) or low).toByte()
    }
}
