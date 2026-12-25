package dev.p2pkit.core.internal.security.noise

internal const val SECURE_RECORD_MAX_PLAINTEXT_BYTES: Int = 16_384
internal const val SECURE_RECORD_MIN_CIPHERTEXT_BYTES: Int = NOISE_AEAD_TAG_SIZE_BYTES
internal const val SECURE_RECORD_MAX_CIPHERTEXT_BYTES: Int =
    SECURE_RECORD_MAX_PLAINTEXT_BYTES + NOISE_AEAD_TAG_SIZE_BYTES
internal const val SECURE_RECORD_HEADER_SIZE_BYTES: Int = 2

internal object SecureRecordFrame {
    fun encode(ciphertext: ByteArray): ByteArray {
        validateCiphertextLength(ciphertext.size)
        return ByteArray(SECURE_RECORD_HEADER_SIZE_BYTES + ciphertext.size).also { frame ->
            writeU16BigEndian(ciphertext.size, frame, 0)
            ciphertext.copyInto(frame, SECURE_RECORD_HEADER_SIZE_BYTES)
        }
    }

    fun decode(frame: ByteArray): ByteArray {
        if (frame.size < SECURE_RECORD_HEADER_SIZE_BYTES) {
            throw NoiseProtocolException("Truncated secure record header")
        }
        val length = readU16BigEndian(frame[0], frame[1])
        validateCiphertextLength(length)
        if (frame.size != SECURE_RECORD_HEADER_SIZE_BYTES + length) {
            throw NoiseProtocolException("Secure record length does not match its ciphertext")
        }
        return frame.copyOfRange(SECURE_RECORD_HEADER_SIZE_BYTES, frame.size)
    }

    fun validateCiphertextLength(length: Int) {
        if (length !in SECURE_RECORD_MIN_CIPHERTEXT_BYTES..SECURE_RECORD_MAX_CIPHERTEXT_BYTES) {
            throw NoiseProtocolException(
                "Secure record ciphertext length $length is outside " +
                    "$SECURE_RECORD_MIN_CIPHERTEXT_BYTES..$SECURE_RECORD_MAX_CIPHERTEXT_BYTES",
            )
        }
    }
}
