package dev.p2pkit.core.internal.security.noise

internal const val NOISE_PROTOCOL_NAME: String = "Noise_XX_25519_ChaChaPoly_SHA256"
internal const val NOISE_HASH_SIZE_BYTES: Int = 32
internal const val NOISE_DH_KEY_SIZE_BYTES: Int = 32
internal const val NOISE_AEAD_KEY_SIZE_BYTES: Int = 32
internal const val NOISE_AEAD_TAG_SIZE_BYTES: Int = 16
internal const val SECURE_V2_CLEANUP_TIMEOUT_MILLIS: Long = 5_000

/**
 * Mandatory periodic Noise Rev. 34 §11.3 transport cipher rekey interval.
 * At [SECURE_RECORD_MAX_PLAINTEXT_BYTES] (16 KiB) per record, 65,536 records
 * bounds each transport key's lifetime to at most 1 GiB of plaintext.
 */
internal const val NOISE_TRANSPORT_REKEY_INTERVAL_RECORDS: ULong = 65_536uL

internal enum class NoiseRole {
    Initiator,
    Responder,
}

/** Reusable keyed ChaCha20-Poly1305 AEAD state owned by a single [NoiseCipherState]. */
internal interface NoiseAeadCipher {
    fun encrypt(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int = 0,
        plaintextLength: Int = plaintext.size - plaintextOffset,
    ): ByteArray

    /**
     * Encrypt directly into a 2-byte big-endian length-prefixed secure record frame
     * `[lenHi, lenLo, ciphertext..., tag(16)]` in a single allocation.
     */
    fun encryptIntoLengthPrefixedFrame(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int = 0,
        plaintextLength: Int = plaintext.size - plaintextOffset,
    ): ByteArray {
        val ciphertext = encrypt(nonce, associatedData, plaintext, plaintextOffset, plaintextLength)
        return SecureRecordFrame.encode(ciphertext)
    }

    /**
     * Encrypt directly into caller-provided [output] starting at [outputOffset] as a 2-byte
     * big-endian length-prefixed secure record frame `[lenHi, lenLo, ciphertext..., tag(16)]`.
     * Returns the total number of bytes written (`2 + plaintextLength + 16`).
     */
    fun encryptIntoLengthPrefixedFrame(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
        output: ByteArray,
        outputOffset: Int,
    ): Int {
        val ciphertext = encrypt(nonce, associatedData, plaintext, plaintextOffset, plaintextLength)
        val ciphertextLength = ciphertext.size
        SecureRecordFrame.validateCiphertextLength(ciphertextLength)
        val frameLength = SECURE_RECORD_HEADER_SIZE_BYTES + ciphertextLength
        require(outputOffset >= 0 && outputOffset <= output.size - frameLength) {
            "Insufficient output buffer capacity for secure record frame"
        }
        output[outputOffset] = (ciphertextLength ushr 8).toByte()
        output[outputOffset + 1] = ciphertextLength.toByte()
        ciphertext.copyInto(output, destinationOffset = outputOffset + SECURE_RECORD_HEADER_SIZE_BYTES)
        return frameLength
    }

    fun decrypt(
        nonce: ByteArray,
        associatedData: ByteArray,
        ciphertext: ByteArray,
        ciphertextOffset: Int = 0,
        ciphertextLength: Int = ciphertext.size - ciphertextOffset,
    ): ByteArray

    fun destroy()
}

/**
 * Noise-only primitives. Implementations must delegate every primitive to the
 * explicitly selected platform cryptography provider.
 */
internal interface NoiseCryptography {
    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray

    fun x25519(privateKey: ByteArray, publicKey: ByteArray): ByteArray

    fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
    ): ByteArray

    fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        associatedData: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray

    /** Optional reusable keyed cipher avoiding per-record key decoding on the transport hot path. */
    fun newChaCha20Poly1305Cipher(key: ByteArray): NoiseAeadCipher? = null
}

internal class NoiseKeyPair(
    privateKey: ByteArray,
    publicKey: ByteArray,
) {
    private val privateKeyBytes: ByteArray = privateKey.copyOf()
    private val publicKeyBytes: ByteArray = publicKey.copyOf()

    init {
        require(privateKeyBytes.size == NOISE_DH_KEY_SIZE_BYTES) {
            "X25519 private keys must be $NOISE_DH_KEY_SIZE_BYTES bytes"
        }
        require(publicKeyBytes.size == NOISE_DH_KEY_SIZE_BYTES) {
            "X25519 public keys must be $NOISE_DH_KEY_SIZE_BYTES bytes"
        }
    }

    fun copyPrivateKey(): ByteArray = privateKeyBytes.copyOf()

    fun copyPublicKey(): ByteArray = publicKeyBytes.copyOf()

    fun copy(): NoiseKeyPair = NoiseKeyPair(privateKeyBytes, publicKeyBytes)

    fun destroy() {
        privateKeyBytes.wipe()
        publicKeyBytes.wipe()
    }
}

internal open class NoiseProtocolException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

internal class NoiseAuthenticationException(
    message: String,
    cause: Throwable? = null,
) : NoiseProtocolException(message, cause)

internal class NoiseNonceExhaustedException :
    NoiseProtocolException("The Noise cipher nonce space is exhausted")

internal class NoiseTransportEofException(message: String) : NoiseProtocolException(message)

internal fun ByteArray.wipe() {
    fill(0)
}

internal fun requireSize(bytes: ByteArray, expected: Int, label: String) {
    if (bytes.size != expected) {
        throw NoiseProtocolException("$label must be $expected bytes, got ${bytes.size}")
    }
}
