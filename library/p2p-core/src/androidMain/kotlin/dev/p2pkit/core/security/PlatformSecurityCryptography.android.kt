package dev.p2pkit.core.security

import dev.p2pkit.core.internal.security.noise.NOISE_AEAD_TAG_SIZE_BYTES
import dev.p2pkit.core.internal.security.noise.NoiseAeadCipher
import dev.p2pkit.core.internal.security.noise.SECURE_RECORD_HEADER_SIZE_BYTES
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.jdk.JDK
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.MessageDigest
import java.security.Provider
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

private val androidSecurityCryptography: PlatformSecurityCryptography by lazy {
    val bcProvider = BouncyCastleProvider()
    val fallback = ProviderSecurityCryptography(CryptographyProvider.JDK(bcProvider))
    // Prefer Conscrypt/BoringSSL ("AndroidOpenSSL") on Android API 28+, or "SunJCE" on host JVM;
    // fall back to explicit BouncyCastle on Android API 24-27.
    val fastAeadProvider = selectFastChaChaProvider("AndroidOpenSSL", "SunJCE") ?: bcProvider
    val sha256Provider = selectExplicitSha256Provider("AndroidOpenSSL", "SUN", "SunJCE") ?: bcProvider
    AndroidJceAcceleratedSecurityCryptography(
        delegate = fallback,
        aeadProvider = fastAeadProvider,
        sha256Provider = sha256Provider,
    )
}

internal actual fun platformSecurityCryptography(): PlatformSecurityCryptography =
    androidSecurityCryptography

private val ANDROID_RFC8439_KEY: ByteArray = ByteArray(32) { (0x80 + it).toByte() }
private val ANDROID_RFC8439_NONCE: ByteArray = byteArrayOf(
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47
)
private val ANDROID_RFC8439_AAD: ByteArray = byteArrayOf(
    0x50, 0x51, 0x52, 0x53, 0xc0.toByte(), 0xc1.toByte(), 0xc2.toByte(), 0xc3.toByte(),
    0xc4.toByte(), 0xc5.toByte(), 0xc6.toByte(), 0xc7.toByte()
)
private val ANDROID_RFC8439_PLAINTEXT: ByteArray = (
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for " +
        "the future, sunscreen would be it."
    ).encodeToByteArray()
private val ANDROID_RFC8439_EXPECTED_CT_TAG: ByteArray = (
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
        "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
    ).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
private val ANDROID_SHA256_ABC_EXPECTED: ByteArray =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
private val ANDROID_ZERO_AEAD_KEY: SecretKeySpec = SecretKeySpec(ByteArray(32), "ChaCha20")
private val ANDROID_ZERO_AEAD_IV: IvParameterSpec = IvParameterSpec(ByteArray(12))

private fun selectExplicitSha256Provider(vararg names: String): Provider? {
    val input = "abc".encodeToByteArray()
    for (name in names) {
        val provider = Security.getProvider(name) ?: continue
        val ok = try {
            MessageDigest.getInstance("SHA-256", provider).digest(input)
                .contentEquals(ANDROID_SHA256_ABC_EXPECTED)
        } catch (_: Exception) {
            false
        }
        if (ok) return provider
    }
    return null
}

private fun selectFastChaChaProvider(vararg names: String): Provider? {
    for (name in names) {
        val provider = Security.getProvider(name) ?: continue
        if (probeChaCha20Poly1305(provider)) return provider
    }
    return null
}

internal fun probeChaCha20Poly1305(provider: Provider): Boolean {
    return try {
        val key = SecretKeySpec(ANDROID_RFC8439_KEY, "ChaCha20")
        val iv1 = IvParameterSpec(ANDROID_RFC8439_NONCE)
        val iv2 = IvParameterSpec(ByteArray(12) { if (it == 11) 2 else 0 })
        val cipher = Cipher.getInstance("ChaCha20-Poly1305", provider)
        // 1. RFC 8439 section 2.8.2 KAT with non-empty AAD and offset output.
        cipher.init(Cipher.ENCRYPT_MODE, key, iv1)
        cipher.updateAAD(ANDROID_RFC8439_AAD)
        val framed = ByteArray(
            SECURE_RECORD_HEADER_SIZE_BYTES + ANDROID_RFC8439_PLAINTEXT.size + NOISE_AEAD_TAG_SIZE_BYTES
        )
        val written = cipher.doFinal(
            ANDROID_RFC8439_PLAINTEXT, 0, ANDROID_RFC8439_PLAINTEXT.size, framed, SECURE_RECORD_HEADER_SIZE_BYTES
        )
        if (written != ANDROID_RFC8439_EXPECTED_CT_TAG.size) return false
        val actualCt = framed.copyOfRange(
            SECURE_RECORD_HEADER_SIZE_BYTES,
            SECURE_RECORD_HEADER_SIZE_BYTES + written
        )
        if (!actualCt.contentEquals(ANDROID_RFC8439_EXPECTED_CT_TAG)) return false
        cipher.init(Cipher.DECRYPT_MODE, key, iv1)
        cipher.updateAAD(ANDROID_RFC8439_AAD)
        val decrypted = cipher.doFinal(framed, SECURE_RECORD_HEADER_SIZE_BYTES, written)
        if (!decrypted.contentEquals(ANDROID_RFC8439_PLAINTEXT)) return false
        // 2. Verify 1-bit flipped tag is rejected.
        val tamperedTag = actualCt.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
        val tagRejected = try {
            cipher.init(Cipher.DECRYPT_MODE, key, iv1)
            cipher.updateAAD(ANDROID_RFC8439_AAD)
            cipher.doFinal(tamperedTag)
            false
        } catch (_: Exception) {
            true
        }
        if (!tagRejected) return false
        // 3. Verify 1-bit flipped AAD is rejected.
        val tamperedAad = ANDROID_RFC8439_AAD.copyOf().apply { this[0] = (this[0].toInt() xor 1).toByte() }
        val aadRejected = try {
            cipher.init(Cipher.DECRYPT_MODE, key, iv1)
            cipher.updateAAD(tamperedAad)
            cipher.doFinal(actualCt)
            false
        } catch (_: Exception) {
            true
        }
        if (!aadRejected) return false
        // 4. Verify empty plaintext and consecutive nonce reuse on the same Cipher instance.
        cipher.init(Cipher.ENCRYPT_MODE, key, iv2)
        val emptyFramed = ByteArray(SECURE_RECORD_HEADER_SIZE_BYTES + NOISE_AEAD_TAG_SIZE_BYTES)
        val emptyWritten = cipher.doFinal(emptyFramed, SECURE_RECORD_HEADER_SIZE_BYTES)
        if (emptyWritten != NOISE_AEAD_TAG_SIZE_BYTES) return false
        cipher.init(Cipher.DECRYPT_MODE, key, iv2)
        cipher.doFinal(emptyFramed, SECURE_RECORD_HEADER_SIZE_BYTES, emptyWritten).isEmpty()
    } catch (_: Exception) {
        false
    }
}

private class AndroidJceAcceleratedSecurityCryptography(
    private val delegate: PlatformSecurityCryptography,
    private val aeadProvider: Provider,
    private val sha256Provider: Provider,
) : PlatformSecurityCryptography by delegate {

    // ThreadLocal.withInitial requires Android API 26; library minSdk is 24.
    private val sha256ThreadLocal: ThreadLocal<MessageDigest> = object : ThreadLocal<MessageDigest>() {
        override fun initialValue(): MessageDigest = MessageDigest.getInstance("SHA-256", sha256Provider)
    }

    override fun sha256(bytes: ByteArray): ByteArray {
        val digest = sha256ThreadLocal.get() ?: MessageDigest.getInstance("SHA-256", sha256Provider)
        digest.reset()
        return digest.digest(bytes)
    }

    override fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        val cipher = AndroidJceChaCha20Poly1305Cipher(key, aeadProvider)
        return try {
            cipher.encrypt(nonce, associatedData, plaintext)
        } finally {
            cipher.destroy()
        }
    }

    override fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        associatedData: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        val cipher = AndroidJceChaCha20Poly1305Cipher(key, aeadProvider)
        return try {
            cipher.decrypt(nonce, associatedData, ciphertext)
        } finally {
            cipher.destroy()
        }
    }

    override fun newChaCha20Poly1305Cipher(key: ByteArray): NoiseAeadCipher =
        AndroidJceChaCha20Poly1305Cipher(key, aeadProvider)
}

private class AndroidJceChaCha20Poly1305Cipher(
    key: ByteArray,
    provider: Provider,
) : NoiseAeadCipher {
    private var secretKey: SecretKeySpec? = SecretKeySpec(
        key.also { require(it.size == 32) { "ChaCha20-Poly1305 key must be 32 bytes" } },
        "ChaCha20"
    )
    private var cipher: Cipher? = Cipher.getInstance("ChaCha20-Poly1305", provider)

    override fun encrypt(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
    ): ByteArray {
        require(nonce.size == 12) { "ChaCha20-Poly1305 nonce must be 12 bytes" }
        val activeCipher = checkNotNull(cipher) { "Noise AEAD cipher is destroyed" }
        val activeKey = checkNotNull(secretKey) { "Noise AEAD cipher is destroyed" }
        activeCipher.init(Cipher.ENCRYPT_MODE, activeKey, IvParameterSpec(nonce))
        if (associatedData.isNotEmpty()) activeCipher.updateAAD(associatedData)
        return if (plaintextLength == 0) {
            activeCipher.doFinal()
        } else {
            activeCipher.doFinal(plaintext, plaintextOffset, plaintextLength)
        }
    }

    override fun encryptIntoLengthPrefixedFrame(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
    ): ByteArray {
        val ciphertextLength = plaintextLength + NOISE_AEAD_TAG_SIZE_BYTES
        val output = ByteArray(SECURE_RECORD_HEADER_SIZE_BYTES + ciphertextLength)
        encryptIntoLengthPrefixedFrame(
            nonce = nonce,
            associatedData = associatedData,
            plaintext = plaintext,
            plaintextOffset = plaintextOffset,
            plaintextLength = plaintextLength,
            output = output,
            outputOffset = 0
        )
        return output
    }

    override fun encryptIntoLengthPrefixedFrame(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
        output: ByteArray,
        outputOffset: Int,
    ): Int {
        require(nonce.size == 12) { "ChaCha20-Poly1305 nonce must be 12 bytes" }
        val activeCipher = checkNotNull(cipher) { "Noise AEAD cipher is destroyed" }
        val activeKey = checkNotNull(secretKey) { "Noise AEAD cipher is destroyed" }
        val ciphertextLength = plaintextLength + NOISE_AEAD_TAG_SIZE_BYTES
        val frameLength = SECURE_RECORD_HEADER_SIZE_BYTES + ciphertextLength
        require(outputOffset >= 0 && outputOffset <= output.size - frameLength) {
            "Insufficient output buffer capacity for secure record frame"
        }
        output[outputOffset] = (ciphertextLength ushr 8).toByte()
        output[outputOffset + 1] = ciphertextLength.toByte()
        activeCipher.init(Cipher.ENCRYPT_MODE, activeKey, IvParameterSpec(nonce))
        if (associatedData.isNotEmpty()) activeCipher.updateAAD(associatedData)
        val written = if (plaintextLength == 0) {
            activeCipher.doFinal(output, outputOffset + SECURE_RECORD_HEADER_SIZE_BYTES)
        } else {
            activeCipher.doFinal(
                plaintext,
                plaintextOffset,
                plaintextLength,
                output,
                outputOffset + SECURE_RECORD_HEADER_SIZE_BYTES
            )
        }
        check(written == ciphertextLength) {
            "ChaCha20-Poly1305 wrote $written bytes, expected $ciphertextLength"
        }
        return frameLength
    }

    override fun decrypt(
        nonce: ByteArray,
        associatedData: ByteArray,
        ciphertext: ByteArray,
        ciphertextOffset: Int,
        ciphertextLength: Int,
    ): ByteArray {
        require(nonce.size == 12) { "ChaCha20-Poly1305 nonce must be 12 bytes" }
        val activeCipher = checkNotNull(cipher) { "Noise AEAD cipher is destroyed" }
        val activeKey = checkNotNull(secretKey) { "Noise AEAD cipher is destroyed" }
        activeCipher.init(Cipher.DECRYPT_MODE, activeKey, IvParameterSpec(nonce))
        if (associatedData.isNotEmpty()) activeCipher.updateAAD(associatedData)
        return activeCipher.doFinal(ciphertext, ciphertextOffset, ciphertextLength)
    }

    override fun destroy() {
        val active = cipher
        if (active != null) {
            try {
                // Overwrite cached provider key schedule with an all-zero key/IV before releasing.
                active.init(Cipher.ENCRYPT_MODE, ANDROID_ZERO_AEAD_KEY, ANDROID_ZERO_AEAD_IV)
            } catch (_: Exception) {
                // Best-effort scrub.
            }
        }
        secretKey = null
        cipher = null
    }
}
