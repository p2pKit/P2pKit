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
    AndroidJceAcceleratedSecurityCryptography(delegate = fallback, aeadProvider = fastAeadProvider)
}

internal actual fun platformSecurityCryptography(): PlatformSecurityCryptography =
    androidSecurityCryptography

private fun selectFastChaChaProvider(vararg names: String): Provider? {
    for (name in names) {
        val provider = Security.getProvider(name) ?: continue
        if (probeChaCha20Poly1305(provider)) return provider
    }
    return null
}

private fun probeChaCha20Poly1305(provider: Provider): Boolean {
    return try {
        val key = SecretKeySpec(ByteArray(32), "ChaCha20")
        val iv1 = IvParameterSpec(ByteArray(12) { if (it == 11) 1 else 0 })
        val iv2 = IvParameterSpec(ByteArray(12) { if (it == 11) 2 else 0 })
        val plaintext = byteArrayOf(1, 2, 3, 4)
        val cipher = Cipher.getInstance("ChaCha20-Poly1305", provider)
        cipher.init(Cipher.ENCRYPT_MODE, key, iv1)
        val framed = ByteArray(SECURE_RECORD_HEADER_SIZE_BYTES + plaintext.size + NOISE_AEAD_TAG_SIZE_BYTES)
        val written = cipher.doFinal(plaintext, 0, plaintext.size, framed, SECURE_RECORD_HEADER_SIZE_BYTES)
        if (written != plaintext.size + NOISE_AEAD_TAG_SIZE_BYTES) return false
        cipher.init(Cipher.DECRYPT_MODE, key, iv1)
        val decrypted = cipher.doFinal(framed, SECURE_RECORD_HEADER_SIZE_BYTES, written)
        if (!decrypted.contentEquals(plaintext)) return false
        // Also verify empty plaintext and consecutive nonce reuse on the same Cipher instance.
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
) : PlatformSecurityCryptography by delegate {

    // ThreadLocal.withInitial requires Android API 26; library minSdk is 24.
    private val sha256ThreadLocal: ThreadLocal<MessageDigest> = object : ThreadLocal<MessageDigest>() {
        override fun initialValue(): MessageDigest = MessageDigest.getInstance("SHA-256")
    }

    override fun sha256(bytes: ByteArray): ByteArray {
        val digest = sha256ThreadLocal.get() ?: MessageDigest.getInstance("SHA-256")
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
        secretKey = null
        cipher = null
    }
}
