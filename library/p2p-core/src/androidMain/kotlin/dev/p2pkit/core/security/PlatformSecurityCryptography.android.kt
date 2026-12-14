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

private fun probeChaCha20Poly1305(provider: Provider): Boolean = try {
    val key = SecretKeySpec(ByteArray(32), "ChaCha20")
    val iv = IvParameterSpec(ByteArray(12))
    val plaintext = byteArrayOf(1, 2, 3, 4)
    val cipher = Cipher.getInstance("ChaCha20-Poly1305", provider)
    cipher.init(Cipher.ENCRYPT_MODE, key, iv)
    val ciphertext = cipher.doFinal(plaintext)
    cipher.init(Cipher.DECRYPT_MODE, key, iv)
    val decrypted = cipher.doFinal(ciphertext)
    decrypted.contentEquals(plaintext)
} catch (_: Exception) {
    false
}

private class AndroidJceAcceleratedSecurityCryptography(
    private val delegate: PlatformSecurityCryptography,
    private val aeadProvider: Provider,
) : PlatformSecurityCryptography by delegate {

    override fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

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
        return activeCipher.doFinal(plaintext, plaintextOffset, plaintextLength)
    }

    override fun encryptIntoLengthPrefixedFrame(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
    ): ByteArray {
        require(nonce.size == 12) { "ChaCha20-Poly1305 nonce must be 12 bytes" }
        val activeCipher = checkNotNull(cipher) { "Noise AEAD cipher is destroyed" }
        val activeKey = checkNotNull(secretKey) { "Noise AEAD cipher is destroyed" }
        val ciphertextLength = plaintextLength + NOISE_AEAD_TAG_SIZE_BYTES
        val output = ByteArray(SECURE_RECORD_HEADER_SIZE_BYTES + ciphertextLength)
        output[0] = (ciphertextLength ushr 8).toByte()
        output[1] = ciphertextLength.toByte()
        activeCipher.init(Cipher.ENCRYPT_MODE, activeKey, IvParameterSpec(nonce))
        if (associatedData.isNotEmpty()) activeCipher.updateAAD(associatedData)
        val written = activeCipher.doFinal(
            plaintext,
            plaintextOffset,
            plaintextLength,
            output,
            SECURE_RECORD_HEADER_SIZE_BYTES
        )
        check(written == ciphertextLength) {
            "ChaCha20-Poly1305 wrote $written bytes, expected $ciphertextLength"
        }
        return output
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
