@file:OptIn(
    kotlinx.cinterop.BetaInteropApi::class,
    kotlinx.cinterop.ExperimentalForeignApi::class,
)

package dev.p2pkit.core.security

import dev.p2pkit.core.internal.security.noise.NoiseAeadCipher
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.cryptokit.CryptoKit
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.autoreleasepool
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import platform.CoreCrypto.CC_SHA256

private val iosSecurityCryptography: PlatformSecurityCryptography by lazy {
    IosAcceleratedSecurityCryptography(ProviderSecurityCryptography(CryptographyProvider.CryptoKit))
}

internal actual fun platformSecurityCryptography(): PlatformSecurityCryptography =
    iosSecurityCryptography

private class IosAcceleratedSecurityCryptography(
    private val delegate: PlatformSecurityCryptography,
) : PlatformSecurityCryptography by delegate {

    override fun sha256(bytes: ByteArray): ByteArray {
        val output = ByteArray(SHA256_SIZE_BYTES)
        output.usePinned { outPinned ->
            if (bytes.isEmpty()) {
                CC_SHA256(outPinned.addressOf(0), 0u, outPinned.addressOf(0).reinterpret<UByteVar>())
            } else {
                bytes.usePinned { inPinned ->
                    CC_SHA256(
                        inPinned.addressOf(0),
                        bytes.size.toUInt(),
                        outPinned.addressOf(0).reinterpret<UByteVar>(),
                    )
                }
            }
        }
        return output
    }

    override fun newChaCha20Poly1305Cipher(key: ByteArray): NoiseAeadCipher? {
        val inner = delegate.newChaCha20Poly1305Cipher(key) ?: return null
        return AutoreleasePooledNoiseAeadCipher(inner)
    }
}

/** Drains Darwin Obj-C CryptoKit temporaries per AEAD record so 1 GiB streams stay flat in RSS. */
private class AutoreleasePooledNoiseAeadCipher(
    private val delegate: NoiseAeadCipher,
) : NoiseAeadCipher {
    override fun encrypt(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
    ): ByteArray = autoreleasepool {
        delegate.encrypt(nonce, associatedData, plaintext, plaintextOffset, plaintextLength)
    }

    override fun encryptIntoLengthPrefixedFrame(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
    ): ByteArray = autoreleasepool {
        delegate.encryptIntoLengthPrefixedFrame(nonce, associatedData, plaintext, plaintextOffset, plaintextLength)
    }

    override fun encryptIntoLengthPrefixedFrame(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
        output: ByteArray,
        outputOffset: Int,
    ): Int = autoreleasepool {
        delegate.encryptIntoLengthPrefixedFrame(
            nonce = nonce,
            associatedData = associatedData,
            plaintext = plaintext,
            plaintextOffset = plaintextOffset,
            plaintextLength = plaintextLength,
            output = output,
            outputOffset = outputOffset,
        )
    }

    override fun decrypt(
        nonce: ByteArray,
        associatedData: ByteArray,
        ciphertext: ByteArray,
        ciphertextOffset: Int,
        ciphertextLength: Int,
    ): ByteArray = autoreleasepool {
        delegate.decrypt(nonce, associatedData, ciphertext, ciphertextOffset, ciphertextLength)
    }

    override fun destroy() {
        delegate.destroy()
    }
}
