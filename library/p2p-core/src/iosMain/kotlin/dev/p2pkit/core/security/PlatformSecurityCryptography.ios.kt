@file:OptIn(
    kotlinx.cinterop.BetaInteropApi::class,
    kotlinx.cinterop.ExperimentalForeignApi::class,
)

package dev.p2pkit.core.security

import dev.p2pkit.core.internal.security.noise.NOISE_AEAD_KEY_SIZE_BYTES
import dev.p2pkit.core.internal.security.noise.NOISE_AEAD_TAG_SIZE_BYTES
import dev.p2pkit.core.internal.security.noise.NoiseAeadCipher
import dev.p2pkit.core.internal.security.noise.SECURE_RECORD_HEADER_SIZE_BYTES
import dev.p2pkit.core.internal.security.noise.SecureRecordFrame
import dev.p2pkit.core.internal.security.noise.wipe
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.cryptokit.CryptoKit
import dev.whyoleg.cryptography.providers.cryptokit.internal.swift.DwcCryptoKitInterop.DwcChaCha20Poly1305
import kotlinx.cinterop.ObjCObjectVar
import kotlinx.cinterop.Pinned
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.autoreleasepool
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.CoreCrypto.CC_SHA256
import platform.Foundation.NSData
import platform.Foundation.NSError
import platform.Foundation.NSMakeRange
import platform.Foundation.data
import platform.Foundation.dataWithBytesNoCopy
import platform.Foundation.getBytes

private const val CHACHA20_POLY1305_NONCE_SIZE_BYTES: Int = 12
private val EMPTY_NS_DATA: NSData = NSData.data()

private val IOS_RFC8439_KEY: ByteArray = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { (0x80 + it).toByte() }
private val IOS_RFC8439_NONCE: ByteArray = byteArrayOf(
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
)
private val IOS_RFC8439_AAD: ByteArray = byteArrayOf(
    0x50, 0x51, 0x52, 0x53, 0xc0.toByte(), 0xc1.toByte(), 0xc2.toByte(), 0xc3.toByte(),
    0xc4.toByte(), 0xc5.toByte(), 0xc6.toByte(), 0xc7.toByte(),
)
private val IOS_RFC8439_PLAINTEXT: ByteArray = (
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for " +
        "the future, sunscreen would be it."
    ).encodeToByteArray()
private val IOS_RFC8439_EXPECTED_CT_TAG: ByteArray = (
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
        "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
    ).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
private val IOS_REKEY_KEY0: ByteArray = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { it.toByte() }
private val IOS_REKEY_MAX_NONCE: ByteArray = byteArrayOf(
    0x00, 0x00, 0x00, 0x00,
    0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte(),
    0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte(),
)
private val IOS_REKEY_EXPECTED_KEY1: ByteArray =
    "50835543a205b22c9323f2022bc4f67d838f90e61d5ccf33c4513e01f85b5042"
        .chunked(2).map { it.toInt(16).toByte() }.toByteArray()

private val iosCryptoKitSliceBridgeSupported: Boolean by lazy {
    probeIosCryptoKitSliceChaCha20Poly1305()
}

private val iosSecurityCryptography: PlatformSecurityCryptography by lazy {
    IosAcceleratedSecurityCryptography(
        delegate = ProviderSecurityCryptography(CryptographyProvider.CryptoKit),
        useSliceBridge = iosCryptoKitSliceBridgeSupported,
    )
}

internal actual fun platformSecurityCryptography(): PlatformSecurityCryptography =
    iosSecurityCryptography

internal fun isIosCryptoKitSliceBridgeActive(): Boolean = iosCryptoKitSliceBridgeSupported

internal fun probeIosCryptoKitSliceChaCha20Poly1305(): Boolean = try {
    val cipher = CryptoKitSliceChaCha20Poly1305Cipher(IOS_RFC8439_KEY)
    try {
        // 1. RFC 8439 section 2.8.2 KAT with non-zero plaintext offset and output offset.
        val paddedPlaintext = ByteArray(IOS_RFC8439_PLAINTEXT.size + 11) { 0x5a.toByte() }
        IOS_RFC8439_PLAINTEXT.copyInto(paddedPlaintext, destinationOffset = 5)
        val framed = ByteArray(
            7 + SECURE_RECORD_HEADER_SIZE_BYTES + IOS_RFC8439_PLAINTEXT.size + NOISE_AEAD_TAG_SIZE_BYTES + 3,
        ) { 0x3c.toByte() }
        val frameLength = cipher.encryptIntoLengthPrefixedFrame(
            nonce = IOS_RFC8439_NONCE,
            associatedData = IOS_RFC8439_AAD,
            plaintext = paddedPlaintext,
            plaintextOffset = 5,
            plaintextLength = IOS_RFC8439_PLAINTEXT.size,
            output = framed,
            outputOffset = 7,
        )
        val expectedCtLen = IOS_RFC8439_PLAINTEXT.size + NOISE_AEAD_TAG_SIZE_BYTES
        if (frameLength != SECURE_RECORD_HEADER_SIZE_BYTES + expectedCtLen) return false
        val actualCt = framed.copyOfRange(
            7 + SECURE_RECORD_HEADER_SIZE_BYTES,
            7 + SECURE_RECORD_HEADER_SIZE_BYTES + expectedCtLen,
        )
        if (!actualCt.contentEquals(IOS_RFC8439_EXPECTED_CT_TAG)) return false
        val decrypted = cipher.decrypt(
            nonce = IOS_RFC8439_NONCE,
            associatedData = IOS_RFC8439_AAD,
            ciphertext = framed,
            ciphertextOffset = 7 + SECURE_RECORD_HEADER_SIZE_BYTES,
            ciphertextLength = expectedCtLen,
        )
        if (!decrypted.contentEquals(IOS_RFC8439_PLAINTEXT)) return false

        // 2. Verify 1-bit flipped tag is rejected.
        val tamperedTag = actualCt.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
        val tagRejected = try {
            cipher.decrypt(IOS_RFC8439_NONCE, IOS_RFC8439_AAD, tamperedTag)
            false
        } catch (_: Exception) {
            true
        }
        if (!tagRejected) return false

        // 3. Verify 1-bit flipped AAD is rejected.
        val tamperedAad = IOS_RFC8439_AAD.copyOf().apply { this[0] = (this[0].toInt() xor 1).toByte() }
        val aadRejected = try {
            cipher.decrypt(IOS_RFC8439_NONCE, tamperedAad, actualCt)
            false
        } catch (_: Exception) {
            true
        }
        if (!aadRejected) return false

        // 4. Verify empty plaintext and empty AAD round-trip cleanly.
        val nonce2 = ByteArray(CHACHA20_POLY1305_NONCE_SIZE_BYTES) { if (it == 11) 2 else 0 }
        val emptyCt = cipher.encrypt(nonce2, ByteArray(0), ByteArray(0))
        if (emptyCt.size != NOISE_AEAD_TAG_SIZE_BYTES) return false
        if (cipher.decrypt(nonce2, ByteArray(0), emptyCt).isNotEmpty()) return false
    } finally {
        cipher.destroy()
    }

    // 5. Verify Noise Rev. 34 §11.3 Rekey() maxnonce (2^64 - 1) known-answer vector.
    val rekeyCipher = CryptoKitSliceChaCha20Poly1305Cipher(IOS_REKEY_KEY0)
    try {
        val rekeyOut = rekeyCipher.encrypt(
            nonce = IOS_REKEY_MAX_NONCE,
            associatedData = ByteArray(0),
            plaintext = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES),
        )
        rekeyOut.size == NOISE_AEAD_KEY_SIZE_BYTES + NOISE_AEAD_TAG_SIZE_BYTES &&
            rekeyOut.copyOfRange(0, NOISE_AEAD_KEY_SIZE_BYTES).contentEquals(IOS_REKEY_EXPECTED_KEY1)
    } finally {
        rekeyCipher.destroy()
    }
} catch (_: Throwable) {
    false
}

private class IosAcceleratedSecurityCryptography(
    private val delegate: PlatformSecurityCryptography,
    private val useSliceBridge: Boolean,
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

    override fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        if (!useSliceBridge) {
            return autoreleasepool {
                delegate.chacha20Poly1305Encrypt(key, nonce, associatedData, plaintext)
            }
        }
        val cipher = CryptoKitSliceChaCha20Poly1305Cipher(key)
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
        if (!useSliceBridge) {
            return autoreleasepool {
                delegate.chacha20Poly1305Decrypt(key, nonce, associatedData, ciphertext)
            }
        }
        val cipher = CryptoKitSliceChaCha20Poly1305Cipher(key)
        return try {
            cipher.decrypt(nonce, associatedData, ciphertext)
        } finally {
            cipher.destroy()
        }
    }

    override fun newChaCha20Poly1305Cipher(key: ByteArray): NoiseAeadCipher? {
        if (useSliceBridge) {
            return CryptoKitSliceChaCha20Poly1305Cipher(key)
        }
        return autoreleasepool {
            val inner = delegate.newChaCha20Poly1305Cipher(key) ?: return@autoreleasepool null
            AutoreleasePooledNoiseAeadCipher(inner)
        }
    }
}

/**
 * Direct CryptoKit ChaCha20-Poly1305 slice/in-place AEAD bridge using the
 * `DwcChaCha20Poly1305` ObjC/Swift interop already shipped by `cryptography-provider-cryptokit`.
 *
 * All Kotlin `ByteArray` buffers are pinned strictly outside `autoreleasepool { memScoped { ... } }`
 * so every no-copy `NSData` view and CryptoKit result `NSData` is released before any array unpins.
 */
private class CryptoKitSliceChaCha20Poly1305Cipher(
    key: ByteArray,
) : NoiseAeadCipher {
    private var keyBytes: ByteArray? = key.also {
        require(it.size == NOISE_AEAD_KEY_SIZE_BYTES) {
            "ChaCha20-Poly1305 key must be $NOISE_AEAD_KEY_SIZE_BYTES bytes"
        }
    }.copyOf()

    override fun encrypt(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
    ): ByteArray {
        require(
            plaintextOffset >= 0 &&
                plaintextLength >= 0 &&
                plaintextOffset <= plaintext.size - plaintextLength,
        ) {
            "Invalid ChaCha20-Poly1305 plaintext slice"
        }
        val ciphertextLength = plaintextLength + NOISE_AEAD_TAG_SIZE_BYTES
        val output = ByteArray(ciphertextLength)
        encryptInto(
            nonce = nonce,
            associatedData = associatedData,
            plaintext = plaintext,
            plaintextOffset = plaintextOffset,
            plaintextLength = plaintextLength,
            output = output,
            destOffset = 0,
        )
        return output
    }

    override fun encryptIntoLengthPrefixedFrame(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
    ): ByteArray {
        val ciphertextLength = validatedFrameCiphertextLength(plaintextLength)
        require(plaintextOffset >= 0 && plaintextOffset <= plaintext.size - plaintextLength) {
            "Invalid ChaCha20-Poly1305 plaintext slice"
        }
        val output = ByteArray(SECURE_RECORD_HEADER_SIZE_BYTES + ciphertextLength)
        encryptIntoLengthPrefixedFrame(
            nonce = nonce,
            associatedData = associatedData,
            plaintext = plaintext,
            plaintextOffset = plaintextOffset,
            plaintextLength = plaintextLength,
            output = output,
            outputOffset = 0,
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
        require(nonce.size == CHACHA20_POLY1305_NONCE_SIZE_BYTES) {
            "ChaCha20-Poly1305 nonce must be $CHACHA20_POLY1305_NONCE_SIZE_BYTES bytes"
        }
        val ciphertextLength = validatedFrameCiphertextLength(plaintextLength)
        require(plaintextOffset >= 0 && plaintextOffset <= plaintext.size - plaintextLength) {
            "Invalid ChaCha20-Poly1305 plaintext slice"
        }
        checkNotNull(keyBytes) { "Noise AEAD cipher is destroyed" }
        val frameLength = SECURE_RECORD_HEADER_SIZE_BYTES + ciphertextLength
        require(outputOffset >= 0 && outputOffset <= output.size - frameLength) {
            "Insufficient output buffer capacity for secure record frame"
        }
        output[outputOffset] = (ciphertextLength ushr 8).toByte()
        output[outputOffset + 1] = ciphertextLength.toByte()
        encryptInto(
            nonce = nonce,
            associatedData = associatedData,
            plaintext = plaintext,
            plaintextOffset = plaintextOffset,
            plaintextLength = plaintextLength,
            output = output,
            destOffset = outputOffset + SECURE_RECORD_HEADER_SIZE_BYTES,
        )
        return frameLength
    }

    private fun validatedFrameCiphertextLength(plaintextLength: Int): Int {
        require(plaintextLength >= 0) { "ChaCha20-Poly1305 plaintextLength must be non-negative" }
        val ciphertextLength = if (plaintextLength > Int.MAX_VALUE - NOISE_AEAD_TAG_SIZE_BYTES) {
            Int.MAX_VALUE
        } else {
            plaintextLength + NOISE_AEAD_TAG_SIZE_BYTES
        }
        SecureRecordFrame.validateCiphertextLength(ciphertextLength)
        return ciphertextLength
    }

    override fun decrypt(
        nonce: ByteArray,
        associatedData: ByteArray,
        ciphertext: ByteArray,
        ciphertextOffset: Int,
        ciphertextLength: Int,
    ): ByteArray {
        require(nonce.size == CHACHA20_POLY1305_NONCE_SIZE_BYTES) {
            "ChaCha20-Poly1305 nonce must be $CHACHA20_POLY1305_NONCE_SIZE_BYTES bytes"
        }
        require(
            ciphertextOffset >= 0 &&
                ciphertextLength >= NOISE_AEAD_TAG_SIZE_BYTES &&
                ciphertextOffset <= ciphertext.size - ciphertextLength,
        ) {
            "Invalid ChaCha20-Poly1305 ciphertext slice"
        }
        val activeKey = checkNotNull(keyBytes) { "Noise AEAD cipher is destroyed" }
        val bodyLength = ciphertextLength - NOISE_AEAD_TAG_SIZE_BYTES
        val tagOffset = ciphertextOffset + bodyLength
        val output = ByteArray(bodyLength)
        activeKey.usePinned { keyPinned ->
            nonce.usePinned { noncePinned ->
                associatedData.usePinnedOrEmpty(0, associatedData.size) { aadPinned ->
                    ciphertext.usePinned { ctPinned ->
                        output.usePinnedOrEmpty(0, bodyLength) { outPinned ->
                            autoreleasepool {
                                memScoped {
                                    val errorPtr = alloc<ObjCObjectVar<NSError?>>()
                                    val keyData = NSData.dataWithBytesNoCopy(
                                        keyPinned.addressOf(0),
                                        NOISE_AEAD_KEY_SIZE_BYTES.toULong(),
                                        freeWhenDone = false,
                                    )
                                    val nonceData = NSData.dataWithBytesNoCopy(
                                        noncePinned.addressOf(0),
                                        CHACHA20_POLY1305_NONCE_SIZE_BYTES.toULong(),
                                        freeWhenDone = false,
                                    )
                                    val ctData = pinnedSliceData(ctPinned, ciphertextOffset, bodyLength)
                                    val tagData = NSData.dataWithBytesNoCopy(
                                        ctPinned.addressOf(tagOffset),
                                        NOISE_AEAD_TAG_SIZE_BYTES.toULong(),
                                        freeWhenDone = false,
                                    )
                                    val aadData = pinnedSliceData(aadPinned, 0, associatedData.size)
                                    val decrypted = DwcChaCha20Poly1305.decryptWithKey(
                                        keyData,
                                        nonce = nonceData,
                                        ciphertext = ctData,
                                        tag = tagData,
                                        authenticatedData = aadData,
                                        error = errorPtr.ptr,
                                    ) ?: throw IllegalStateException(
                                        errorPtr.value?.localizedDescription
                                            ?: "CryptoKit ChaCha20-Poly1305 decryption failed",
                                    )
                                    check(decrypted.length == bodyLength.toULong()) {
                                        "CryptoKit ChaCha20-Poly1305 returned ${decrypted.length} plaintext bytes, " +
                                            "expected $bodyLength"
                                    }
                                    if (bodyLength > 0) {
                                        decrypted.getBytes(
                                            checkNotNull(outPinned).addressOf(0),
                                            NSMakeRange(0uL, bodyLength.toULong()),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return output
    }

    override fun destroy() {
        keyBytes?.wipe()
        keyBytes = null
    }

    private fun encryptInto(
        nonce: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
        output: ByteArray,
        destOffset: Int,
    ) {
        require(nonce.size == CHACHA20_POLY1305_NONCE_SIZE_BYTES) {
            "ChaCha20-Poly1305 nonce must be $CHACHA20_POLY1305_NONCE_SIZE_BYTES bytes"
        }
        require(
            plaintextOffset >= 0 &&
                plaintextLength >= 0 &&
                plaintextOffset <= plaintext.size - plaintextLength,
        ) {
            "Invalid ChaCha20-Poly1305 plaintext slice"
        }
        val activeKey = checkNotNull(keyBytes) { "Noise AEAD cipher is destroyed" }
        val ciphertextLength = plaintextLength + NOISE_AEAD_TAG_SIZE_BYTES
        require(destOffset >= 0 && destOffset <= output.size - ciphertextLength) {
            "Insufficient output buffer capacity for ChaCha20-Poly1305 ciphertext"
        }
        activeKey.usePinned { keyPinned ->
            nonce.usePinned { noncePinned ->
                associatedData.usePinnedOrEmpty(0, associatedData.size) { aadPinned ->
                    plaintext.usePinnedOrEmpty(plaintextOffset, plaintextLength) { ptPinned ->
                        output.usePinned { outPinned ->
                            autoreleasepool {
                                memScoped {
                                    val errorPtr = alloc<ObjCObjectVar<NSError?>>()
                                    val keyData = NSData.dataWithBytesNoCopy(
                                        keyPinned.addressOf(0),
                                        NOISE_AEAD_KEY_SIZE_BYTES.toULong(),
                                        freeWhenDone = false,
                                    )
                                    val nonceData = NSData.dataWithBytesNoCopy(
                                        noncePinned.addressOf(0),
                                        CHACHA20_POLY1305_NONCE_SIZE_BYTES.toULong(),
                                        freeWhenDone = false,
                                    )
                                    val ptData = pinnedSliceData(ptPinned, plaintextOffset, plaintextLength)
                                    val aadData = pinnedSliceData(aadPinned, 0, associatedData.size)
                                    val combined = DwcChaCha20Poly1305.encryptWithKey(
                                        keyData,
                                        nonce = nonceData,
                                        plaintext = ptData,
                                        authenticatedData = aadData,
                                        error = errorPtr.ptr,
                                    ) ?: throw IllegalStateException(
                                        errorPtr.value?.localizedDescription
                                            ?: "CryptoKit ChaCha20-Poly1305 encryption failed",
                                    )
                                    // DwcChaCha20Poly1305 returns nonce (12B) || ciphertext || tag (16B).
                                    val expectedCombinedLength =
                                        (CHACHA20_POLY1305_NONCE_SIZE_BYTES + ciphertextLength).toULong()
                                    check(combined.length == expectedCombinedLength) {
                                        "CryptoKit ChaCha20-Poly1305 returned ${combined.length} bytes, " +
                                            "expected $expectedCombinedLength"
                                    }
                                    combined.getBytes(
                                        outPinned.addressOf(destOffset),
                                        NSMakeRange(
                                            CHACHA20_POLY1305_NONCE_SIZE_BYTES.toULong(),
                                            ciphertextLength.toULong(),
                                        ),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private inline fun <R> ByteArray.usePinnedOrEmpty(
    offset: Int,
    length: Int,
    block: (Pinned<ByteArray>?) -> R,
): R {
    require(offset >= 0 && length >= 0 && offset <= size - length) {
        "Invalid byte slice: offset=$offset, length=$length, size=$size"
    }
    return if (length == 0) {
        block(null)
    } else {
        usePinned { pinned -> block(pinned) }
    }
}

private fun pinnedSliceData(pinned: Pinned<ByteArray>?, offset: Int, length: Int): NSData =
    if (length == 0) {
        EMPTY_NS_DATA
    } else {
        NSData.dataWithBytesNoCopy(
            checkNotNull(pinned).addressOf(offset),
            length.toULong(),
            freeWhenDone = false,
        )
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
