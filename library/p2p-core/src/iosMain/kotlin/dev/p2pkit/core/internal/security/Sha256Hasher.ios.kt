@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package dev.p2pkit.core.internal.security

import dev.p2pkit.core.transfer.Sha256Digest
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.usePinned
import platform.CoreCrypto.CC_SHA256_CTX
import platform.CoreCrypto.CC_SHA256_Final
import platform.CoreCrypto.CC_SHA256_Init
import platform.CoreCrypto.CC_SHA256_Update

internal actual fun Sha256Hasher(): Sha256Hasher = IosSha256Hasher()

private class IosSha256Hasher : Sha256Hasher {
    // 4-byte aligned GC-owned storage for the POD CC_SHA256_CTX struct: zero nativeHeap leaks.
    private val contextWords = IntArray(((sizeOf<CC_SHA256_CTX>().toInt()) + 3) / 4)
    private var finished: Boolean = false

    init {
        contextWords.usePinned { pinned ->
            CC_SHA256_Init(pinned.addressOf(0).reinterpret<CC_SHA256_CTX>())
        }
    }

    override fun update(bytes: ByteArray, offset: Int, byteCount: Int) {
        check(!finished) { "SHA-256 hasher is already finished" }
        require(offset >= 0 && byteCount >= 0 && offset <= bytes.size - byteCount) {
            "Invalid SHA-256 input range"
        }
        if (byteCount == 0) return
        contextWords.usePinned { ctxPinned ->
            bytes.usePinned { dataPinned ->
                CC_SHA256_Update(
                    ctxPinned.addressOf(0).reinterpret<CC_SHA256_CTX>(),
                    dataPinned.addressOf(offset),
                    byteCount.toUInt()
                )
            }
        }
    }

    override fun finish(): Sha256Digest {
        check(!finished) { "SHA-256 hasher is already finished" }
        finished = true
        val output = ByteArray(Sha256Digest.SIZE_BYTES)
        try {
            contextWords.usePinned { ctxPinned ->
                output.usePinned { outPinned ->
                    CC_SHA256_Final(
                        outPinned.addressOf(0).reinterpret<UByteVar>(),
                        ctxPinned.addressOf(0).reinterpret<CC_SHA256_CTX>()
                    )
                }
            }
            return Sha256Digest(output)
        } finally {
            contextWords.fill(0)
            output.fill(0)
        }
    }
}
