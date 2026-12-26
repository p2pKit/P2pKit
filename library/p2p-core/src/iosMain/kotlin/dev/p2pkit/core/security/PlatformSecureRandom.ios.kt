@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package dev.p2pkit.core.security

import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Security.SecRandomCopyBytes
import platform.Security.errSecSuccess
import platform.Security.kSecRandomDefault
import kotlin.random.Random

internal actual fun platformSecureRandom(): Random = IosPlatformSecureRandom

private object IosPlatformSecureRandom : Random() {
    override fun nextBits(bitCount: Int): Int {
        require(bitCount in 0..32) { "bitCount must be in 0..32, got $bitCount" }
        if (bitCount == 0) return 0
        val buffer = ByteArray(4)
        try {
            fillBytes(buffer, 0, 4)
            val value = ((buffer[0].toInt() and 0xFF) shl 24) or
                ((buffer[1].toInt() and 0xFF) shl 16) or
                ((buffer[2].toInt() and 0xFF) shl 8) or
                (buffer[3].toInt() and 0xFF)
            return value ushr (32 - bitCount)
        } finally {
            buffer.fill(0)
        }
    }

    override fun nextBytes(array: ByteArray, fromIndex: Int, toIndex: Int): ByteArray {
        require(fromIndex in 0..array.size && toIndex in 0..array.size) {
            "fromIndex ($fromIndex) or toIndex ($toIndex) are out of range: 0..${array.size}"
        }
        require(fromIndex <= toIndex) {
            "fromIndex ($fromIndex) must not be greater than toIndex ($toIndex)"
        }
        val length = toIndex - fromIndex
        if (length > 0) {
            fillBytes(array, fromIndex, length)
        }
        return array
    }

    private fun fillBytes(destination: ByteArray, offset: Int, length: Int) {
        val status = destination.usePinned { pinned ->
            SecRandomCopyBytes(kSecRandomDefault, length.toULong(), pinned.addressOf(offset))
        }
        check(status == errSecSuccess) {
            "Platform CSPRNG unavailable (SecRandomCopyBytes status=$status)"
        }
    }
}
