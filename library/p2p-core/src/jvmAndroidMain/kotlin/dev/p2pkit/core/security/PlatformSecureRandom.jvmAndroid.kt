package dev.p2pkit.core.security

import java.security.SecureRandom
import kotlin.random.Random

internal actual fun platformSecureRandom(): Random = JvmAndroidPlatformSecureRandom

private object JvmAndroidPlatformSecureRandom : Random() {
    // ThreadLocal.withInitial requires Android API 26; library minSdk is 24.
    private val secureRandomThreadLocal: ThreadLocal<SecureRandom> =
        object : ThreadLocal<SecureRandom>() {
            override fun initialValue(): SecureRandom = SecureRandom()
        }

    private fun currentRandom(): SecureRandom = secureRandomThreadLocal.get() ?: SecureRandom()

    override fun nextBits(bitCount: Int): Int {
        require(bitCount in 0..32) { "bitCount must be in 0..32, got $bitCount" }
        if (bitCount == 0) return 0
        return currentRandom().nextInt() ushr (32 - bitCount)
    }

    override fun nextBytes(array: ByteArray, fromIndex: Int, toIndex: Int): ByteArray {
        require(fromIndex in 0..array.size && toIndex in 0..array.size) {
            "fromIndex ($fromIndex) or toIndex ($toIndex) are out of range: 0..${array.size}"
        }
        require(fromIndex <= toIndex) {
            "fromIndex ($fromIndex) must not be greater than toIndex ($toIndex)"
        }
        val length = toIndex - fromIndex
        if (length == 0) return array
        if (fromIndex == 0 && toIndex == array.size) {
            currentRandom().nextBytes(array)
            return array
        }
        val slice = ByteArray(length)
        try {
            currentRandom().nextBytes(slice)
            slice.copyInto(array, destinationOffset = fromIndex)
        } finally {
            slice.fill(0)
        }
        return array
    }
}
