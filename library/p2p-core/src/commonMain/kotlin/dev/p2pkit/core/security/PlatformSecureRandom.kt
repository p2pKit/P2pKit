package dev.p2pkit.core.security

import kotlin.random.Random

/**
 * Cryptographically secure [Random] backed by the platform CSPRNG
 * (`java.security.SecureRandom` on JVM/Android, `SecRandomCopyBytes` on iOS).
 */
internal object PlatformSecureRandom : Random() {
    override fun nextBits(bitCount: Int): Int = platformSecureRandom().nextBits(bitCount)

    override fun nextBytes(array: ByteArray, fromIndex: Int, toIndex: Int): ByteArray =
        platformSecureRandom().nextBytes(array, fromIndex, toIndex)
}

internal expect fun platformSecureRandom(): Random
