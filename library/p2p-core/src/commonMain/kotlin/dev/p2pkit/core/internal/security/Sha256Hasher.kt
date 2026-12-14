package dev.p2pkit.core.internal.security

import dev.p2pkit.core.transfer.Sha256Digest

/** Platform-accelerated streaming SHA-256 implementation shared by all targets. */
internal expect class Sha256Hasher() {
    fun update(bytes: ByteArray, offset: Int = 0, byteCount: Int = bytes.size - offset)

    fun finish(): Sha256Digest
}

internal fun sha256(bytes: ByteArray): Sha256Digest =
    Sha256Hasher().also { it.update(bytes) }.finish()
