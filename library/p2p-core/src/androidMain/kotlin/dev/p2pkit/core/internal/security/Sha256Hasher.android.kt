package dev.p2pkit.core.internal.security

import dev.p2pkit.core.transfer.Sha256Digest
import java.security.MessageDigest

internal actual fun Sha256Hasher(): Sha256Hasher = AndroidSha256Hasher()

private class AndroidSha256Hasher : Sha256Hasher {
    private val digest: MessageDigest = MessageDigest.getInstance("SHA-256")
    private var finished: Boolean = false

    override fun update(bytes: ByteArray, offset: Int, byteCount: Int) {
        check(!finished) { "SHA-256 hasher is already finished" }
        require(offset >= 0 && byteCount >= 0 && offset <= bytes.size - byteCount) {
            "Invalid SHA-256 input range"
        }
        if (byteCount > 0) {
            digest.update(bytes, offset, byteCount)
        }
    }

    override fun finish(): Sha256Digest {
        check(!finished) { "SHA-256 hasher is already finished" }
        finished = true
        val output = digest.digest()
        return Sha256Digest(output).also { output.fill(0) }
    }
}
