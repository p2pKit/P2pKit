package dev.p2pkit.core.transfer

import dev.p2pkit.core.internal.security.Sha256Hasher
import dev.p2pkit.core.internal.security.noise.NoiseCipherState
import dev.p2pkit.core.internal.security.noise.SECURE_RECORD_MAX_PLAINTEXT_BYTES
import dev.p2pkit.core.internal.security.noise.SecureRecordFrame
import dev.p2pkit.core.protocol.Frame
import dev.p2pkit.core.protocol.FrameCodec
import dev.p2pkit.core.protocol.FrameFlags
import dev.p2pkit.core.protocol.FrameReader
import dev.p2pkit.core.protocol.MessageId
import dev.p2pkit.core.protocol.PacketType
import dev.p2pkit.core.protocol.ProtocolConstants
import dev.p2pkit.core.security.platformSecurityCryptography
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * Deterministic JVM verification and opt-in throughput harness (`-Dp2pkit.benchmarks=true`)
 * for SHA-256 hashing, Noise ChaCha20-Poly1305 record framing, FrameReader decoding, and
 * prepared-file preflight hashing.
 */
class CryptoAndTransferBenchmarkJvmTest {

    @Test
    fun hardwareCryptoAndFramingFastPathRoundTrip() = runBlocking {
        val sample = ByteArray(256 * 1024) { ((it * 29 + 11) and 0xFF).toByte() }
        val file = Files.createTempFile("p2pkit-bench-verify-", ".bin").toFile()
        try {
            file.writeBytes(sample)
            val prepared = prepareJvmFileSource(file)
            val expected = Sha256Hasher().also { it.update(sample) }.finish()
            assertEquals(expected, prepared.sha256)
            assertEquals(sample.size.toLong(), prepared.sizeBytes)

            val crypto = platformSecurityCryptography()
            val key = ByteArray(32) { (it + 5).toByte() }
            val sender = NoiseCipherState(crypto).apply { initializeKey(key) }
            val receiver = NoiseCipherState(crypto).apply { initializeKey(key) }
            try {
                val frame = Frame(
                    type = PacketType.FILE_DATA,
                    flags = FrameFlags.LAST_CHUNK.toByte(),
                    messageId = MessageId(ByteArray(MessageId.SIZE) { 7 }),
                    chunkIndex = 0,
                    totalChunks = 1,
                    payload = sample.copyOfRange(0, 65_536),
                    version = ProtocolConstants.SECURE_VERSION,
                )
                val encoded = FrameCodec.encode(frame)
                val reader = FrameReader(expectedVersion = ProtocolConstants.SECURE_VERSION)
                val decoded = mutableListOf<Frame>()
                var offset = 0
                while (offset < encoded.size) {
                    val len = minOf(SECURE_RECORD_MAX_PLAINTEXT_BYTES, encoded.size - offset)
                    val record = sender.encryptIntoLengthPrefixedFrame(
                        associatedData = ByteArray(0),
                        plaintext = encoded,
                        plaintextOffset = offset,
                        plaintextLength = len,
                    )
                    val plaintext = receiver.decryptWithAd(ByteArray(0), SecureRecordFrame.decode(record))
                    decoded += reader.feed(plaintext)
                    offset += len
                }
                assertEquals(1, decoded.size)
                assertContentEquals(frame.payload, decoded.single().payload)
            } finally {
                sender.destroy()
                receiver.destroy()
            }
        } finally {
            file.delete()
        }
    }

    @Test
    fun throughputBenchmarkOptIn() = runBlocking {
        if (System.getProperty("p2pkit.benchmarks") != "true") return@runBlocking
        val payload = ByteArray(32 * 1024 * 1024) { ((it * 31 + 13) and 0xFF).toByte() }

        val shaStart = System.nanoTime()
        val digest = Sha256Hasher().also { it.update(payload) }.finish()
        val shaNanos = maxOf(1L, System.nanoTime() - shaStart)

        val crypto = platformSecurityCryptography()
        val key = ByteArray(32) { (it + 9).toByte() }
        val sender = NoiseCipherState(crypto).apply { initializeKey(key) }
        val receiver = NoiseCipherState(crypto).apply { initializeKey(key) }
        val aeadStart = System.nanoTime()
        var decryptedTotal = 0L
        try {
            var offset = 0
            while (offset < payload.size) {
                val len = minOf(SECURE_RECORD_MAX_PLAINTEXT_BYTES, payload.size - offset)
                val record = sender.encryptIntoLengthPrefixedFrame(
                    associatedData = ByteArray(0),
                    plaintext = payload,
                    plaintextOffset = offset,
                    plaintextLength = len,
                )
                val plaintext = receiver.decryptWithAd(ByteArray(0), SecureRecordFrame.decode(record))
                decryptedTotal += plaintext.size
                offset += len
            }
        } finally {
            sender.destroy()
            receiver.destroy()
        }
        val aeadNanos = maxOf(1L, System.nanoTime() - aeadStart)
        assertEquals(payload.size.toLong(), decryptedTotal)

        val file: File = Files.createTempFile("p2pkit-bench-", ".bin").toFile()
        val prepNanos = try {
            file.writeBytes(payload)
            val start = System.nanoTime()
            val prepared = prepareJvmFileSource(file)
            assertEquals(digest, prepared.sha256)
            maxOf(1L, System.nanoTime() - start)
        } finally {
            file.delete()
        }

        val megabytes = payload.size.toDouble() / (1024.0 * 1024.0)
        println(
            "P2pKit JVM benchmark (32 MiB): " +
                "sha256=${"%.1f".format(megabytes / (shaNanos / 1e9))} MiB/s, " +
                "noiseAeadRoundTrip=${"%.1f".format(megabytes / (aeadNanos / 1e9))} MiB/s, " +
                "prepareFileSource=${"%.1f".format(megabytes / (prepNanos / 1e9))} MiB/s"
        )
    }
}
