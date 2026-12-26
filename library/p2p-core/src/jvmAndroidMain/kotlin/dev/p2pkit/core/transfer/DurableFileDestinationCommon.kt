package dev.p2pkit.core.transfer

import java.io.FileOutputStream
import java.io.IOException
import java.security.SecureRandom
import kotlinx.io.Buffer

internal enum class DestinationState {
    NEW,
    OPEN,
    PUBLISHED,
    COMMITTED,
    ABORTING,
    ABORTED
}

internal data class AbortFailure(val resource: String, val cause: Throwable)

internal const val DURABLE_SINK_BUFFER_BYTES: Int = 256 * 1024

/**
 * Limit the target-derived staging prefix to 48 UTF-16 units, leaving room for
 * the 8-character marker, separator, platform-generated infix and `.part`.
 * This is not a universal 255-byte filesystem guarantee: encoding/component
 * rules differ, and it does not validate or shorten the final target name.
 */
private const val MAX_TEMP_PREFIX_NAME_CHARS: Int = 48

private val STAGING_RANDOM: SecureRandom = SecureRandom()
private const val STAGING_HEX_CHARS: String = "0123456789abcdef"

internal fun tempPrefix(targetName: String): String {
    val sanitized = buildString(minOf(targetName.length, MAX_TEMP_PREFIX_NAME_CHARS)) {
        var index = 0
        while (index < targetName.length) {
            val ch = targetName[index]
            if (ch.isHighSurrogate() && index + 1 < targetName.length && targetName[index + 1].isLowSurrogate()) {
                if (length + 2 > MAX_TEMP_PREFIX_NAME_CHARS) break
                append(ch)
                append(targetName[index + 1])
                index += 2
                continue
            }
            if (length + 1 > MAX_TEMP_PREFIX_NAME_CHARS) break
            append(if (ch.isLetterOrDigit() || ch == '.' || ch == '-' || ch == '_') ch else '_')
            index += 1
        }
    }.ifEmpty { "file" }
    return ".p2pkit-$sanitized."
}

internal fun randomStagingHexToken(): String {
    val bytes = ByteArray(16)
    STAGING_RANDOM.nextBytes(bytes)
    val chars = CharArray(bytes.size * 2)
    for (index in bytes.indices) {
        val value = bytes[index].toInt() and 0xFF
        chars[index * 2] = STAGING_HEX_CHARS[value ushr 4]
        chars[index * 2 + 1] = STAGING_HEX_CHARS[value and 0x0F]
    }
    return chars.concatToString()
}

/**
 * 256 KiB buffered [FileOutputStream] sink with [ByteArrayRawSink] fast path.
 * Cuts `write()` syscalls by 32x compared to `kotlinx.io`'s 8 KiB `OutputStream.asSink()`
 * while preserving exact flush-before-fsync durability on commit.
 */
internal class BufferedFileOutputRawSink(
    private val stream: FileOutputStream,
    bufferSize: Int = DURABLE_SINK_BUFFER_BYTES,
) : ByteArrayRawSink {
    private val buffer = ByteArray(bufferSize)
    private var buffered = 0
    private var closed = false

    override fun writeBytes(bytes: ByteArray, offset: Int, length: Int) {
        check(!closed) { "Sink is closed" }
        require(offset >= 0 && length >= 0 && offset <= bytes.size - length) {
            "Invalid source range"
        }
        if (length == 0) return
        if (length >= buffer.size) {
            flushBuffer()
            stream.write(bytes, offset, length)
            return
        }
        if (length > buffer.size - buffered) {
            flushBuffer()
        }
        bytes.copyInto(buffer, destinationOffset = buffered, startIndex = offset, endIndex = offset + length)
        buffered += length
    }

    override fun write(source: Buffer, byteCount: Long) {
        check(!closed) { "Sink is closed" }
        require(byteCount >= 0L) { "byteCount ($byteCount) < 0" }
        var remaining = byteCount
        while (remaining > 0L) {
            val space = buffer.size - buffered
            if (space == 0) {
                flushBuffer()
                continue
            }
            val toRead = minOf(remaining, space.toLong()).toInt()
            val read = source.readAtMostTo(buffer, buffered, buffered + toRead)
            if (read <= 0) throw IOException("Unexpected EOF while draining source buffer")
            buffered += read
            remaining -= read.toLong()
        }
    }

    override fun flush() {
        check(!closed) { "Sink is closed" }
        flushBuffer()
        stream.flush()
    }

    fun discardBuffer() {
        buffered = 0
    }

    override fun close() {
        if (closed) return
        closed = true
        var primary: Throwable? = null
        try {
            flushBuffer()
        } catch (failure: Throwable) {
            primary = failure
        }
        try {
            stream.close()
        } catch (closeFailure: Throwable) {
            if (primary == null) primary = closeFailure
            else if (closeFailure !== primary) primary.addSuppressed(closeFailure)
        }
        primary?.let { throw it }
    }

    private fun flushBuffer() {
        if (buffered > 0) {
            val count = buffered
            buffered = 0
            stream.write(buffer, 0, count)
        }
    }
}

internal fun abortFailure(failures: List<AbortFailure>): IOException {
    val effective = failures.ifEmpty {
        listOf(AbortFailure("staging cleanup", IOException("Staging cleanup did not complete")))
    }
    return IOException(
        "Durable destination abort failed for " +
            effective.joinToString { it.resource },
        effective.first().cause
    ).also { aggregate ->
        effective.drop(1).forEach { aggregate.addSuppressed(it.cause) }
    }
}
