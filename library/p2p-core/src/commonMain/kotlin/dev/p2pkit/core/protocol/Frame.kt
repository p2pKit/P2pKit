package dev.p2pkit.core.protocol

import dev.p2pkit.core.PayloadLease
import dev.p2pkit.core.security.PlatformSecureRandom
import kotlin.random.Random

/**
 * One packet on the wire. A message larger than the configured chunk size is
 * split into multiple frames that share the same [messageId]; the last frame
 * in such a sequence has [FrameFlags.LAST_CHUNK] set.
 */
internal class Frame(
    val type: PacketType,
    val flags: Byte,
    val messageId: MessageId,
    val chunkIndex: Int,
    val totalChunks: Int,
    val payload: ByteArray,
    val version: Byte = ProtocolConstants.LEGACY_VERSION
) {

    /** Reader-owned lease; transferred/released by the protocol, never part of wire equality. */
    internal var payloadLease: PayloadLease? = null

    internal fun releasePayload() {
        payloadLease?.release()
        payloadLease = null
    }

    val needsAck: Boolean get() = (flags.toInt() and FrameFlags.NEEDS_ACK) != 0
    val isLastChunk: Boolean get() = (flags.toInt() and FrameFlags.LAST_CHUNK) != 0
    val isText: Boolean get() = (flags.toInt() and FrameFlags.IS_TEXT) != 0
    val isEnvelope: Boolean get() = (flags.toInt() and FrameFlags.IS_ENVELOPE) != 0

    fun withVersion(value: Byte): Frame = if (version == value) this else Frame(
        type = type,
        flags = flags,
        messageId = messageId,
        chunkIndex = chunkIndex,
        totalChunks = totalChunks,
        payload = payload,
        version = value
    )

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Frame) return false
        return version == other.version &&
            type == other.type &&
            flags == other.flags &&
            messageId == other.messageId &&
            chunkIndex == other.chunkIndex &&
            totalChunks == other.totalChunks &&
            payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var result = version.toInt()
        result = 31 * result + type.hashCode()
        result = 31 * result + flags
        result = 31 * result + messageId.hashCode()
        result = 31 * result + chunkIndex
        result = 31 * result + totalChunks
        result = 31 * result + payload.contentHashCode()
        return result
    }

    override fun toString(): String =
        "Frame(type=$type, flags=0x${flags.toUByte().toString(16)}, messageId=$messageId, " +
            "chunkIndex=$chunkIndex/$totalChunks, payload=${payload.size}B)"
}

/** Packet types defined by the P2pKit protocol. */
internal enum class PacketType(val code: Byte) {
    HELLO(0x01),
    DATA(0x02),
    ACK(0x03),
    PING(0x04),
    PONG(0x05),
    ERROR(0x06),
    CLOSE(0x07),

    // File transfer (v0.2.2). All share the same Frame format; messageId carries the
    // transferId for the lifetime of a single file offer.
    FILE_OFFER(0x10),
    FILE_ACCEPT(0x11),
    FILE_REJECT(0x12),
    FILE_DATA(0x13),
    FILE_DONE(0x14),
    FILE_CANCEL(0x15),
    FILE_FINISH(0x16),
    FILE_COMMIT(0x17),
    FILE_RESULT(0x18);

    companion object {
        fun fromCode(code: Byte): PacketType? = entries.firstOrNull { it.code == code }
    }
}

/** Bit positions in [Frame.flags]. */
internal object FrameFlags {
    const val NEEDS_ACK: Int = 0x01
    const val LAST_CHUNK: Int = 0x02
    const val IS_TEXT: Int = 0x04
    const val IS_ENVELOPE: Int = 0x08
}

/**
 * Stable identifier for a logical message. All frames belonging to one
 * message share the same id. 16 bytes; equality compares by content.
 */
internal class MessageId(bytes: ByteArray) {

    private val content: ByteArray = bytes.copyOf()

    /** Defensive copy; a message id remains stable when used as a map key. */
    val bytes: ByteArray get() = content.copyOf()

    init {
        require(content.size == SIZE) { "MessageId must be $SIZE bytes, got ${content.size}" }
    }

    override fun equals(other: Any?): Boolean =
        other is MessageId && content.contentEquals(other.content)

    override fun hashCode(): Int = content.contentHashCode()
    override fun toString(): String = content.toHexString()

    companion object {
        const val SIZE: Int = 16

        fun random(random: Random = PlatformSecureRandom): MessageId = MessageId(random.nextBytes(SIZE))
    }
}

private fun ByteArray.toHexString(): String = buildString(size * 2) {
    for (b in this@toHexString) {
        val v = b.toInt() and 0xFF
        append(HEX[v ushr 4])
        append(HEX[v and 0x0F])
    }
}

private val HEX = "0123456789abcdef".toCharArray()
