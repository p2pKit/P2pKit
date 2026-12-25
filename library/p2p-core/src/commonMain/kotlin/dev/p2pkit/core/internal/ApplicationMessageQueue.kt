package dev.p2pkit.core.internal

import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.PayloadLease
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ChannelIterator
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/** Session-owned charges include queued messages and the message being emitted to the application. */
@OptIn(ExperimentalAtomicApi::class)
internal class ApplicationMessageQueue(
    private val maxMessages: Int,
    private val maxBytes: Long
) {
    init {
        require(maxMessages in 1..MAX_PACKED_MESSAGES) {
            "maxMessages must be in 1..$MAX_PACKED_MESSAGES"
        }
        require(maxBytes in 1L..MAX_PACKED_BYTES) {
            "maxBytes must be in 1..$MAX_PACKED_BYTES"
        }
    }

    // Bit-pack (bytes << 16) | messages into one AtomicLong to eliminate per-message Backlog
    // allocations and closure objects on the hot receive path.
    private val retainedPacked = AtomicLong(0L)
    private val channel = Channel<Entry>(
        capacity = Channel.UNLIMITED,
        // A matched receive can be cancelled before the delivery loop enters its finally block.
        // This owner must be synchronous: no cancelled scope, dispatch or suspending mutex is needed.
        onUndeliveredElement = Entry::release
    )

    val backlog: Pair<Int, Long>
        get() {
            val packed = retainedPacked.load()
            return unpackMessages(packed) to unpackBytes(packed)
        }

    /** On failure the caller still owns [lease], just as with Channel.trySend. */
    fun trySend(message: P2pMessage, retainedBytes: Long, lease: PayloadLease?): Boolean {
        require(retainedBytes >= 0L)
        while (true) {
            val current = retainedPacked.load()
            val messages = unpackMessages(current)
            val bytes = unpackBytes(current)
            if (messages >= maxMessages || retainedBytes > maxBytes - bytes) return false
            val next = pack(messages + 1, bytes + retainedBytes)
            if (retainedPacked.compareAndSet(current, next)) break
        }
        val entry = Entry(message, lease, this, retainedBytes)
        val sent = channel.trySend(entry)
        if (sent.isFailure) {
            // trySend neither delivers the value nor invokes onUndeliveredElement on failure.
            entry.reject()
        }
        return sent.isSuccess
    }

    operator fun iterator(): ChannelIterator<Entry> = channel.iterator()

    fun close() {
        channel.close()
    }

    /** Do not reset the counters: a non-cooperative in-flight emitter still owns its own charge. */
    fun drain() {
        while (true) {
            val entry = channel.tryReceive().getOrNull() ?: return
            entry.release()
        }
    }

    internal fun releaseCharge(bytes: Long) {
        while (true) {
            val current = retainedPacked.load()
            val messages = unpackMessages(current)
            val currentBytes = unpackBytes(current)
            check(messages > 0 && currentBytes >= bytes) { "Application backlog ownership underflow" }
            if (retainedPacked.compareAndSet(current, pack(messages - 1, currentBytes - bytes))) return
        }
    }

    internal class Entry(
        val message: P2pMessage,
        private val lease: PayloadLease?,
        private val queue: ApplicationMessageQueue,
        private val retainedBytes: Long
    ) {
        private val released = AtomicBoolean(false)

        fun release() {
            if (!released.compareAndSet(false, true)) return
            try {
                lease?.release()
            } finally {
                queue.releaseCharge(retainedBytes)
            }
        }

        /** Roll back only our charge; an unsuccessful send never takes the caller's payload lease. */
        fun reject() {
            if (released.compareAndSet(false, true)) queue.releaseCharge(retainedBytes)
        }
    }

    private companion object {
        const val MESSAGE_BITS: Int = 16
        const val MESSAGE_MASK: Long = (1L shl MESSAGE_BITS) - 1L
        const val MAX_PACKED_MESSAGES: Int = 65_535
        const val MAX_PACKED_BYTES: Long = Long.MAX_VALUE ushr MESSAGE_BITS

        fun pack(messages: Int, bytes: Long): Long = (bytes shl MESSAGE_BITS) or messages.toLong()
        fun unpackMessages(packed: Long): Int = (packed and MESSAGE_MASK).toInt()
        fun unpackBytes(packed: Long): Long = packed ushr MESSAGE_BITS
    }
}
