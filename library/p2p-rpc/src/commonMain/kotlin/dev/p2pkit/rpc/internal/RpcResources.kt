package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PayloadLease
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.TimeSource

internal fun interface RpcClock { fun now(): Long }

internal class MonotonicRpcClock : RpcClock {
    private val origin = TimeSource.Monotonic.markNow()
    override fun now(): Long = origin.elapsedNow().inWholeMilliseconds
}

/** One handle per owner. A final release drops the byte-array reference as well as its allowance. */
@OptIn(ExperimentalAtomicApi::class)
internal class OwnedBytes private constructor(private val storage: Storage) {
    private class Storage(bytes: ByteArray, val lease: PayloadLease, val wipeOnRelease: Boolean) {
        val references = AtomicInt(1)
        val data = AtomicReference<ByteArray?>(bytes)
    }

    private val released = AtomicBoolean(false)
    val bytes: ByteArray get() {
        check(!released.load()) { "Released payload handle" }
        return checkNotNull(storage.data.load())
    }
    val size: Int get() = bytes.size

    fun retain(): OwnedBytes {
        check(!released.load())
        while (true) {
            val current = storage.references.load()
            check(current > 0)
            if (storage.references.compareAndSet(current, current + 1)) return OwnedBytes(storage)
        }
    }

    fun release() {
        if (!released.compareAndSet(false, true)) return
        while (true) {
            val current = storage.references.load()
            check(current > 0)
            if (storage.references.compareAndSet(current, current - 1)) {
                if (current == 1) {
                    val dropped = storage.data.exchange(null)
                    if (storage.wipeOnRelease) dropped?.fill(0)
                    storage.lease.release()
                }
                return
            }
        }
    }

    companion object {
        fun take(bytes: ByteArray, lease: PayloadLease, wipeOnRelease: Boolean = false): OwnedBytes =
            OwnedBytes(Storage(bytes, lease, wipeOnRelease))
        fun copy(bytes: ByteArray, budget: PayloadBudget, wipeOnRelease: Boolean = false): OwnedBytes {
            val lease = budget.reserve(bytes.size.toLong() + 256)
            return try { take(bytes.copyOf(), lease, wipeOnRelease) } catch (failure: Throwable) {
                lease.release()
                throw failure
            }
        }
    }
}

internal fun PayloadBudget.reserve(bytes: Long): PayloadLease = tryReserve(bytes)
    ?: throw RpcFailure(RpcFailureKind.Overloaded, RpcFailurePhase.Admission)

internal expect fun secureRpcBytes(size: Int): ByteArray

internal fun newWireId(): String = secureRpcBytes(16).toHex()
internal const val ZERO_ID: String = "00000000000000000000000000000000"

private const val HEX_DIGITS: String = "0123456789abcdef"

internal fun ByteArray.toHex(): String = toHexSlice(0, size)

internal fun ByteArray.toHexSlice(offset: Int, length: Int): String {
    val chars = CharArray(length * 2)
    for (index in 0 until length) {
        val value = this[offset + index].toInt() and 255
        chars[index * 2] = HEX_DIGITS[value ushr 4]
        chars[index * 2 + 1] = HEX_DIGITS[value and 15]
    }
    return chars.concatToString()
}

internal fun parseHex(text: String, size: Int): ByteArray =
    ByteArray(size).also { writeHexTo(text, it, 0, size) }

internal fun writeHexTo(text: String, destination: ByteArray, destOffset: Int, size: Int) {
    require(text.length == size * 2) { "Expected ${size * 2} hex characters, got ${text.length}" }
    for (index in 0 until size) {
        val hi = hexNibble(text[index * 2])
        val lo = hexNibble(text[index * 2 + 1])
        require(hi >= 0 && lo >= 0) { "Invalid lowercase hex character" }
        destination[destOffset + index] = ((hi shl 4) or lo).toByte()
    }
}

private fun hexNibble(char: Char): Int = when (char) {
    in '0'..'9' -> char - '0'
    in 'a'..'f' -> char - 'a' + 10
    else -> -1
}

internal fun constantTimeSame(left: ByteArray, right: ByteArray): Boolean {
    var difference = left.size xor right.size
    for (index in 0 until minOf(left.size, right.size)) {
        difference = difference or (left[index].toInt() xor right[index].toInt())
    }
    return difference == 0
}
