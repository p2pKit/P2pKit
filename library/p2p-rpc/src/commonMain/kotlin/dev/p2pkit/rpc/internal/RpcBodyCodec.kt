package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PayloadLease
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import kotlinx.coroutines.CancellationException
import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.buffered
import kotlinx.io.readByteArray
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.io.encodeToSink

internal object RpcBodyCodec {
    val json: Json = Json {
        encodeDefaults = true
        ignoreUnknownKeys = false
        isLenient = false
        allowStructuredMapKeys = false
        allowSpecialFloatingPointValues = false
        coerceInputValues = false
    }

    fun encodingAllowance(limit: Int): Long = 4L * limit + 32_768

    @OptIn(ExperimentalSerializationApi::class)
    fun <T> encode(
        serializer: KSerializer<T>,
        value: T,
        limit: Int,
        budget: PayloadBudget,
        reservation: PayloadLease? = null,
    ): OwnedBytes {
        val lease = reservation ?: budget.tryReserve(encodingAllowance(limit))
            ?: throw RpcFailure(RpcFailureKind.Overloaded, RpcFailurePhase.Encoding)
        var transferred = false
        return try {
            val output = Buffer()
            val raw = object : RawSink {
                override fun write(source: Buffer, byteCount: Long) {
                    if (byteCount < 0 || byteCount > limit.toLong() - output.size) invalid(RpcFailurePhase.Encoding)
                    output.write(source, byteCount)
                }
                override fun flush() = Unit
                override fun close() = Unit
            }
            val sink = raw.buffered()
            try {
                json.encodeToSink(serializer, value, sink)
                sink.flush()
                val bytes = output.readByteArray()
                JsonBytePreflight(bytes).validate()
                lease.shrinkTo(bytes.size.toLong() + 256)
                OwnedBytes.take(bytes, lease).also { transferred = true }
            } finally {
                // A failed serializer never gains a later chance to enqueue its partial output.
                runCatching { sink.close() }
                output.clear()
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            if (failure is RpcFailure) throw RpcFailure(failure.kind, RpcFailurePhase.Encoding)
            invalid(RpcFailurePhase.Encoding)
        } finally {
            // Errors propagate unchanged too; only the successfully returned body owns this lease.
            if (!transferred) lease.release()
        }
    }

    fun <T> decode(
        serializer: KSerializer<T>, body: OwnedBytes, limit: Int, budget: PayloadBudget,
        reservation: PayloadLease? = null,
        releaseReservation: Boolean = true,
    ): T {
        require(releaseReservation || reservation != null) { "A retained decode allowance needs an explicit owner" }
        if (body.size > limit) invalid(RpcFailurePhase.Decoding)
        val scratch = reservation ?: budget.tryReserve(4L * body.size + 32_768)
            ?: throw RpcFailure(RpcFailureKind.Overloaded, RpcFailurePhase.Decoding)
        return try {
            val text = body.bytes.decodeToString(throwOnInvalidSequence = true)
            JsonPreflight(text).validate()
            json.decodeFromString(serializer, text)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            if (failure is RpcFailure) throw failure
            invalid(RpcFailurePhase.Decoding)
        } finally {
            if (releaseReservation) scratch.release()
        }
    }

    private fun invalid(phase: RpcFailurePhase): Nothing = throw RpcFailure(RpcFailureKind.InvalidPayload, phase)
}

/** Structural preflight before serializers/object graphs: strict grammar, depth, tokens and duplicate keys. */
internal class JsonPreflight(private val text: String) {
    private var at = 0
    private var tokens = 0

    fun validate() {
        value(0)
        whitespace()
        if (at != text.length) invalid()
    }

    private fun value(depth: Int) {
        if (depth > 32 || ++tokens > 131_072) invalid()
        whitespace()
        when (peek()) {
            '{' -> {
                at++
                whitespace()
                if (take('}')) return
                var keyCount = 0
                var firstKey: String? = null
                var keys: HashSet<String>? = null
                while (true) {
                    whitespace()
                    if (keyCount >= 128) invalid()
                    val key = readObjectKey()
                    if (key.length > 256) invalid()
                    when (keyCount) {
                        0 -> firstKey = key
                        1 -> {
                            if (key == firstKey) invalid()
                            keys = HashSet<String>(8).apply {
                                add(checkNotNull(firstKey))
                                add(key)
                            }
                        }
                        else -> if (!checkNotNull(keys).add(key)) invalid()
                    }
                    keyCount++
                    whitespace()
                    if (!take(':')) invalid()
                    value(depth + 1)
                    whitespace()
                    if (take('}')) break
                    if (!take(',')) invalid()
                }
            }
            '[' -> {
                at++
                whitespace()
                if (take(']')) return
                while (true) {
                    value(depth + 1)
                    whitespace()
                    if (take(']')) break
                    if (!take(',')) invalid()
                }
            }
            '"' -> string()
            't' -> literal("true")
            'f' -> literal("false")
            'n' -> literal("null")
            '-', in '0'..'9' -> number()
            else -> invalid()
        }
    }

    private fun readObjectKey(): String {
        val start = at
        if (!take('"')) invalid()
        var pendingHighSurrogate = false
        var decoded: StringBuilder? = null
        while (at < text.length) {
            val char = text[at++]
            if (char == '"') {
                if (pendingHighSurrogate || at - start > 1_024) invalid()
                return decoded?.toString() ?: text.substring(start + 1, at - 1)
            }
            if (char < ' ') invalid()
            val codeUnit: Char = if (char == '\\') {
                if (at >= text.length) invalid()
                if (decoded == null) {
                    decoded = StringBuilder(minOf(text.length - start, 256))
                    decoded.append(text, start + 1, at - 1)
                }
                val unescaped = when (text[at++]) {
                    '"' -> '"'
                    '\\' -> '\\'
                    '/' -> '/'
                    'b' -> '\b'
                    'f' -> '\u000C'
                    'n' -> '\n'
                    'r' -> '\r'
                    't' -> '\t'
                    'u' -> readHexCodeUnit()
                    else -> invalid()
                }
                decoded.append(unescaped)
                unescaped
            } else {
                decoded?.append(char)
                char
            }
            if (pendingHighSurrogate) {
                if (!codeUnit.isLowSurrogate()) invalid()
                pendingHighSurrogate = false
            } else if (codeUnit.isHighSurrogate()) {
                pendingHighSurrogate = true
            } else if (codeUnit.isLowSurrogate()) {
                invalid()
            }
        }
        invalid()
    }

    private fun string() {
        if (!take('"')) invalid()
        var pendingHighSurrogate = false
        while (at < text.length) {
            val char = text[at++]
            if (char == '"') {
                if (pendingHighSurrogate) invalid()
                return
            }
            if (char < ' ') invalid()
            val codeUnit: Char = if (char == '\\') {
                if (at >= text.length) invalid()
                when (val escaped = text[at++]) {
                    '"', '\\', '/', 'b', 'f', 'n', 'r', 't' -> escaped
                    'u' -> readHexCodeUnit()
                    else -> invalid()
                }
            } else {
                char
            }
            if (pendingHighSurrogate) {
                if (!codeUnit.isLowSurrogate()) invalid()
                pendingHighSurrogate = false
            } else if (codeUnit.isHighSurrogate()) {
                pendingHighSurrogate = true
            } else if (codeUnit.isLowSurrogate()) {
                invalid()
            }
        }
        invalid()
    }

    private fun readHexCodeUnit(): Char {
        if (at + 4 > text.length) invalid()
        var value = 0
        repeat(4) {
            val digit = when (val c = text[at++]) {
                in '0'..'9' -> c - '0'
                in 'a'..'f' -> c - 'a' + 10
                in 'A'..'F' -> c - 'A' + 10
                else -> invalid()
            }
            value = (value shl 4) or digit
        }
        return Char(value)
    }

    private fun number() {
        val start = at
        take('-')
        if (!take('0')) {
            if (peek() !in '1'..'9') invalid()
            while (peek() in '0'..'9') at++
        }
        if (take('.')) {
            if (peek() !in '0'..'9') invalid()
            while (peek() in '0'..'9') at++
        }
        if (take('e') || take('E')) {
            if (!take('+')) take('-')
            if (peek() !in '0'..'9') invalid()
            while (peek() in '0'..'9') at++
        }
        if (at - start > 128) invalid()
    }

    private fun literal(value: String) {
        if (!text.startsWith(value, at)) invalid()
        at += value.length
    }
    private fun whitespace() {
        val len = text.length
        while (at < len) {
            when (text[at]) {
                ' ', '\t', '\r', '\n' -> at++
                else -> return
            }
        }
    }
    private fun peek(): Char = text.getOrNull(at) ?: '\u0000'
    private fun take(char: Char): Boolean = (peek() == char).also { if (it) at++ }
    private fun invalid(): Nothing = throw RpcFailure(RpcFailureKind.InvalidPayload, RpcFailurePhase.Decoding)
}

/** Direct UTF-8 byte structural preflight for [RpcBodyCodec.encode] avoiding full-body String allocation. */
internal class JsonBytePreflight(private val bytes: ByteArray) {
    private var at = 0
    private var tokens = 0

    fun validate() {
        value(0)
        whitespace()
        if (at != bytes.size) invalid()
    }

    private fun value(depth: Int) {
        if (depth > 32 || ++tokens > 131_072) invalid()
        whitespace()
        when (peekByte()) {
            '{'.code -> {
                at++
                whitespace()
                if (takeByte('}')) return
                var keyCount = 0
                var firstKey: String? = null
                var keys: HashSet<String>? = null
                while (true) {
                    whitespace()
                    if (keyCount >= 128) invalid()
                    val key = readObjectKey()
                    if (key.length > 256) invalid()
                    when (keyCount) {
                        0 -> firstKey = key
                        1 -> {
                            if (key == firstKey) invalid()
                            keys = HashSet<String>(8).apply {
                                add(checkNotNull(firstKey))
                                add(key)
                            }
                        }
                        else -> if (!checkNotNull(keys).add(key)) invalid()
                    }
                    keyCount++
                    whitespace()
                    if (!takeByte(':')) invalid()
                    value(depth + 1)
                    whitespace()
                    if (takeByte('}')) break
                    if (!takeByte(',')) invalid()
                }
            }
            '['.code -> {
                at++
                whitespace()
                if (takeByte(']')) return
                while (true) {
                    value(depth + 1)
                    whitespace()
                    if (takeByte(']')) break
                    if (!takeByte(',')) invalid()
                }
            }
            '"'.code -> string()
            't'.code -> literal("true")
            'f'.code -> literal("false")
            'n'.code -> literal("null")
            '-'.code, in '0'.code..'9'.code -> number()
            else -> invalid()
        }
    }

    private fun readObjectKey(): String {
        if (!takeByte('"')) invalid()
        val contentStart = at
        var rawUtf16Units = 1
        var pendingHighSurrogate = false
        var decoded: StringBuilder? = null
        while (at < bytes.size) {
            val b = bytes[at++].toInt() and 0xFF
            if (b == '"'.code) {
                rawUtf16Units++
                if (pendingHighSurrogate || rawUtf16Units > 1_024) invalid()
                return decoded?.toString() ?: bytes.decodeToString(contentStart, at - 1)
            }
            if (b < 0x20) invalid()
            if (b == '\\'.code) {
                if (at >= bytes.size) invalid()
                if (decoded == null) {
                    decoded = StringBuilder(minOf(bytes.size - contentStart, 256))
                    if (at - 1 > contentStart) {
                        decoded.append(bytes.decodeToString(contentStart, at - 1))
                    }
                }
                val esc = bytes[at++].toInt() and 0xFF
                val unescaped = when (esc) {
                    '"'.code -> { rawUtf16Units += 2; '"' }
                    '\\'.code -> { rawUtf16Units += 2; '\\' }
                    '/'.code -> { rawUtf16Units += 2; '/' }
                    'b'.code -> { rawUtf16Units += 2; '\b' }
                    'f'.code -> { rawUtf16Units += 2; '\u000C' }
                    'n'.code -> { rawUtf16Units += 2; '\n' }
                    'r'.code -> { rawUtf16Units += 2; '\r' }
                    't'.code -> { rawUtf16Units += 2; '\t' }
                    'u'.code -> { rawUtf16Units += 6; readHexCodeUnit() }
                    else -> invalid()
                }
                decoded.append(unescaped)
                pendingHighSurrogate = checkSurrogate(pendingHighSurrogate, unescaped)
            } else if (b < 0x80) {
                if (pendingHighSurrogate) invalid()
                rawUtf16Units++
                decoded?.append(b.toChar())
            } else {
                if (pendingHighSurrogate) invalid()
                val cp = readUtf8CodePoint(b)
                if (cp <= 0xFFFF) {
                    rawUtf16Units++
                    decoded?.append(cp.toChar())
                } else {
                    rawUtf16Units += 2
                    if (decoded != null) {
                        val adjusted = cp - 0x10000
                        decoded.append(((adjusted ushr 10) + 0xD800).toChar())
                        decoded.append(((adjusted and 0x3FF) + 0xDC00).toChar())
                    }
                }
            }
        }
        invalid()
    }

    private fun string() {
        if (!takeByte('"')) invalid()
        var pendingHighSurrogate = false
        while (at < bytes.size) {
            val b = bytes[at++].toInt() and 0xFF
            if (b == '"'.code) {
                if (pendingHighSurrogate) invalid()
                return
            }
            if (b < 0x20) invalid()
            if (b == '\\'.code) {
                if (at >= bytes.size) invalid()
                val codeUnit = when (val esc = bytes[at++].toInt() and 0xFF) {
                    '"'.code, '\\'.code, '/'.code, 'b'.code, 'f'.code, 'n'.code, 'r'.code, 't'.code -> esc.toChar()
                    'u'.code -> readHexCodeUnit()
                    else -> invalid()
                }
                pendingHighSurrogate = checkSurrogate(pendingHighSurrogate, codeUnit)
            } else if (b < 0x80) {
                if (pendingHighSurrogate) invalid()
            } else {
                if (pendingHighSurrogate) invalid()
                readUtf8CodePoint(b)
            }
        }
        invalid()
    }

    private fun checkSurrogate(pendingHigh: Boolean, codeUnit: Char): Boolean {
        if (pendingHigh) {
            if (!codeUnit.isLowSurrogate()) invalid()
            return false
        }
        if (codeUnit.isHighSurrogate()) return true
        if (codeUnit.isLowSurrogate()) invalid()
        return false
    }

    private fun readUtf8CodePoint(first: Int): Int = when {
        first in 0xC2..0xDF -> {
            if (at >= bytes.size) invalid()
            val b1 = bytes[at++].toInt() and 0xFF
            if ((b1 and 0xC0) != 0x80) invalid()
            ((first and 0x1F) shl 6) or (b1 and 0x3F)
        }
        first in 0xE0..0xEF -> {
            if (at + 1 >= bytes.size) invalid()
            val b1 = bytes[at++].toInt() and 0xFF
            val b2 = bytes[at++].toInt() and 0xFF
            if ((b1 and 0xC0) != 0x80 || (b2 and 0xC0) != 0x80) invalid()
            if ((first == 0xE0 && b1 < 0xA0) || (first == 0xED && b1 >= 0xA0)) invalid()
            ((first and 0x0F) shl 12) or ((b1 and 0x3F) shl 6) or (b2 and 0x3F)
        }
        first in 0xF0..0xF4 -> {
            if (at + 2 >= bytes.size) invalid()
            val b1 = bytes[at++].toInt() and 0xFF
            val b2 = bytes[at++].toInt() and 0xFF
            val b3 = bytes[at++].toInt() and 0xFF
            if ((b1 and 0xC0) != 0x80 || (b2 and 0xC0) != 0x80 || (b3 and 0xC0) != 0x80) invalid()
            if ((first == 0xF0 && b1 < 0x90) || (first == 0xF4 && b1 >= 0x90)) invalid()
            ((first and 0x07) shl 18) or ((b1 and 0x3F) shl 12) or ((b2 and 0x3F) shl 6) or (b3 and 0x3F)
        }
        else -> invalid()
    }

    private fun readHexCodeUnit(): Char {
        if (at + 4 > bytes.size) invalid()
        var value = 0
        repeat(4) {
            val digit = when (val c = bytes[at++].toInt() and 0xFF) {
                in '0'.code..'9'.code -> c - '0'.code
                in 'a'.code..'f'.code -> c - 'a'.code + 10
                in 'A'.code..'F'.code -> c - 'A'.code + 10
                else -> invalid()
            }
            value = (value shl 4) or digit
        }
        return Char(value)
    }

    private fun number() {
        val start = at
        takeByte('-')
        if (!takeByte('0')) {
            if (peekByte() !in '1'.code..'9'.code) invalid()
            while (peekByte() in '0'.code..'9'.code) at++
        }
        if (takeByte('.')) {
            if (peekByte() !in '0'.code..'9'.code) invalid()
            while (peekByte() in '0'.code..'9'.code) at++
        }
        if (takeByte('e') || takeByte('E')) {
            if (!takeByte('+')) takeByte('-')
            if (peekByte() !in '0'.code..'9'.code) invalid()
            while (peekByte() in '0'.code..'9'.code) at++
        }
        if (at - start > 128) invalid()
    }

    private fun literal(value: String) {
        if (at + value.length > bytes.size) invalid()
        for (i in value.indices) {
            if ((bytes[at + i].toInt() and 0xFF) != value[i].code) invalid()
        }
        at += value.length
    }

    private fun whitespace() {
        val len = bytes.size
        while (at < len) {
            when (bytes[at].toInt() and 0xFF) {
                ' '.code, '\t'.code, '\r'.code, '\n'.code -> at++
                else -> return
            }
        }
    }

    private fun peekByte(): Int = if (at < bytes.size) bytes[at].toInt() and 0xFF else -1
    private fun takeByte(char: Char): Boolean = (peekByte() == char.code).also { if (it) at++ }
    private fun invalid(): Nothing = throw RpcFailure(RpcFailureKind.InvalidPayload, RpcFailurePhase.Decoding)
}
