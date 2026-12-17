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
                JsonPreflight(bytes.decodeToString(throwOnInvalidSequence = true)).validate()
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
                val keys = mutableSetOf<String>()
                if (take('}')) return
                while (true) {
                    whitespace()
                    if (keys.size >= 128) invalid()
                    val key = readObjectKey()
                    if (key.length > 256 || !keys.add(key)) invalid()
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
