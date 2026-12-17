package dev.p2pkit.core.transfer

import kotlinx.io.RawSink
import kotlinx.io.RawSource

/**
 * Internal fast-path [RawSource] that reads directly into a caller-owned [ByteArray] slice,
 * avoiding intermediate `kotlinx.io.Buffer` 8 KiB segment splitting and copies on file sends.
 */
internal interface ByteArrayRawSource : RawSource {
    /**
     * Read up to [maxBytes] into [destination] starting at [offset].
     * Returns the number of bytes read (`1..maxBytes`), or `-1` on EOF.
     */
    fun readInto(destination: ByteArray, offset: Int, maxBytes: Int): Int
}

/**
 * Internal fast-path [RawSink] that accepts a caller-owned [ByteArray] slice directly,
 * avoiding intermediate `kotlinx.io.Buffer` segment copies on file receives.
 */
internal interface ByteArrayRawSink : RawSink {
    fun writeBytes(bytes: ByteArray, offset: Int, length: Int)
}
