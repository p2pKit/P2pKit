package dev.p2pkit.core.internal.security.noise

/**
 * Test-only fragment-tolerant record decoder retained for wire-framing unit tests.
 */
internal class SecureRecordDecoder {
    private val segments = ArrayDeque<ByteArray>()
    private var firstSegmentOffset: Int = 0
    private var availableBytes: Int = 0
    private var expectedCiphertextBytes: Int? = null
    private var terminal: Boolean = false

    fun feed(bytes: ByteArray): List<ByteArray> {
        check(!terminal) { "Secure record decoder is terminal" }
        if (bytes.isNotEmpty()) {
            segments.addLast(bytes.copyOf())
            availableBytes = checkedAvailableBytes(availableBytes, bytes.size)
        }

        val records = mutableListOf<ByteArray>()
        try {
            while (true) {
                if (expectedCiphertextBytes == null) {
                    if (availableBytes < SECURE_RECORD_HEADER_SIZE_BYTES) break
                    val header = take(SECURE_RECORD_HEADER_SIZE_BYTES)
                    val length = readU16BigEndian(header[0], header[1])
                    header.wipe()
                    SecureRecordFrame.validateCiphertextLength(length)
                    expectedCiphertextBytes = length
                }

                val expected = checkNotNull(expectedCiphertextBytes)
                if (availableBytes < expected) break
                records += take(expected)
                expectedCiphertextBytes = null
            }
        } catch (cause: Exception) {
            terminal = true
            clearBuffers()
            throw cause
        }
        return records
    }

    fun finish() {
        check(!terminal) { "Secure record decoder is terminal" }
        if (availableBytes != 0 || expectedCiphertextBytes != null) {
            terminal = true
            clearBuffers()
            throw NoiseTransportEofException("Secure record stream ended in the middle of a record")
        }
        terminal = true
        clearBuffers()
    }

    fun clear() {
        terminal = true
        clearBuffers()
    }

    private fun clearBuffers() {
        while (segments.isNotEmpty()) {
            segments.removeFirst().wipe()
        }
        firstSegmentOffset = 0
        availableBytes = 0
        expectedCiphertextBytes = null
    }

    private fun take(byteCount: Int): ByteArray {
        check(byteCount <= availableBytes)
        val result = ByteArray(byteCount)
        var resultOffset = 0
        while (resultOffset < byteCount) {
            val segment = segments.first()
            val copyCount = minOf(byteCount - resultOffset, segment.size - firstSegmentOffset)
            segment.copyInto(
                destination = result,
                destinationOffset = resultOffset,
                startIndex = firstSegmentOffset,
                endIndex = firstSegmentOffset + copyCount,
            )
            resultOffset += copyCount
            firstSegmentOffset += copyCount
            availableBytes -= copyCount
            if (firstSegmentOffset == segment.size) {
                segments.removeFirst().wipe()
                firstSegmentOffset = 0
            }
        }
        return result
    }

    private fun checkedAvailableBytes(current: Int, added: Int): Int {
        if (added > Int.MAX_VALUE - current) {
            throw NoiseProtocolException("Secure record input buffer length overflow")
        }
        return current + added
    }
}
