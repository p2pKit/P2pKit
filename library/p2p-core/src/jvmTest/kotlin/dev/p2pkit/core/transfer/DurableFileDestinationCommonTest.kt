package dev.p2pkit.core.transfer

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DurableFileDestinationCommonTest {

    @Test
    fun tempPrefixFallsBackToFileWhenTargetNameIsEmpty() {
        assertEquals(".p2pkit-file.", tempPrefix(""))
    }

    @Test
    fun tempPrefixPreservesValidSurrogatePairsAndStopsBeforeSplittingAtBoundary() {
        val emoji = "\uD83D\uDE00"

        val interior = tempPrefix("photo-$emoji.png")
        assertEquals(".p2pkit-photo-$emoji.png.", interior)
        assertValidUtf16(interior)

        val straddlingBoundary = "${"a".repeat(47)}$emoji.bin"
        val truncated = tempPrefix(straddlingBoundary)
        assertEquals(".p2pkit-${"a".repeat(47)}.", truncated)
        assertValidUtf16(truncated)

        val exactBoundary = "${"a".repeat(46)}${emoji}z"
        val kept = tempPrefix(exactBoundary)
        assertEquals(".p2pkit-${"a".repeat(46)}$emoji.", kept)
        assertValidUtf16(kept)
    }

    @Test
    fun tempPrefixReplacesInteriorLeadingTrailingAndReversedLoneSurrogates() {
        val cases = listOf(
            "a\uD83Db\uDE00c" to ".p2pkit-a_b_c.",
            "\uD83D" to ".p2pkit-_.",
            "\uDE00" to ".p2pkit-_.",
            "\uDE00\uD83D" to ".p2pkit-__.",
            "\uD83D\uD83D\uDE00" to ".p2pkit-_\uD83D\uDE00.",
            "a\uD83D\uDE00\uD83Db" to ".p2pkit-a\uD83D\uDE00_b.",
            "${"a".repeat(47)}\uD83D" to ".p2pkit-${"a".repeat(47)}_.",
        )

        for ((input, expected) in cases) {
            val actual = tempPrefix(input)
            assertEquals(expected, actual, "Unexpected prefix for input of length ${input.length}")
            assertValidUtf16(actual)
        }
    }

    @Test
    fun tempPrefixSanitizesSeparatorsControlCharsAndUnsafePunctuation() {
        assertEquals(
            ".p2pkit-a_b_c_d_e_f_g_h_i_j_k_l_.",
            tempPrefix("a/b\\c:d*e?f\"g<h>i|j\u0000k\nl\u007F")
        )
        assertEquals(".p2pkit-my_file_2026_.txt.", tempPrefix("my file(2026).txt"))
        assertFalse(tempPrefix("a\uD83Db").any { it.isSurrogate() })
    }

    private fun assertValidUtf16(value: String) {
        var index = 0
        while (index < value.length) {
            val ch = value[index]
            if (ch.isHighSurrogate()) {
                assertTrue(
                    index + 1 < value.length && value[index + 1].isLowSurrogate(),
                    "Unpaired high surrogate at index $index"
                )
                index += 2
            } else {
                assertFalse(ch.isLowSurrogate(), "Unpaired low surrogate at index $index")
                index += 1
            }
        }
    }
}
