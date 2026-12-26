package dev.p2pkit.transport.lan

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AndroidLanDiagTest {

    @Test
    fun describeInterfacesAvoidsNewlinesAndReplacementChars() {
        val lines = AndroidLanDiag.describeInterfaceLines()
        lines.forEach { entry ->
            assertFalse(entry.contains('\n'), "per-NIC entry must not contain raw newlines")
            val formatted = AndroidLanDiag.diagnosticLine("discovery", "ensureJmdns: NIC $entry")
            assertFalse(
                formatted.contains('\uFFFD'),
                "diagnosticLine must not produce replacement chars for NIC summaries: $formatted"
            )
        }
        val combined = AndroidLanDiag.describeInterfaces()
        assertFalse(combined.contains('\n'), "describeInterfaces must not emit raw newlines")
    }

    @Test
    fun diagnosticLinePreservesLongInternalBindSummaryAndSanitizesControlChars() {
        val bindSummary = "ensureJmdns: active AndroidLanBindTarget(address=/10.0.2.16, " +
            "interfaceName=wlan0, network=100, source=ACTIVE_NETWORK) " +
            "network=100 transports=[WIFI] iface=wlan0 addrs=[10.0.2.16,fe80::1]"
        assertTrue(bindSummary.length > 160)
        val formatted = AndroidLanDiag.diagnosticLine("discovery", bindSummary)
        assertTrue(
            formatted.contains("addrs=[10.0.2.16,fe80::1]"),
            "internal bind diagnostic must not truncate addrs at 160 chars: $formatted"
        )

        val injected = AndroidLanDiag.diagnosticLine("discovery", "peer\nforged\rline")
        assertFalse(injected.contains('\n'))
        assertFalse(injected.contains('\r'))
        assertTrue(injected.contains('\uFFFD'))
    }
}
