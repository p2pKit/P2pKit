package dev.p2pkit.transport.lan

import java.net.InetAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JvmOrganizationLanTest {
    private val policy = OrganizationLan(listOf("10.0.0.0/8"), "eth0", "10.1.2.3")
    private fun network(name: String, up: Boolean = true): JvmLanInterfaceSnapshot = JvmLanInterfaceSnapshot(
        name, up, false, false, false, true,
        listOf(LanInterfaceAddress(InetAddress.getByAddress(byteArrayOf(10, 1, 2, 3)), 24))
    )

    @Test
    fun singlePhysicalInterfaceWorksWithoutHostnameResolution() {
        assertNotNull(organizationJvmTarget(policy, listOf(network("eth0"))))
    }

    @Test
    fun multihomingTunnelsUnreadableSnapshotsAndStaleInterfacesFailClosed() {
        assertNull(organizationJvmTarget(policy, listOf(network("eth0"), network("eth1"))))
        assertNull(organizationJvmTarget(policy, listOf(network("eth0"), network("tun0"))))
        assertNull(organizationJvmTarget(policy, listOf(network("eth0", false))))
        assertNull(organizationJvmTarget(policy, null))
    }

    @Test
    fun fourActiveLinkLocalOnlyUtunsAreNotSilentlyIgnoredOnNonMacHosts() {
        val linkLocal = InetAddress.getByAddress(
            byteArrayOf(0xfe.toByte(), 0x80.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
        )
        val systemInterfaces = List(4) { index ->
            network("utun$index").copy(
                isPointToPoint = true,
                addresses = listOf(LanInterfaceAddress(linkLocal, 64)),
            )
        }
        // On Linux/Windows portable hosts, route uncertainty stays fail-closed even for link-local utuns.
        assertNull(organizationJvmTarget(policy, listOf(network("eth0")) + systemInterfaces, isMacOs = false))
        assertNotNull(
            organizationJvmTarget(
                policy,
                listOf(network("eth0")) + systemInterfaces.map { it.copy(isUp = false) },
                isMacOs = false,
            ),
        )
    }

    @Test
    fun macOsSideChannelInterfacesWithoutPolicyFamilyAddressesDoNotBlockIpv4Selection() {
        val macPolicy = OrganizationLan(listOf("192.168.1.0/24"), "en0", "192.168.1.9")
        val en0 = JvmLanInterfaceSnapshot(
            "en0", true, false, false, false, true,
            listOf(LanInterfaceAddress(InetAddress.getByAddress(byteArrayOf(192.toByte(), 168.toByte(), 1, 9)), 24)),
        )
        val linkLocal = InetAddress.getByAddress(
            byteArrayOf(0xfe.toByte(), 0x80.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
        )
        val linkLocalAddr = listOf(LanInterfaceAddress(linkLocal, 64))
        val sideChannels = listOf(
            JvmLanInterfaceSnapshot("awdl0", true, false, false, false, true, linkLocalAddr),
            JvmLanInterfaceSnapshot("llw0", true, false, false, false, true, linkLocalAddr),
            JvmLanInterfaceSnapshot("anpi0", true, false, false, false, true, linkLocalAddr),
            JvmLanInterfaceSnapshot("anpi1", true, false, false, false, true, emptyList()),
            JvmLanInterfaceSnapshot("ap1", true, false, false, false, true, linkLocalAddr),
            JvmLanInterfaceSnapshot("gif0", true, false, true, false, false, emptyList()),
            JvmLanInterfaceSnapshot("stf0", true, false, false, false, false, emptyList()),
        ) + List(4) { index ->
            JvmLanInterfaceSnapshot("utun$index", true, false, true, false, true, linkLocalAddr)
        }
        val snapshots = listOf(en0) + sideChannels
        val macSelection = organizationJvmSelection(macPolicy, snapshots, isMacOs = true)
        assertNull(macSelection.problem)
        assertEquals("en0", checkNotNull(macSelection.target).interfaceName)
        assertEquals("192.168.1.9", macSelection.target.address.hostAddress)

        // Same snapshot still fails closed on non-macOS portable hosts.
        val nonMacSelection = organizationJvmSelection(macPolicy, snapshots, isMacOs = false)
        assertEquals(JvmOrganizationLanProblem.CompetingActiveInterfaces, nonMacSelection.problem)
        assertEquals(11, nonMacSelection.competingInterfaces)
    }

    @Test
    fun macOsStillRejectsActiveVpnOrSecondaryPhysicalNicWithDiagnosticNames() {
        val macPolicy = OrganizationLan(listOf("192.168.1.0/24"), "en0", "192.168.1.9")
        val en0 = JvmLanInterfaceSnapshot(
            "en0", true, false, false, false, true,
            listOf(LanInterfaceAddress(InetAddress.getByAddress(byteArrayOf(192.toByte(), 168.toByte(), 1, 9)), 24)),
        )
        val vpnUtun = JvmLanInterfaceSnapshot(
            "utun4", true, false, true, false, true,
            listOf(LanInterfaceAddress(InetAddress.getByAddress(byteArrayOf(10, 8, 0, 2)), 24)),
        )
        val vpnSelection = organizationJvmSelection(macPolicy, listOf(en0, vpnUtun), isMacOs = true)
        assertNull(vpnSelection.target)
        assertEquals(JvmOrganizationLanProblem.CompetingActiveInterfaces, vpnSelection.problem)
        assertEquals("CompetingActiveInterfaces:1", vpnSelection.failureCode)
        assertTrue(vpnSelection.diagnosticSummary().contains("utun4(p2p,ipv4)"))
        assertFalse(vpnSelection.diagnosticSummary().contains("10.8.0.2"))

        val secondNic = JvmLanInterfaceSnapshot("en5", true, false, false, false, true, emptyList())
        val nicSelection = organizationJvmSelection(macPolicy, listOf(en0, secondNic), isMacOs = true)
        assertNull(nicSelection.target)
        assertEquals(JvmOrganizationLanProblem.CompetingActiveInterfaces, nicSelection.problem)
        assertTrue(nicSelection.diagnosticSummary().contains("en5"))
    }

    @Test
    fun macOsIpv6UlaPolicyIgnoresLinkLocalSideChannelsButRejectsRoutableIpv6Tunnels() {
        val ula = InetAddress.getByName("fd12:3456:789a::1")
        val macPolicy = OrganizationLan(listOf("fd12:3456:789a::/48"), "en0", "fd12:3456:789a::1")
        val en0 = JvmLanInterfaceSnapshot(
            "en0", true, false, false, false, true, listOf(LanInterfaceAddress(ula, 64)),
        )
        val linkLocal = InetAddress.getByName("fe80::1")
        val utunLinkLocal = JvmLanInterfaceSnapshot(
            "utun0", true, false, true, false, true, listOf(LanInterfaceAddress(linkLocal, 64)),
        )
        assertNotNull(organizationJvmTarget(macPolicy, listOf(en0, utunLinkLocal), isMacOs = true))

        val utunGlobal = JvmLanInterfaceSnapshot(
            "utun4", true, false, true, false, true,
            listOf(LanInterfaceAddress(InetAddress.getByName("fd99::2"), 64)),
        )
        val rejected = organizationJvmSelection(macPolicy, listOf(en0, utunGlobal), isMacOs = true)
        assertEquals(JvmOrganizationLanProblem.CompetingActiveInterfaces, rejected.problem)
        assertTrue(rejected.diagnosticSummary().contains("utun4(p2p,ipv6)"))
    }

    @Test
    fun explicitNameCannotOverrideVirtualPointToPointLoopbackOrMissingAddress() {
        val selected = network("eth0")
        for (invalid in listOf(
            selected.copy(isVirtual = true), selected.copy(isPointToPoint = true),
            selected.copy(isLoopback = true), selected.copy(addresses = emptyList()),
        )) {
            assertNull(organizationJvmTarget(policy, listOf(invalid)))
        }
    }

    @Test
    fun rejectionExplainsTheExactSnapshotWithoutAddressesOrAnAlternateTarget() {
        val selected = network("eth0")
        val cases = listOf(
            null to JvmOrganizationLanProblem.SnapshotUnavailable,
            emptyList<JvmLanInterfaceSnapshot>() to JvmOrganizationLanProblem.SelectedInterfaceNotUnique,
            listOf(selected, selected) to JvmOrganizationLanProblem.SelectedInterfaceNotUnique,
            listOf(selected.copy(isUp = false)) to JvmOrganizationLanProblem.SelectedInterfaceUnsafeOrDown,
            listOf(selected.copy(isVirtual = true)) to JvmOrganizationLanProblem.SelectedInterfaceUnsafeOrDown,
            listOf(selected.copy(isPointToPoint = true)) to JvmOrganizationLanProblem.SelectedInterfaceUnsafeOrDown,
            listOf(selected.copy(isLoopback = true)) to JvmOrganizationLanProblem.SelectedInterfaceUnsafeOrDown,
            listOf(selected.copy(addresses = emptyList())) to JvmOrganizationLanProblem.SelectedAddressUnavailable,
        )
        for ((snapshot, problem) in cases) {
            val result = organizationJvmSelection(policy, snapshot, isMacOs = false)
            assertNull(result.target)
            assertNull(organizationJvmTarget(policy, snapshot, isMacOs = false))
            assertEquals(problem, result.problem)
            assertEquals(problem.name, result.failureCode)
            assertEquals(0, result.competingInterfaces)
        }
        val tunnels = List(4) { network("utun$it").copy(isPointToPoint = true, addresses = emptyList()) }
        val result = organizationJvmSelection(policy, listOf(selected) + tunnels, isMacOs = false)
        assertNull(result.target)
        assertEquals(JvmOrganizationLanProblem.CompetingActiveInterfaces, result.problem)
        assertEquals("CompetingActiveInterfaces:4", result.failureCode)
        assertEquals(4, result.competingInterfaces)
        val allowed = organizationJvmSelection(
            policy, listOf(selected) + tunnels.map { it.copy(isUp = false) }, isMacOs = false,
        )
        assertNull(allowed.problem)
        assertEquals("eth0", checkNotNull(allowed.target).interfaceName)
        assertEquals(organizationJvmTarget(policy, listOf(selected), isMacOs = false), allowed.target)
    }
}
