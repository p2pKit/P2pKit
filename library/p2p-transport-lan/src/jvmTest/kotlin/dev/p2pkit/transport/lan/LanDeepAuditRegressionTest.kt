package dev.p2pkit.transport.lan

import dev.p2pkit.core.AppId
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.LocalPeerInfo
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LanDeepAuditRegressionTest {

    @Test
    fun selectRoutableHostsUsesFiveTierDeterministicPriorityOrder() {
        val rfc1918 = InetAddress.getByName("192.168.1.42")
        val otherIpv4 = InetAddress.getByName("100.64.1.10")
        val linkLocalIpv4 = InetAddress.getByName("169.254.10.20")
        val globalIpv6 = InetAddress.getByName("2001:db8::42")
        val scopedLinkLocalIpv6 = Inet6Address.getByAddress(
            null,
            InetAddress.getByName("fe80::1234").address,
            7,
        )
        val bareLinkLocalIpv6 = InetAddress.getByName("fe80::9999")

        val selected = selectRoutableHosts(
            listOf(
                bareLinkLocalIpv6,
                scopedLinkLocalIpv6,
                globalIpv6,
                linkLocalIpv4,
                otherIpv4,
                rfc1918,
            )
        )
        assertEquals(
            listOf(
                rfc1918.hostAddress,
                otherIpv4.hostAddress,
                linkLocalIpv4.hostAddress,
                globalIpv6.hostAddress,
                scopedLinkLocalIpv6.hostAddress,
            ),
            selected,
        )
    }

    @Test
    fun scopeWireLinkLocalCandidatesAttachesBoundInterfaceScopeId() {
        val boundInterface = NetworkInterface.getNetworkInterfaces()
            ?.toList()
            ?.firstOrNull { it.index > 0 }
            ?: return
        val bareLinkLocal = InetAddress.getByName("fe80::42")
        val scoped = scopeWireLinkLocalCandidates(listOf(bareLinkLocal), boundInterface)
        val result = scoped.single() as Inet6Address
        assertEquals(boundInterface.index, result.scopeId)
    }

    @Test
    fun selectJvmLanBindTargetExcludesVirtualAndNoiseInterfaces() {
        val docker = JvmLanInterfaceSnapshot(
            name = "docker0",
            isUp = true,
            isLoopback = false,
            isPointToPoint = false,
            isVirtual = false,
            supportsMulticast = true,
            addresses = listOf(LanInterfaceAddress(InetAddress.getByName("172.17.0.1"), 16)),
        )
        val wsl = JvmLanInterfaceSnapshot(
            name = "eth9",
            displayName = "vEthernet (WSL)",
            isUp = true,
            isLoopback = false,
            isPointToPoint = false,
            isVirtual = false,
            supportsMulticast = true,
            addresses = listOf(LanInterfaceAddress(InetAddress.getByName("172.28.0.1"), 20)),
        )
        val tailscale = JvmLanInterfaceSnapshot(
            name = "tailscale0",
            isUp = true,
            isLoopback = false,
            isPointToPoint = false,
            isVirtual = false,
            supportsMulticast = true,
            addresses = listOf(LanInterfaceAddress(InetAddress.getByName("100.64.0.5"), 32)),
        )
        assertNull(selectJvmLanBindTarget(listOf(docker, wsl, tailscale)))

        val realLan = JvmLanInterfaceSnapshot(
            name = "en0",
            displayName = "Wi-Fi",
            isUp = true,
            isLoopback = false,
            isPointToPoint = false,
            isVirtual = false,
            supportsMulticast = true,
            addresses = listOf(LanInterfaceAddress(InetAddress.getByName("192.168.10.20"), 24)),
        )
        val chosen = assertNotNull(selectJvmLanBindTarget(listOf(docker, wsl, tailscale, realLan)))
        assertEquals("en0", chosen.interfaceName)
        assertEquals("192.168.10.20", chosen.address.hostAddress)

        // Hyper-V guest primary NIC must remain eligible while host-side virtual switches are excluded.
        val hostVSwitch = JvmLanInterfaceSnapshot(
            name = "eth10",
            displayName = "Hyper-V Virtual Ethernet Adapter",
            isUp = true,
            isLoopback = false,
            isPointToPoint = false,
            isVirtual = false,
            supportsMulticast = true,
            addresses = listOf(LanInterfaceAddress(InetAddress.getByName("172.30.0.1"), 20)),
        )
        val guestHyperVNic = JvmLanInterfaceSnapshot(
            name = "eth0",
            displayName = "Microsoft Hyper-V Network Adapter",
            isUp = true,
            isLoopback = false,
            isPointToPoint = false,
            isVirtual = false,
            supportsMulticast = true,
            addresses = listOf(LanInterfaceAddress(InetAddress.getByName("10.1.0.4"), 16)),
        )
        val chosenVm = assertNotNull(selectJvmLanBindTarget(listOf(hostVSwitch, guestHyperVNic)))
        assertEquals("eth0", chosenVm.interfaceName)
        assertEquals("10.1.0.4", chosenVm.address.hostAddress)
    }

    @Test
    fun buildJmdnsServiceInfoEnablesNoAutoRenameGuard() {
        val registration = LanServiceRegistration(
            appId = AppId("dev.p2pkit.test"),
            localPeerId = PeerId("peer-test-no-rename"),
            deviceName = "TestHost",
            platform = Platform.JVM_DESKTOP,
            securityProfile = dev.p2pkit.core.transport.TransportSecurityProfile.LegacyPlaintextV1,
            fingerprint = null,
            tcpPort = 42424,
        )
        val localPeer = LocalPeerInfo(
            peerId = PeerId("peer-test-no-rename"),
            deviceName = "TestHost",
            platform = Platform.JVM_DESKTOP,
            appId = AppId("dev.p2pkit.test"),
            supportedTransports = setOf(TransportKind.LAN),
        )
        val info = buildJmdnsServiceInfo(registration, localPeer)
        assertTrue(info.isNoAutoRename)
    }
}
