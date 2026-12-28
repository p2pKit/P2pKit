package dev.p2pkit.transport.lan

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface

/** Immutable interface snapshot used by deterministic JVM bind selection. */
internal data class JvmLanInterfaceSnapshot(
    val name: String,
    val isUp: Boolean,
    val isLoopback: Boolean,
    val isPointToPoint: Boolean,
    val isVirtual: Boolean,
    val supportsMulticast: Boolean,
    val addresses: List<LanInterfaceAddress>,
    val displayName: String = "",
)

/** One explicit JmDNS bind choice plus the topology that selected it. */
internal data class JvmLanBindTarget(
    val interfaceName: String,
    val address: InetAddress,
    val fingerprint: String,
    val localAddresses: List<LanInterfaceAddress> = emptyList(),
) {
    override fun toString(): String = "$interfaceName:${address.hostAddress} [$fingerprint]"
}

/**
 * Select one deterministic multicast-capable LAN address.
 *
 * Site-local IPv4 is preferred, then other non-link-local IPv4, IPv4
 * link-local, global IPv6, and finally scoped IPv6 link-local for
 * direct-cable/auto-configuration networks. OS tunnel,
 * peer-to-peer, virtualization, container, and Apple side-channel interfaces
 * are excluded because binding a single JmDNS instance to them makes its
 * announcement unreachable from the ordinary Wi-Fi/Ethernet LAN.
 */
internal fun selectJvmLanBindTarget(
    snapshots: List<JvmLanInterfaceSnapshot>
): JvmLanBindTarget? {
    val eligibleInterfaces = snapshots
        .filter(::isEligibleJvmLanInterface)
        .sortedBy { it.name.lowercase() }
    val fingerprint = eligibleInterfaces
        .flatMap { network ->
            network.addresses.map { entry ->
                "${network.name}:${entry.address.hostAddress}/${entry.prefixLength}"
            }
        }
        .sorted()
        .joinToString("|")
    val selected = eligibleInterfaces
        .flatMap { network ->
            network.addresses.map { entry -> network.name to entry.address }
        }
        .filter { (_, address) ->
            when (address) {
                is Inet4Address ->
                    !address.isLoopbackAddress && !address.isAnyLocalAddress
                is Inet6Address ->
                    !address.isLoopbackAddress &&
                        !address.isAnyLocalAddress &&
                        (!address.isLinkLocalAddress || address.scopeId != 0)
                else -> false
            }
        }
        .sortedWith(
            compareBy<Pair<String, InetAddress>>(
                { (_, address) -> bindRank(address) },
                { (name, _) -> name.lowercase() },
                { (_, address) -> address.hostAddress }
            )
        )
        .firstOrNull()
        ?: return null
    val selectedLocalAddresses = eligibleInterfaces
        .firstOrNull { it.name == selected.first }
        ?.addresses
        .orEmpty()
    return JvmLanBindTarget(
        interfaceName = selected.first,
        address = selected.second,
        fingerprint = fingerprint,
        localAddresses = selectedLocalAddresses,
    )
}

internal fun readJvmLanInterfaceSnapshots(): List<JvmLanInterfaceSnapshot> = runCatching {
    readWindowsIpSocketSnapshot()?.let { return@runCatching it.interfaces }
    NetworkInterface.getNetworkInterfaces().toList().mapNotNull { network ->
        runCatching {
            val up = network.isUp
            if (!up) {
                JvmLanInterfaceSnapshot(
                    name = network.name.orEmpty(),
                    isUp = false,
                    isLoopback = false,
                    isPointToPoint = false,
                    isVirtual = false,
                    supportsMulticast = false,
                    addresses = emptyList(),
                    displayName = network.displayName.orEmpty(),
                )
            } else {
                JvmLanInterfaceSnapshot(
                    name = network.name.orEmpty(),
                    isUp = true,
                    isLoopback = network.isLoopback,
                    isPointToPoint = network.isPointToPoint,
                    isVirtual = network.isVirtual,
                    supportsMulticast = network.supportsMulticast(),
                    addresses = network.interfaceAddresses.mapNotNull { entry ->
                        val address = entry.address ?: return@mapNotNull null
                        LanInterfaceAddress(address, entry.networkPrefixLength.toInt())
                    },
                    displayName = network.displayName.orEmpty(),
                )
            }
        }.getOrNull()
    }
}.getOrDefault(emptyList())

internal fun currentJvmLanBindTarget(): JvmLanBindTarget? {
    val override = System.getProperty(TEST_JMDNS_BIND_PROPERTY)?.trim()
    if (!override.isNullOrEmpty()) {
        val address = InetAddress.getByName(override)
        return JvmLanBindTarget(
            interfaceName = "override",
            address = address,
            fingerprint = "override:${address.hostAddress}"
        )
    }
    return selectJvmLanBindTarget(readJvmLanInterfaceSnapshots())
}

internal fun localJvmLanInterfaceAddresses(): List<LanInterfaceAddress> =
    readJvmLanInterfaceSnapshots()
        .filter(::isEligibleJvmLanInterface)
        .flatMap { it.addresses }

private fun isEligibleJvmLanInterface(snapshot: JvmLanInterfaceSnapshot): Boolean =
    snapshot.isUp &&
        snapshot.supportsMulticast &&
        !snapshot.isLoopback &&
        !snapshot.isPointToPoint &&
        !snapshot.isVirtual &&
        !isJvmLanNoiseInterface(snapshot.name, snapshot.displayName)

private fun isJvmLanNoiseInterface(name: String, displayName: String = ""): Boolean {
    val normalized = name.lowercase()
    if (JVM_LAN_NOISE_PREFIXES.any(normalized::startsWith)) return true
    if (displayName.isNotEmpty()) {
        val displayLower = displayName.lowercase()
        if (JVM_LAN_NOISE_DISPLAY_MARKERS.any(displayLower::contains)) return true
    }
    return false
}

private fun bindRank(address: InetAddress): Int = when (address) {
    is Inet4Address -> when {
        address.isSiteLocalAddress -> 0
        !address.isLinkLocalAddress -> 1
        else -> 2
    }
    is Inet6Address -> if (address.isLinkLocalAddress) 4 else 3
    else -> Int.MAX_VALUE
}

private val JVM_LAN_NOISE_PREFIXES: List<String> = listOf(
    "lo",
    "utun",
    "awdl",
    "llw",
    "bridge",
    "br-",
    "virbr",
    "ap",
    "gif",
    "stf",
    "anpi",
    "vboxnet",
    "docker",
    "podman",
    "cni",
    "flannel",
    "calico",
    "cilium",
    "kube",
    "lxc",
    "lxd",
    "incus",
    "vmnet",
    "tun",
    "tap",
    "veth",
    "wg",
    "ppp",
    "ipsec",
    "vpn",
    "tailscale",
    "zt",
    "ham",
    "vir",
)

private val JVM_LAN_NOISE_DISPLAY_MARKERS: List<String> = listOf(
    "vethernet",
    "hyper-v virtual ethernet",
    "hyper-v virtual switch",
    "wsl",
    "virtualbox host-only",
    "vmware virtual ethernet",
    "tap-windows",
    "wintun",
    "wireguard",
    "tailscale",
    "zerotier",
    "docker",
    "teredo",
    "isatap",
    "6to4",
    "npcap",
)
