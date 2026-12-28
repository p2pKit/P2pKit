package dev.p2pkit.transport.lan

import dev.p2pkit.core.P2pError
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.Socket

/** Blocking compatibility/setup lanes; production nonblocking data uses [SocketIoWorkers]. */
internal class JvmLanIo(restricted: Boolean) {
    val read: CoroutineDispatcher = if (restricted) readers else Dispatchers.IO
    val write: CoroutineDispatcher = if (restricted) writers else Dispatchers.IO
    val setup: CoroutineDispatcher = if (restricted) setups else Dispatchers.IO
    // Dedicated path-watchdog lane isolated from blocking socket.connect() calls on [setup].
    val watchdog: CoroutineDispatcher = if (restricted) watchdogs else Dispatchers.IO
    // Accept remains one bounded blocking operation per listening transport (DialOnly creates none).
    val accept: CoroutineDispatcher = if (restricted) Dispatchers.IO.limitedParallelism(1) else Dispatchers.IO

    private companion object {
        // Shared across all kits, not an elastic view for every connected client. Read/write are the
        // legacy blocking test seam; production data waits suspend on readiness and use SocketIoWorkers.
        val readers = Dispatchers.IO.limitedParallelism(16)
        val writers = Dispatchers.IO.limitedParallelism(16)
        val setups = Dispatchers.IO.limitedParallelism(16)
        val watchdogs = Dispatchers.IO.limitedParallelism(2)
    }
}

internal fun organizationJvmTarget(
    policy: OrganizationLan,
    snapshots: List<JvmLanInterfaceSnapshot>? = readStrictJvmLanInterfaces(),
    isMacOs: Boolean = isCurrentOsMacOs(),
): JvmLanBindTarget? = organizationJvmSelection(policy, snapshots, isMacOs).target

/** Fixed, payload-free explanations from the SAME snapshot used to admit or reject the target. */
internal enum class JvmOrganizationLanProblem {
    SnapshotUnavailable,
    CompetingActiveInterfaces,
    SelectedInterfaceNotUnique,
    SelectedInterfaceUnsafeOrDown,
    SelectedAddressUnavailable,
}

internal data class JvmOrganizationLanSelection(
    val target: JvmLanBindTarget? = null,
    val problem: JvmOrganizationLanProblem? = null,
    val competingInterfaces: Int = 0,
    /** Bounded, non-secret interface names/flags for diagnostics (never IP addresses or payloads). */
    val competingInterfaceSummary: String = "",
) {
    init {
        require((target == null) != (problem == null))
        require(competingInterfaces >= 0)
    }

    val failureCode: String get() = checkNotNull(problem).name +
        if (problem == JvmOrganizationLanProblem.CompetingActiveInterfaces) ":$competingInterfaces" else ""

    fun diagnosticSummary(): String =
        if (competingInterfaceSummary.isNotEmpty()) "$failureCode [$competingInterfaceSummary]" else failureCode
}

internal fun organizationJvmSelection(
    policy: OrganizationLan,
    snapshots: List<JvmLanInterfaceSnapshot>? = readStrictJvmLanInterfaces(),
    isMacOs: Boolean = isCurrentOsMacOs(),
): JvmOrganizationLanSelection {
    // Java 17 has no portable SO_BINDTODEVICE/route inspection. Multiple usable egress interfaces
    // make source binding insufficient. Refuse that topology rather than invent a permissive route.
    // On real macOS, Apple keeps OS-owned non-routable/link-local-only side-channel interfaces
    // (awdl*, llw*, anpi*, ap*, gif*, stf*, utun*) UP even on a single-NIC LAN host; those are
    // ignored ONLY when they carry zero usable addresses in the policy's address family. Any real
    // VPN/tunnel or secondary NIC with an address in the policy family still fails closed.
    if (snapshots == null) return JvmOrganizationLanSelection(problem = JvmOrganizationLanProblem.SnapshotUnavailable)
    val competingSnapshots = snapshots.filter { snapshot ->
        snapshot.isUp &&
            !snapshot.isLoopback &&
            snapshot.name != policy.interfaceName &&
            !(isMacOs && isMacOsNonCompetingSideChannel(snapshot, policy))
    }
    if (competingSnapshots.isNotEmpty()) {
        val summary = competingSnapshots.take(MAX_DIAGNOSTIC_COMPETING_INTERFACES)
            .joinToString(",") { formatCompetingInterfaceForDiag(it) }
        return JvmOrganizationLanSelection(
            problem = JvmOrganizationLanProblem.CompetingActiveInterfaces,
            competingInterfaces = competingSnapshots.size,
            competingInterfaceSummary = summary,
        )
    }
    val network = snapshots.singleOrNull { it.name == policy.interfaceName }
        ?: return JvmOrganizationLanSelection(problem = JvmOrganizationLanProblem.SelectedInterfaceNotUnique)
    if (!network.isUp || network.isLoopback || network.isVirtual || network.isPointToPoint ||
        isForbiddenLanInterface(network.name)
    ) return JvmOrganizationLanSelection(problem = JvmOrganizationLanProblem.SelectedInterfaceUnsafeOrDown)
    val address = network.addresses.firstOrNull { policy.isLocal(it.address.hostAddress.orEmpty()) }?.address
        ?: return JvmOrganizationLanSelection(problem = JvmOrganizationLanProblem.SelectedAddressUnavailable)
    return JvmOrganizationLanSelection(target =
        JvmLanBindTarget(network.name, address, "${network.name}:${address.hostAddress}"))
}

private const val MAX_DIAGNOSTIC_COMPETING_INTERFACES: Int = 8

private val MACOS_SIDE_CHANNEL_PREFIXES: List<String> = listOf(
    "awdl", "llw", "anpi", "ap", "gif", "stf", "utun",
)

internal fun isCurrentOsMacOs(): Boolean =
    System.getProperty("os.name").orEmpty().startsWith("Mac", ignoreCase = true)

private fun JvmLanInterfaceSnapshot.hasUsableAddressForPolicyFamily(policy: OrganizationLan): Boolean {
    val requireIpv4 = policy.local.bytes.size == 4
    return addresses.any { entry ->
        val addr = entry.address
        if (requireIpv4) {
            addr is Inet4Address && !addr.isLoopbackAddress && !addr.isAnyLocalAddress
        } else {
            addr is Inet6Address && !addr.isLoopbackAddress && !addr.isAnyLocalAddress &&
                !addr.isLinkLocalAddress
        }
    }
}

internal fun isMacOsNonCompetingSideChannel(
    snapshot: JvmLanInterfaceSnapshot,
    policy: OrganizationLan,
): Boolean {
    val normalized = snapshot.name.lowercase()
    if (!MACOS_SIDE_CHANNEL_PREFIXES.any(normalized::startsWith)) return false
    return !snapshot.hasUsableAddressForPolicyFamily(policy)
}

private fun formatCompetingInterfaceForDiag(snapshot: JvmLanInterfaceSnapshot): String {
    val safeName = sanitizeLanDiagnostic(snapshot.name, maxChars = 32)
    val flags = buildList {
        if (snapshot.isPointToPoint) add("p2p")
        if (snapshot.isVirtual) add("virtual")
        if (snapshot.addresses.any { it.address is Inet4Address }) add("ipv4")
        if (snapshot.addresses.any { it.address is Inet6Address && !it.address.isLinkLocalAddress }) {
            add("ipv6")
        } else if (snapshot.addresses.any { it.address is Inet6Address }) {
            add("ipv6-ll")
        }
    }.joinToString(",")
    return if (flags.isEmpty()) safeName else "$safeName($flags)"
}

/** Unlike ordinary discovery, strict selection cannot discard an interface whose flags are unreadable. */
private fun readStrictJvmLanInterfaces(): List<JvmLanInterfaceSnapshot>? = runCatching {
    readWindowsIpSocketSnapshot()?.interfaces
        ?: strictJvmLanInterfaces(NetworkInterface.getNetworkInterfaces().toList())
}.getOrNull()

private fun strictJvmLanInterfaces(networks: List<NetworkInterface>): List<JvmLanInterfaceSnapshot> =
    networks.map { network ->
        val up = network.isUp
        if (!up) {
            // DOWN adapters cannot compete and fail SelectedInterfaceUnsafeOrDown if selected.
            // Skipping redundant per-adapter Win32 IP Helper queries cuts Windows JDK 17 snapshot
            // latency dramatically while unfilteredJvmLanAddresses() still inspects every adapter.
            JvmLanInterfaceSnapshot(
                name = network.name,
                isUp = false,
                isLoopback = false,
                isPointToPoint = false,
                isVirtual = false,
                supportsMulticast = false,
                addresses = emptyList(),
            )
        } else {
            JvmLanInterfaceSnapshot(
                network.name, true, network.isLoopback, network.isPointToPoint, network.isVirtual,
                network.supportsMulticast(), network.interfaceAddresses.map { address ->
                    LanInterfaceAddress(checkNotNull(address.address), address.networkPrefixLength.toInt())
                }
            )
        }
    }

/** One fresh OS enumeration. Never cached for admission or I/O; an idle watchdog may inspect a cohort. */
internal data class JvmLanSocketSnapshot(
    val interfaces: List<JvmLanInterfaceSnapshot>,
    // Null means address visibility could be filtered: preserve the native self-address lookup.
    val completeLocalAddresses: Set<InetAddress>?,
    val interfaceIndices: Map<String, Int> = emptyMap(),
)

internal fun readJvmLanSocketSnapshot(): JvmLanSocketSnapshot? = runCatching {
    readWindowsIpSocketSnapshot()?.let { return@runCatching it }
    val networks = NetworkInterface.getNetworkInterfaces().toList()
    check(networks.map { it.name }.distinct().size == networks.size)
    JvmLanSocketSnapshot(strictJvmLanInterfaces(networks), unfilteredJvmLanAddresses(networks),
        networks.associate { it.name to it.index })
}.getOrNull()

@Suppress("DEPRECATION") // Java 17 still supports address-filtering SecurityManagers.
private fun unfilteredJvmLanAddresses(networks: List<NetworkInterface>): Set<InetAddress>? {
    if (System.getSecurityManager() != null) return null
    val addresses = buildSet<InetAddress> {
        fun collect(network: NetworkInterface) {
            // Use the full address inventory, NOT only eligible/up interfaces or prefix bindings.
            addAll(network.inetAddresses.toList())
            network.subInterfaces.toList().forEach(::collect)
        }
        networks.forEach(::collect)
    }
    return addresses.takeIf { System.getSecurityManager() == null }
}

internal fun OrganizationLan.jvmNumeric(address: String): InetAddress {
    if (!allows(address)) throw P2pError.ConnectionFailed("Organization LAN endpoint rejected")
    // getByAddress takes parsed bytes; unlike getByName/InetSocketAddress(String), it cannot query DNS.
    return InetAddress.getByAddress(checkNotNull(NumericAddress.parse(address)).bytes)
}

internal fun OrganizationLan.allowsJvmSocket(socket: Socket): Boolean = runCatching {
    allowsJvmSocketPath(socket.localAddress, socket.inetAddress)
}.getOrDefault(false)

/** A single background pass only. Before/after-I/O callers use the fresh overload above. */
internal fun OrganizationLan.allowsJvmSocket(socket: Socket, snapshot: JvmLanSocketSnapshot?): Boolean = runCatching {
    allowsJvmSocketPath(socket.localAddress, socket.inetAddress, readSnapshot = { snapshot })
}.getOrDefault(false)

/** Internal seam for deterministic topology/race controls; production always uses the fresh OS reader. */
internal fun OrganizationLan.allowsJvmSocketPath(
    local: InetAddress,
    remote: InetAddress,
    readSnapshot: () -> JvmLanSocketSnapshot? = ::readJvmLanSocketSnapshot,
    isAssignedLocally: (InetAddress) -> Boolean = { NetworkInterface.getByInetAddress(it) != null },
): Boolean = runCatching {
    val snapshot = readSnapshot() ?: return@runCatching false
    if (organizationJvmTarget(this, snapshot.interfaces) == null || !isLocal(local.hostAddress.orEmpty()) ||
        !allows(remote.hostAddress.orEmpty())
    ) return@runCatching false
    // getByInetAddress enumerates the OS interfaces again. Reuse the same complete, unfiltered
    // snapshot for self/hairpin rejection; retain the native lookup when completeness is unknown.
    // No cache, reduced revalidation frequency, interface exemption or authentication change.
    val localAddresses = snapshot.completeLocalAddresses
    if (localAddresses == null) !isAssignedLocally(remote) else remote !in localAddresses
}.getOrDefault(false)
