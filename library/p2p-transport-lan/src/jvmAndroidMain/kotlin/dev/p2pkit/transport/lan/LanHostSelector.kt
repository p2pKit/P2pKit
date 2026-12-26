package dev.p2pkit.transport.lan

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * Select an ordered, bounded list of safe dial candidates from `candidates`.
 * The caller publishes the complete list as routing hints so the data
 * transport can fall back when the first address is stale. The compatibility
 * [selectRoutableHost] helper below returns only the first candidate for older
 * tests/callers.
 *
 * Ordering is deterministic: IPv4 before IPv6, then original resolver order;
 * duplicates are removed and the result is capped at
 * [LanConstants.MAX_DIAL_CANDIDATES]. IPv4 link-local (169.254/16) is
 * accepted for direct-cable/auto-config segments. An [Inet6Address] whose
 * `scopeId` is non-zero is retained with its `%scope` suffix. Loopback,
 * wildcard, and unscoped IPv6 link-local addresses are rejected.
 *
 * When `localAddresses` contains valid interface prefixes, only same-subnet
 * candidates are admitted. If no usable prefix is available, the selector
 * retains the general routability filter for constrained environments. No
 * identity checks or network I/O occur here; peerId/appId validation happens
 * upstream and connection retry belongs to the data transport.
 */
internal data class LanInterfaceAddress(
    val address: InetAddress,
    val prefixLength: Int
)

/**
 * Return every safe candidate in deterministic dial order. When local
 * interface prefixes are known, only same-subnet addresses are admitted;
 * this prevents a same-link mDNS record from turning discovery into an
 * arbitrary routed-address dial. With no interface information the legacy
 * routability filter remains available for constrained environments.
 */
internal fun selectRoutableHosts(
    candidates: List<InetAddress>,
    localAddresses: List<LanInterfaceAddress> = emptyList()
): List<String> {
    val routable = candidates.withIndex().filter { (_, address) ->
        when (address) {
            is Inet4Address -> !address.isLoopbackAddress && !address.isAnyLocalAddress
            is Inet6Address -> !address.isLoopbackAddress &&
                !address.isAnyLocalAddress &&
                (!address.isLinkLocalAddress || address.scopeId != 0)
            else -> false
        }
    }
    val knownLocalAddresses = localAddresses.filter { local ->
        local.prefixLength in 1..(local.address.address.size * 8)
    }
    val admitted = if (knownLocalAddresses.isEmpty()) {
        routable
    } else {
        routable.filter { (_, candidate) ->
            knownLocalAddresses.any { local -> sameSubnet(candidate, local) }
        }
    }
    return admitted
        .sortedWith(compareBy<IndexedValue<InetAddress>>(
            { lanCandidatePreferenceRank(it.value) },
            { it.index }
        ))
        .mapNotNull { it.value.hostAddress }
        .distinct()
        .take(LanConstants.MAX_DIAL_CANDIDATES)
}

internal fun scopeWireLinkLocalCandidates(
    candidates: List<InetAddress>,
    boundInterface: NetworkInterface?
): List<InetAddress> {
    if (boundInterface == null) return candidates
    val scopeIndex = boundInterface.index
    return candidates.map { candidate ->
        if (candidate is Inet6Address && candidate.isLinkLocalAddress && candidate.scopeId == 0) {
            runCatching { Inet6Address.getByAddress(null, candidate.address, boundInterface) }
                .recoverCatching {
                    if (scopeIndex > 0) {
                        Inet6Address.getByAddress(null, candidate.address, scopeIndex)
                    } else {
                        candidate
                    }
                }
                .getOrDefault(candidate)
        } else {
            candidate
        }
    }
}

internal fun scopeAndroidWireLinkLocalCandidates(
    candidates: List<InetAddress>,
    boundInterface: NetworkInterface?
): List<InetAddress> = scopeWireLinkLocalCandidates(candidates, boundInterface)

private fun lanCandidatePreferenceRank(address: InetAddress): Int = when (address) {
    is Inet4Address -> when {
        address.isSiteLocalAddress -> 0
        !address.isLinkLocalAddress -> 1
        else -> 2
    }
    is Inet6Address -> if (!address.isLinkLocalAddress) 3 else 4
    else -> 5
}

internal fun selectRoutableHost(candidates: List<InetAddress>): String? =
    selectRoutableHosts(candidates).firstOrNull()

private fun sameSubnet(candidate: InetAddress, local: LanInterfaceAddress): Boolean {
    val candidateBytes = candidate.address
    val localBytes = local.address.address
    if (candidateBytes.size != localBytes.size) return false
    val bitCount = candidateBytes.size * 8
    if (local.prefixLength !in 1..bitCount) return false
    if (candidate is Inet6Address && candidate.isLinkLocalAddress) {
        val local6 = local.address as? Inet6Address ?: return false
        if (!local6.isLinkLocalAddress || candidate.scopeId != local6.scopeId) return false
    }
    var remaining = local.prefixLength
    for (index in candidateBytes.indices) {
        if (remaining <= 0) return true
        val bits = minOf(8, remaining)
        val mask = (0xFF shl (8 - bits)) and 0xFF
        if ((candidateBytes[index].toInt() and mask) != (localBytes[index].toInt() and mask)) {
            return false
        }
        remaining -= bits
    }
    return true
}
