package dev.p2pkit.core.internal

import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.ProtectedRouteStatus
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.PeerAuthenticationHint
import dev.p2pkit.core.transport.PeerOrigin
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.jvm.JvmInline
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

@JvmInline
internal value class DiscoverySource(val index: Int)

internal data class DiscoveryContribution(
    val internalPeer: InternalPeer,
    val lastSeenAtMillis: Long,
    val observedAtMonotonicMillis: Long
)

internal data class ManualContribution(
    val internalPeer: InternalPeer,
    val registeredAtMillis: Long
)

internal data class ProtectedContribution(
    val lease: ProtectedRouteLease,
    val internalPeer: InternalPeer,
    val registeredAtMillis: Long
)

internal data class TrackedPeer(
    val manual: ManualContribution? = null,
    val protected: ProtectedContribution? = null,
    val discoveredBy: Map<DiscoverySource, DiscoveryContribution> = emptyMap()
) {
    fun withLiveProtection(): TrackedPeer? {
        val current = if (protected != null && protected.lease.status != ProtectedRouteStatus.Protected) {
            copy(protected = null)
        } else this
        return current.takeUnless { it.isEmpty }
    }

    val internalPeer: InternalPeer
        get() {
            val discovered = discoveredBy.entries
                .sortedBy { it.key.index }
                .map { it.value.internalPeer }
            // Application-supplied display identity wins; discovery only adds routing claims.
            val primary = manual?.internalPeer ?: protected?.internalPeer ?: discovered.first()
            val allClaims = buildList {
                manual?.let { add(it.internalPeer) }
                protected?.let { add(it.internalPeer) }
                addAll(discovered)
            }
            val retainedPin = manual?.internalPeer?.authenticationHint as?
                PeerAuthenticationHint.TrustedApplicationPin
            return primary.copy(
                publicPeer = primary.publicPeer.copy(
                    supportedTransports = allClaims
                        .flatMap { it.publicPeer.supportedTransports }
                        .toSet()
                ),
                transportHints = allClaims.flatMap { it.transportHints }.distinct(),
                origin = if (manual != null) PeerOrigin.Manual else PeerOrigin.Discovered,
                authenticationHint = retainedPin ?: primary.authenticationHint
            )
        }

    val lastSeenAtMillis: Long
        get() = maxOf(
            manual?.registeredAtMillis ?: Long.MIN_VALUE,
            protected?.registeredAtMillis ?: Long.MIN_VALUE,
            discoveredBy.values.maxOfOrNull { it.lastSeenAtMillis } ?: Long.MIN_VALUE
        )

    val isEmpty: Boolean get() = manual == null && protected == null && discoveredBy.isEmpty()
}

/** A discovery claim can refresh routing, but it can never erase an application-supplied manual pin. */
internal fun Map<PeerId, TrackedPeer>.upsertDiscoveredPeer(
    source: DiscoverySource,
    discovered: InternalPeer,
    lastSeenAtMillis: Long,
    observedAtMonotonicMillis: Long
): Map<PeerId, TrackedPeer> {
    val peerId = discovered.publicPeer.id
    val previous = this[peerId] ?: TrackedPeer()
    return this + (
        peerId to previous.copy(
            discoveredBy = previous.discoveredBy + (
                source to DiscoveryContribution(
                    internalPeer = discovered,
                    lastSeenAtMillis = lastSeenAtMillis,
                    observedAtMonotonicMillis = observedAtMonotonicMillis
                )
            )
        )
    )
}

internal fun Map<PeerId, TrackedPeer>.removeDiscoveryContribution(
    source: DiscoverySource,
    peerId: PeerId
): Map<PeerId, TrackedPeer> {
    val previous = this[peerId] ?: return this
    val remaining = previous.copy(discoveredBy = previous.discoveredBy - source)
    return if (remaining.isEmpty) this - peerId else this + (peerId to remaining)
}

/**
 * Native list state plus a generation-stamped, identity-CAS publication permit.
 *
 * There is deliberately no projecting collector: the native StateFlow receives
 * the original collector and owns subscription hooks, fusion and conflation.
 * A pending permit authorizes exactly one unequal native write. Once that new
 * list is visible, any publisher can finish the permit, even while its original
 * owner is still inside an unconfined collector notification. No public callback
 * runs while progress depends on that callback's original publisher returning.
 * Waiting for a preempted permit owner means this protocol is not lock-free.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class PeerListPublication {
    private val initialPeers = immutableListSnapshot<Peer>(emptyList())
    private val publicState = MutableStateFlow(initialPeers)
    private val publication = AtomicReference(PeerPublication(0L, initialPeers))

    val peers: StateFlow<List<Peer>> = publicState.asStateFlow()

    fun hasPublished(generation: Long): Boolean {
        val current = publication.load()
        return !current.pending && current.generation >= generation
    }

    fun publish(generation: Long, peers: List<Peer>) {
        var pendingSpins = 0
        while (true) {
            val current = publication.load()
            if (current.pending) {
                // An unequal native write stores the exact new list before any
                // subscriber is resumed. Seeing it proves this permit's sole
                // write has happened; a stale helper's identity CAS then fails.
                if (publicState.value === current.peers) {
                    publication.compareAndSet(current, current.copy(pending = false))
                    pendingSpins = 0
                } else if (pendingSpins < MAX_PENDING_SPINS) {
                    pendingSpins += 1
                } else {
                    // The owner may be preempted or waiting for the native
                    // StateFlow monitor. Pause this competing thread rather
                    // than burn a core; never run a callback or suspend its Job.
                    pausePeerPublication()
                }
                continue
            }
            pendingSpins = 0
            if (current.generation >= generation) return
            if (current.peers == peers) {
                // A heartbeat advances the watermark without replacing the
                // immutable visible list or waking public state collectors.
                val unchanged = PeerPublication(generation, current.peers)
                if (publication.compareAndSet(current, unchanged)) return
                continue
            }
            val completed = PeerPublication(generation, peers)
            val pending = completed.copy(pending = true)
            if (!publication.compareAndSet(current, pending)) continue
            try {
                // The permit owner writes exactly once. Reentrant publishers
                // may retire this permit after this assignment linearizes;
                // they never perform its write or wait for its notifications.
                // No suspension, test hook or user code belongs before this write.
                publicState.value = peers
            } finally {
                // An exceptional pre-write failure must not strand the permit.
                // If another publisher already helped it or moved on, this
                // identity CAS cannot restore an old generation or old list.
                val settled = if (publicState.value === peers) completed else current
                publication.compareAndSet(pending, settled)
            }
            return
        }
    }

    private companion object {
        const val MAX_PENDING_SPINS: Int = 16
    }
}

private data class PeerPublication(
    val generation: Long,
    val peers: List<Peer>,
    val pending: Boolean = false
)
