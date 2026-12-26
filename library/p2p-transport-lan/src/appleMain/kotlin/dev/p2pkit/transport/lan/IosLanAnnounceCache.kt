package dev.p2pkit.transport.lan

import dev.p2pkit.core.PeerId
import dev.p2pkit.core.transport.InternalPeer
import platform.Foundation.NSLock

/**
 * Owns the Apple browse announce cache, admitted TXT owners, and atomic peer-loss
 * transitions under the single shared [NSLock] also used by [IosLanTxtMonitor].
 *
 * Lock ordering: callers holding `discovery.lock` may acquire [lock], which is a leaf
 * lock (only calls into [endpointRegistry] and [peerEventRelay]) and never suspends.
 */
internal class IosLanAnnounceCache(
    private val lock: NSLock,
    private val localPeerId: PeerId,
    private val endpointRegistry: IosEndpointRegistry,
    private val peerEventRelay: ReliablePeerEventRelay,
) {
    /**
     * Peers seen by the current browse session. [lock] serializes cache,
     * endpoint-registry, and event side effects across the native browse
     * callback queue and the stale-generation reconciliation coroutine.
     *
     * AUDIT-2026-06 (#8): each entry is stamped with the browser generation
     * that last CONFIRMED it via a browse result (added / TXT-changed).
     * `refresh()` and the rebind hooks cancel + recreate the NWBrowser
     * without any `result_removed` callbacks for peers that vanished while
     * the browser was being replaced, so an unconditional re-announce would
     * retain such ghosts after native ownership is gone. The reconciliation
     * loop prunes — via the shared lost-emission path — entries an older
     * generation owns once they stay unconfirmed for grace ticks.
     * See [reconcileAnnounceCache] for the pure decision logic.
     */
    private var announceCache: Map<String, AnnounceEntry> = emptyMap()

    /** The admitted token is part of the same cache/endpoint/relay transaction, not a TXT pid lookup. */
    private val admittedTxtOwners = mutableMapOf<String, IosLanTxtMonitor.Owner>()
    private var announceCapacityRejectionReported = false

    fun <T> withLock(block: () -> T): T {
        lock.lock()
        return try {
            block()
        } finally {
            lock.unlock()
        }
    }

    /**
     * Commit reconcile, endpoint removal, and Lost/Updated publication as one
     * cache transaction. A concurrent fresh confirmation cannot be deleted by
     * a stale prune after the reconcile snapshot has been committed.
     */
    fun reconcileAtomically(
        currentGeneration: Int,
        graceTicks: Int,
        onLost: (String) -> Unit
    ) = withLock {
        val result = reconcileAnnounceCache(
            cache = announceCache,
            currentGeneration = currentGeneration,
            graceTicks = graceTicks
        )
        announceCache = result.updatedCache
        result.lostPeerIds.forEach(onLost)
    }

    fun confirmAtomically(
        pid: String,
        entry: AnnounceEntry,
        isCurrentGeneration: () -> Boolean = { true },
        onConfirmed: () -> Unit = {}
    ): Boolean = withLock {
        if (!isCurrentGeneration()) return@withLock false
        if (pid !in announceCache && announceCache.size >= MAX_TRACKED_LAN_PEERS) {
            if (!announceCapacityRejectionReported) {
                announceCapacityRejectionReported = true
                IosLanDebug.log(
                    "browse",
                    "discovery peer capacity ($MAX_TRACKED_LAN_PEERS) reached; suppressing new peer " +
                        pid.take(8)
                )
            }
            return@withLock false
        }
        announceCache = announceCache + (pid to entry)
        onConfirmed()
        true
    }

    /** Caller holds [lock]. */
    fun setAdmittedTxtOwnerLocked(pid: String, owner: IosLanTxtMonitor.Owner?) {
        if (owner != null) admittedTxtOwners[pid] = owner
        else admittedTxtOwners.remove(pid)
    }

    /** Caller holds [lock]. */
    fun clearAdmittedTxtOwnersLocked() {
        admittedTxtOwners.clear()
    }

    /** Caller holds [lock]. */
    fun clearAllLocked() {
        admittedTxtOwners.clear()
        announceCache = emptyMap()
    }

    /** Caller holds [lock]. */
    fun containsLocked(pid: String): Boolean = pid in announceCache

    /** Caller holds the shared monitor/cache transaction lock. */
    fun withdrawTxtOwnerLocked(owner: IosLanTxtMonitor.Owner) {
        val pid = owner.service.name
        val admitted = admittedTxtOwners[pid]
        val predecessor = announceCache[pid]?.lastConfirmedGeneration
        if (admitted === owner || (predecessor != null && predecessor < owner.service.generation)) {
            admittedTxtOwners.remove(pid)
            emitLostByIdLocked(pid, removeCacheEntry = true)
        }
    }

    /** Caller holds [lock]. */
    fun emitLostByIdLocked(pid: String, removeCacheEntry: Boolean) {
        if (pid == localPeerId.value) return
        // All callers validate their input: native removal and invalid
        // re-resolution use service identity, and reconciliation uses entries
        // validated on insert. Keep the constructor guard at this shared path.
        if (validDiscoveryPeerIdOrNull(pid) == null) return
        val peerId = PeerId(pid)
        if (removeCacheEntry) announceCache = announceCache - pid
        admittedTxtOwners.remove(pid)
        endpointRegistry.remove(peerId)
        peerEventRelay.remove(peerId)
        IosLanDebug.log("browse", "emitLost: $pid")
    }

    fun entryForTest(pid: String): AnnounceEntry? = withLock { announceCache[pid] }
}

/**
 * AUDIT-2026-06 (#8): one announce-cache entry — the peer to track plus the
 * browser generation that last confirmed it via a browse result, and how many
 * consecutive announce ticks it has gone unconfirmed by the current generation.
 */
internal data class AnnounceEntry(
    val peer: InternalPeer,
    val lastConfirmedGeneration: Int,
    val staleTicks: Int = 0
)

/** Outcome of one [reconcileAnnounceCache] pass. */
internal data class AnnounceReconcileResult(
    /** The cache after this tick (stale counters advanced, ghosts dropped). */
    val updatedCache: Map<String, AnnounceEntry>,
    /** Ids pruned this tick — emit Lost for each. */
    val lostPeerIds: List<String>
)

/**
 * AUDIT-2026-06 (#8): pure per-tick reconciliation for the announce cache.
 *
 * A replaced NWBrowser (refresh / rebind / iOS reaping) never fires
 * `result_removed` for peers that vanished while it was down, so cache
 * entries cannot be trusted just because they exist — only entries the
 * CURRENT browser generation has confirmed are known-live. Per entry:
 *
 *   - `lastConfirmedGeneration == currentGeneration` -> retain it and reset
 *     its stale counter; native ownership is the liveness signal.
 *   - stale generation, fewer than [graceTicks] consecutive stale ticks ->
 *     keep it (silently — no announce, so PeerRegistry's lastSeen is NOT
 *     refreshed) and advance the counter, giving the new browser time to
 *     re-add a live peer.
 *   - stale generation, [graceTicks] reached -> prune it and report it in
 *     [AnnounceReconcileResult.lostPeerIds] so the caller emits Lost.
 *
 * Pure function — no transport state, directly unit-tested in
 * `AnnounceCacheReconcileTest` (appleTest).
 */
internal fun reconcileAnnounceCache(
    cache: Map<String, AnnounceEntry>,
    currentGeneration: Int,
    graceTicks: Int
): AnnounceReconcileResult {
    val retained = mutableMapOf<String, AnnounceEntry>()
    val lost = mutableListOf<String>()
    for ((pid, entry) in cache) {
        if (entry.lastConfirmedGeneration == currentGeneration) {
            retained[pid] = if (entry.staleTicks == 0) entry else entry.copy(staleTicks = 0)
        } else {
            val ticks = entry.staleTicks + 1
            if (ticks >= graceTicks) {
                lost += pid
            } else {
                retained[pid] = entry.copy(staleTicks = ticks)
            }
        }
    }
    return AnnounceReconcileResult(retained, lost)
}
