@file:OptIn(ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.core.transport.TransportHint
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Network.nw_browse_result_change_interface_added
import platform.Network.nw_browse_result_change_interface_removed
import platform.Network.nw_browse_result_change_result_added
import platform.Network.nw_browse_result_change_result_removed
import platform.Network.nw_browse_result_change_txt_record_changed
import platform.Network.nw_browse_result_copy_endpoint
import platform.Network.nw_browse_result_get_changes
import platform.Network.nw_browse_result_t
import platform.Network.nw_endpoint_get_bonjour_service_domain
import platform.Network.nw_endpoint_get_bonjour_service_name
import platform.Network.nw_endpoint_get_bonjour_service_type
import platform.Network.nw_endpoint_t
import platform.Network.nw_txt_record_t

/**
 * Translates Apple `nw_browser_t` browse-result callbacks and validated TXT
 * snapshots into atomic [IosLanAnnounceCache] / [IosEndpointRegistry] /
 * [ReliablePeerEventRelay] updates and withdrawals.
 */
internal class IosLanBrowseResultAdmission(
    private val transportContext: TransportContext,
    private val endpointRegistry: IosEndpointRegistry,
    private val peerEventRelay: ReliablePeerEventRelay,
    private val cache: IosLanAnnounceCache,
    private val txtMonitor: IosLanTxtMonitor,
    private val policy: OrganizationLan?,
    private val hasInjectedTxtDns: Boolean,
    private val isCurrentGeneration: (Int) -> Boolean,
    private val queryScopeForGeneration: (Int) -> IosLanTxtQueryScope?,
) {
    fun handleBrowseResultChange(
        old: nw_browse_result_t,
        new: nw_browse_result_t,
        batchComplete: Boolean,
        generation: Int
    ) {
        // Copy keys and capture the OLD token at callback entry. A later lookup by its name
        // must never acquire authority over a new same-generation incarnation.
        val oldService = old?.let { txtService(nw_browse_result_copy_endpoint(it), generation) }
        val newService = new?.let { txtService(nw_browse_result_copy_endpoint(it), generation) }
        val oldOwner = oldService?.let(txtMonitor::capture)
        val changes = nw_browse_result_get_changes(old, new)
        val added = (changes and nw_browse_result_change_result_added.toULong()) != 0UL
        val removed = (changes and nw_browse_result_change_result_removed.toULong()) != 0UL
        val txtChanged = (changes and nw_browse_result_change_txt_record_changed.toULong()) != 0UL
        val interfacesChanged = (changes and (
            nw_browse_result_change_interface_added.toULong() or
                nw_browse_result_change_interface_removed.toULong()
            )) != 0UL

        IosLanDebug.log(
            "browse",
            "result change: added=$added removed=$removed txtChanged=$txtChanged " +
                "batchComplete=$batchComplete oldNull=${old == null} newNull=${new == null}"
        )

        if (oldOwner != null && (added || removed || txtChanged || interfacesChanged)) {
            if (interfacesChanged && !added && !removed && !txtChanged &&
                newService != null && oldOwner.service.key == newService.key
            ) {
                IosLanDebug.log(
                    "browse",
                    "result change: interface-only update for same service key; keeping live owner"
                )
                return
            }
            txtMonitor.replace(oldOwner, if (removed && !added) null else newService)
        } else if ((added || txtChanged || interfacesChanged) && newService != null) {
            // No recognized old owner: duplicate logical identity is ambiguity, not last-wins.
            txtMonitor.add(newService)
        }
    }

    fun txtService(endpoint: nw_endpoint_t, generation: Int): IosLanTxtService? {
        if (endpoint == null) return null
        val scope = queryScopeForGeneration(generation) ?: return null
        val name = validDiscoveryPeerIdOrNull(copyLanDnsString(nw_endpoint_get_bonjour_service_name(endpoint)))
            ?: return null
        if (name == transportContext.localPeerId.value) return null
        val type = copyLanDnsString(nw_endpoint_get_bonjour_service_type(endpoint)) ?: return null
        if (type.removeSuffix(".") != transportContext.lanServiceTypeBonjour) return null
        val domain = copyLanDnsString(nw_endpoint_get_bonjour_service_domain(endpoint))
            ?.takeIf { it.isNotEmpty() } ?: return null
        return IosLanTxtService(name, type, domain, endpoint, generation, scope)
    }

    /** Same owner transition as the native handler; tests inject only the native DNS-call boundary. */
    fun txtServiceForTest(
        endpoint: nw_endpoint_t,
        generation: Int,
        previousOwner: IosLanTxtMonitor.Owner? = null
    ): IosLanTxtMonitor.Owner? {
        val service = txtService(endpoint, generation) ?: return null
        return if (previousOwner == null) txtMonitor.add(service) else txtMonitor.replace(previousOwner, service)
    }

    fun acceptTxtSnapshot(snapshot: IosLanTxtMonitor.Snapshot) = acceptTxtSnapshot(snapshot, policy)

    /** Validation-only seam: the ordinary fake-DNS rig cannot relax a configured organization policy. */
    fun acceptOrganizationTxtSnapshotForTest(
        snapshot: IosLanTxtMonitor.Snapshot,
        organizationPolicy: OrganizationLan
    ) {
        check(policy == null && hasInjectedTxtDns)
        acceptTxtSnapshot(snapshot, organizationPolicy)
    }

    private fun acceptTxtSnapshot(snapshot: IosLanTxtMonitor.Snapshot, organizationPolicy: OrganizationLan?) {
        if (snapshot.pending) return
        val service = snapshot.owner.service
        val records = snapshot.records.map { decoded -> validatedTxt(decoded, service.name) }
        val record = records.firstOrNull()
        if (record == null || records.any { it == null || it != record }) {
            txtMonitor.withdraw(snapshot)
            return
        }
        emitDecodedPeer(
            service.endpoint, snapshot.records.first(), isUpdate = true, generation = service.generation,
            ownerSnapshot = snapshot, organizationPolicy = organizationPolicy
        )
    }

    private fun validatedTxt(decoded: IosBonjour.DecodedRecord, servicePid: String?): ValidatedLanDiscoveryRecord? {
        if (decoded.malformed) return null
        val record = validateLanDiscoveryRecord(
            properties = decoded.properties,
            expectedAppId = transportContext.appId,
            localPeerId = transportContext.localPeerId,
            securityProfile = transportContext.securityProfile
        ) ?: return null
        return record.takeIf { servicePid == it.peerId.value }
    }

    /** Shared native-input boundary for browse callbacks and deterministic transition tests. */
    fun emitResolvedPeer(
        endpoint: nw_endpoint_t,
        txt: nw_txt_record_t,
        isUpdate: Boolean,
        generation: Int
    ) = emitDecodedPeer(endpoint, IosBonjour.decodeTxtRecord(txt), isUpdate, generation)

    private fun emitDecodedPeer(
        endpoint: nw_endpoint_t,
        decoded: IosBonjour.DecodedRecord,
        isUpdate: Boolean,
        generation: Int,
        ownerSnapshot: IosLanTxtMonitor.Snapshot? = null,
        organizationPolicy: OrganizationLan? = policy
    ) {
        // A rejected record can contradict/omit its TXT pid. Only the native
        // service name identifies which previously admitted ownership to revoke.
        val servicePid = endpoint?.let {
            validDiscoveryPeerIdOrNull(copyLanDnsString(nw_endpoint_get_bonjour_service_name(it)))
        }
        fun withdraw() {
            if (ownerSnapshot != null) txtMonitor.withdraw(ownerSnapshot)
            else withdrawInvalidResolution(servicePid, generation)
        }
        if (decoded.malformed) {
            IosLanDebug.log("browse", "emitPeer: malformed TXT record — reject")
            withdraw()
            return
        }
        val attrs = decoded.properties
        IosLanDebug.log("browse", "emitPeer: txt=$attrs (isUpdate=$isUpdate)")

        val record = validateLanDiscoveryRecord(
            properties = attrs,
            expectedAppId = transportContext.appId,
            localPeerId = transportContext.localPeerId,
            securityProfile = transportContext.securityProfile
        ) ?: run {
            IosLanDebug.log("browse", "emitPeer: filter — invalid/bounded TXT schema")
            withdraw()
            return
        }
        if (servicePid != record.peerId.value) {
            IosLanDebug.log(
                "browse",
                "emitPeer: filter — Bonjour service identity does not match TXT peer id"
            )
            withdraw()
            return
        }
        val peerId = record.peerId
        // Strict organization transport never dials an opaque Bonjour endpoint. Validate numeric hints
        // before publication; the transport STILL checks policy/interface and the actual connected socket.
        val numeric = record.numericEndpoint
        if (organizationPolicy != null && numeric != null && !organizationPolicy.allows(numeric.host)) {
            withdraw()
            return
        }
        val internalPeer = record.toInternalPeer(TransportHint(type = TransportKind.LAN,
            host = numeric?.host, port = numeric?.port))
        // AUDIT-2026-06 (#8): stamp the entry with the generation that
        // confirmed it. A live peer re-added by a replacement browser gets
        // re-stamped here and keeps being announced; a ghost keeps its old
        // generation and is pruned by the announce loop.
        val committed = cache.confirmAtomically(
            pid = peerId.value,
            entry = AnnounceEntry(internalPeer, lastConfirmedGeneration = generation),
            isCurrentGeneration = {
                // A generation can become stale between native callback entry
                // and parsing. Never let that queued result replace current
                // ownership.
                isCurrentGeneration(generation) && (ownerSnapshot == null ||
                    (!ownerSnapshot.pending &&
                        txtMonitor.isCurrentLocked(ownerSnapshot.owner, ownerSnapshot.revision)))
            },
            onConfirmed = {
                cache.setAdmittedTxtOwnerLocked(peerId.value, ownerSnapshot?.owner)
                checkNotNull(endpointRegistry.put(peerId, endpoint, browserGeneration = generation)) {
                    "endpoint registry must have the same peer budget as announce cache"
                }
                check(peerEventRelay.upsert(internalPeer)) {
                    "relay must have the same peer budget as announce cache"
                }
            }
        )
        if (!committed) return
        IosLanDebug.log(
            "browse",
            "emitPeer: ACCEPTED ${if (isUpdate) "Updated" else "Found"} " +
                "${record.deviceName} pid=${peerId.value.take(8)}"
        )
    }

    /**
     * Validation is an ownership transition, not just an insertion filter.
     * Fence and withdraw cache/endpoint/relay state in the same transaction as
     * admission. Never use untrusted TXT identity to remove a different peer.
     * Already leased endpoints/connections remain owned by their dial/session.
     */
    private fun withdrawInvalidResolution(servicePid: String?, generation: Int) = cache.withLock {
        if (!isCurrentGeneration(generation) || servicePid == null || !cache.containsLocked(servicePid)) {
            return@withLock
        }
        cache.emitLostByIdLocked(servicePid, removeCacheEntry = true)
    }
}
