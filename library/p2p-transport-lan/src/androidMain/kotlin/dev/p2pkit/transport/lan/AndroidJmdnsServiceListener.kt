package dev.p2pkit.transport.lan

import dev.p2pkit.transport.lan.internal.jmdns.JmDNS
import dev.p2pkit.transport.lan.internal.jmdns.ServiceEvent
import dev.p2pkit.transport.lan.internal.jmdns.ServiceListener
import dev.p2pkit.transport.lan.AndroidLanDiag as Log

/**
 * Builds a fresh [AndroidListenerLease] + [ServiceListener] pair for [handle].
 *
 * A new instance is constructed for every `addServiceListener` (initial, refresh, or
 * rebind) — JmDNS does not document whether listeners survive a remove + re-add cycle,
 * and reusing one risks subtle bugs. The listener captures the handle it is registered
 * on so a straggler event from an already-replaced handle re-queries via its own
 * (possibly closed) handle inside `runCatching` instead of poking the new one.
 *
 * Lock ordering: callbacks strictly acquire `lease.gate` -> `admittedServices.gate` ->
 * `peerEventRelay.lock`, and never call back into the coordinator or network watcher.
 */
internal fun buildAndroidJmdnsListenerLease(
    handle: JmDNS,
    registration: LanServiceRegistration,
    policy: OrganizationLan?,
    admittedServices: AndroidServiceAdmissions,
    peerEventRelay: ReliablePeerEventRelay,
    localLanInterfaceAddresses: () -> List<LanInterfaceAddress>,
): AndroidListenerLease {
    val lease = AndroidListenerLease(
        onStagingOverflow = {
            Log.d(
                ANDROID_JMDNS_LISTENER_TAG,
                "listener activation replay exceeded $MAX_TRACKED_LAN_PEERS instances; " +
                    "clearing prior discovery state before applying the bounded latest set"
            )
            admittedServices.drain()
            peerEventRelay.clear()
        }
    )

    /** Called only while [lease]'s publication gate is held. */
    fun withdrawInvalidResolution(instanceName: String, reason: String) {
        admittedServices.removeAndPublish(instanceName, lease) { peerId ->
            Log.d(
                ANDROID_JMDNS_LISTENER_TAG,
                "serviceResolved: instance=${sanitizeLanDiagnostic(instanceName)} became invalid " +
                    "($reason); withdrawing pid=${peerId.value.take(8)}"
            )
            peerEventRelay.remove(peerId)
        }
    }

    lease.listener = object : ServiceListener {
        override fun serviceAdded(event: ServiceEvent) {
            if (Log.enabled) {
                Log.d(
                    ANDROID_JMDNS_LISTENER_TAG,
                    "serviceAdded callback: instance=${sanitizeLanDiagnostic(event.name)} " +
                        "leaseActive=${lease.isActive()}"
                )
            }
            if (!lease.isActive()) return
            runCatching { handle.requestServiceInfoAsync(event.type, event.name, true, false) }
        }

        override fun serviceRemoved(event: ServiceEvent) {
            if (Log.enabled) {
                val eventInfo = runCatching { event.info }.getOrNull()
                val hasPeerId = runCatching {
                    validDiscoveryPeerIdOrNull(
                        eventInfo?.let { decodeLanTxtRecord(it.textBytes) }?.get(LanConstants.TXT_PEER_ID)
                    ) != null
                }.getOrDefault(false)
                Log.d(
                    ANDROID_JMDNS_LISTENER_TAG,
                    "serviceRemoved callback: instance=${sanitizeLanDiagnostic(event.name)} " +
                        "leaseActive=${lease.isActive()} hasInfo=${eventInfo != null} " +
                        "hasPeerId=$hasPeerId"
                )
            }
            lease.publishIfActive(event.name) {
                admittedServices.removeAndPublish(event.name, lease) { peerId ->
                    Log.d(
                        ANDROID_JMDNS_LISTENER_TAG,
                        "serviceRemoved: instance=${sanitizeLanDiagnostic(event.name)} " +
                            "pid=${peerId.value.take(8)} — withdrawing peer state"
                    )
                    peerEventRelay.remove(peerId)
                }
            }
        }

        override fun serviceResolved(event: ServiceEvent) {
            if (Log.enabled) {
                Log.d(
                    ANDROID_JMDNS_LISTENER_TAG,
                    "serviceResolved callback: instance=${sanitizeLanDiagnostic(event.name)} " +
                        "leaseActive=${lease.isActive()} hasInfo=${event.info != null}"
                )
            }
            lease.publishIfActive(event.name) {
                val info = event.info
                if (info == null) {
                    withdrawInvalidResolution(event.name, "missing service info")
                    return@publishIfActive
                }
                val record = validateJmdnsDiscoveryRecord(info, registration)
                if (record == null) {
                    withdrawInvalidResolution(event.name, "invalid TXT metadata")
                    return@publishIfActive
                }
                if (event.name != record.peerId.value || info.name != record.peerId.value) {
                    withdrawInvalidResolution(event.name, "service/TXT identity mismatch")
                    return@publishIfActive
                }
                val candidates = scopeAndroidWireLinkLocalCandidates(
                    info.inetAddresses.toList(),
                    runCatching { handle.boundNetworkInterface }.getOrNull()
                )
                val hosts = if (policy != null) {
                    candidates.mapNotNull { it.hostAddress }.filter(policy::allows)
                        .distinct().take(LanConstants.MAX_DIAL_CANDIDATES)
                } else selectRoutableHosts(candidates, localLanInterfaceAddresses())
                if (hosts.isEmpty()) {
                    // V0.4-IPV6: no routable address in this resolution. Typical
                    // cause is a peer whose only advertised IP on this cycle is
                    // an unscoped fe80:: link-local. A previously valid record
                    // must be withdrawn until JmDNS resolves a usable address.
                    withdrawInvalidResolution(event.name, "no routable host")
                    return@publishIfActive
                }
                val port = info.port
                if (port !in 1..65_535) {
                    withdrawInvalidResolution(event.name, "invalid port")
                    return@publishIfActive
                }
                val internalPeer = record.toInternalPeer(lanTransportHints(hosts, port))
                if (!admittedServices.admitAndPublish(event.name, record.peerId, lease) {
                        peerEventRelay.upsert(internalPeer)
                    }
                ) {
                    return@publishIfActive
                }
                Log.d(
                    ANDROID_JMDNS_LISTENER_TAG,
                    "serviceResolved: pid=${record.peerId.value.take(8)} " +
                        "candidates=[${candidates.joinToString(",") { it.hostAddress ?: it.toString() }}] " +
                        "ordered=${hosts.joinToString(",") { "$it:$port" }} — publishing peer state"
                )
            }
        }
    }
    return lease
}

private const val ANDROID_JMDNS_LISTENER_TAG = "P2pKitJmDNS"
