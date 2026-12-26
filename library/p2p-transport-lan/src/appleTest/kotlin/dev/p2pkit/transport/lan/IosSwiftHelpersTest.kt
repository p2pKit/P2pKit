package dev.p2pkit.transport.lan

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.FeatureState
import dev.p2pkit.core.NetworkPathStatus
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.P2pState
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.permission.P2pPermission
import dev.p2pkit.core.permission.P2pPermissionManager
import dev.p2pkit.core.provisioning.NetworkProvisioningManager
import dev.p2pkit.core.provisioning.UnsupportedNetworkProvisioningManager
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotSame

class IosSwiftHelpersTest {

    @Test
    fun peersSnapshotReturnsIsolatedCopyReflectingStateFlowUpdates() {
        val kit = FakeSwiftHelpersKit()
        val peerA = samplePeer("peer-a", "Alice")
        val peerB = samplePeer("peer-b", "Bob")

        assertEquals(emptyList(), kit.peersSnapshot())

        val sourceList = mutableListOf(peerA)
        kit.mutablePeers.value = sourceList
        val snapshot = kit.peersSnapshot()
        assertEquals(listOf(peerA), snapshot)
        assertNotSame<List<Peer>>(sourceList, snapshot)

        sourceList.add(peerB)
        assertEquals(listOf(peerA), snapshot)

        kit.mutablePeers.value = listOf(peerA, peerB)
        assertEquals(listOf(peerA, peerB), kit.peersSnapshot())
    }

    @Test
    fun sessionsSnapshotReturnsIsolatedCopyReflectingStateFlowUpdates() {
        val kit = FakeSwiftHelpersKit()
        val sessionA = FakeSwiftHelpersSession("s-1", samplePeer("peer-a", "Alice"))
        val sessionB = FakeSwiftHelpersSession("s-2", samplePeer("peer-b", "Bob"))

        assertEquals(emptyList(), kit.sessionsSnapshot())

        val sourceList = mutableListOf<P2pSession>(sessionA)
        kit.mutableSessions.value = sourceList
        val snapshot = kit.sessionsSnapshot()
        assertEquals(listOf<P2pSession>(sessionA), snapshot)
        assertNotSame<List<P2pSession>>(sourceList, snapshot)

        sourceList.add(sessionB)
        assertEquals(listOf<P2pSession>(sessionA), snapshot)

        kit.mutableSessions.value = listOf(sessionA, sessionB)
        assertEquals(listOf<P2pSession>(sessionA, sessionB), kit.sessionsSnapshot())
    }

    @Test
    fun pendingFileOffersSnapshotReturnsIsolatedCopyReflectingStateFlowUpdates() {
        val peer = samplePeer("peer-a", "Alice")
        val session = FakeSwiftHelpersSession("s-1", peer)
        val offerA = FakeSwiftFileOffer("offer-1", peer, "report.pdf", 1024L, "application/pdf")
        val offerB = FakeSwiftFileOffer("offer-2", peer, "photo.png", 2048L, "image/png")

        assertEquals(emptyList(), session.pendingFileOffersSnapshot())

        val sourceList = mutableListOf<P2pFileOffer>(offerA)
        session.mutablePendingFileOffers.value = sourceList
        val snapshot = session.pendingFileOffersSnapshot()
        assertEquals(listOf<P2pFileOffer>(offerA), snapshot)
        assertNotSame<List<P2pFileOffer>>(sourceList, snapshot)

        sourceList.add(offerB)
        assertEquals(listOf<P2pFileOffer>(offerA), snapshot)

        session.mutablePendingFileOffers.value = listOf(offerA, offerB)
        assertEquals(listOf<P2pFileOffer>(offerA, offerB), session.pendingFileOffersSnapshot())
    }

    @Test
    fun kitStateNameCoversAllP2pStateVariantsWithoutLeakingErrorPayload() {
        val kit = FakeSwiftHelpersKit()
        val secretDetail = "internal-bind-secret-detail"
        val cases = listOf(
            P2pState.Idle to "Idle",
            P2pState.Starting to "Starting",
            P2pState.Running to "Running",
            P2pState.Stopping to "Stopping",
            P2pState.Stopped to "Stopped",
            P2pState.Failed(P2pError.ConnectionFailed(secretDetail)) to "Failed"
        )
        for ((state, expected) in cases) {
            kit.mutableState.value = state
            val actual = kit.stateName()
            assertEquals(expected, actual)
            assertFalse(secretDetail in actual)
        }
    }

    @Test
    fun advertisingAndDiscoveryStateNamesCoverAllFeatureStateVariants() {
        val kit = FakeSwiftHelpersKit()
        val secretDetail = "sensitive-feature-reason"
        val cases = listOf(
            FeatureState.Idle to "Idle",
            FeatureState.Starting to "Starting",
            FeatureState.Active to "Active",
            FeatureState.Stopping to "Stopping",
            FeatureState.PermissionRequired(listOf(P2pPermission.LocalNetwork)) to "PermissionRequired",
            FeatureState.Unsupported(secretDetail) to "Unsupported",
            FeatureState.Failed(P2pError.TransportStartFailed(TransportKind.LAN, secretDetail)) to "Failed"
        )
        for ((state, expected) in cases) {
            kit.mutableAdvertisingState.value = state
            val advertisingName = kit.advertisingStateName()
            assertEquals(expected, advertisingName)
            assertFalse(secretDetail in advertisingName)

            kit.mutableDiscoveryState.value = state
            val discoveryName = kit.discoveryStateName()
            assertEquals(expected, discoveryName)
            assertFalse(secretDetail in discoveryName)
        }
    }

    @Test
    fun networkPathStatusNameCoversAllVariants() {
        val kit = FakeSwiftHelpersKit()
        val cases = listOf(
            NetworkPathStatus.Unknown to "Unknown",
            NetworkPathStatus.Satisfied to "Satisfied",
            NetworkPathStatus.Unsatisfied to "Unsatisfied"
        )
        for ((status, expected) in cases) {
            kit.mutableNetworkPathStatus.value = status
            assertEquals(expected, kit.networkPathStatusName())
        }
    }

    @Test
    fun sessionStateNameCoversAllConnectionStateVariants() {
        val session = FakeSwiftHelpersSession("s-1", samplePeer("peer-a", "Alice"))
        for (connectionState in ConnectionState.entries) {
            session.mutableState.value = connectionState
            assertEquals(connectionState.name, session.stateName())
        }
    }

    private fun samplePeer(id: String, name: String): Peer = Peer(
        id = PeerId(id),
        name = name,
        platform = Platform.IOS,
        supportedTransports = setOf(TransportKind.LAN)
    )
}

private class FakeSwiftHelpersKit : P2pKit {
    val mutableState = MutableStateFlow<P2pState>(P2pState.Idle)
    val mutableAdvertisingState = MutableStateFlow<FeatureState>(FeatureState.Idle)
    val mutableDiscoveryState = MutableStateFlow<FeatureState>(FeatureState.Idle)
    val mutablePeers = MutableStateFlow<List<Peer>>(emptyList())
    val mutableSessions = MutableStateFlow<List<P2pSession>>(emptyList())
    val mutableNetworkPathStatus = MutableStateFlow<NetworkPathStatus>(NetworkPathStatus.Unknown)
    private val mutableIncomingSessions = MutableSharedFlow<P2pSession>()

    override val appId: AppId = AppId("dev.p2pkit.test.swift-helpers")
    override val localDeviceName: String = "Test iOS"
    override val localPeerId: PeerId = PeerId("local-ios-peer")
    override val localFingerprint: PeerFingerprint? = null
    override val localPairingQr: String? = null
    override fun parsePeerPairingQr(value: String): PeerFingerprint? = null
    override val state: StateFlow<P2pState> = mutableState.asStateFlow()
    override val advertisingState: StateFlow<FeatureState> = mutableAdvertisingState.asStateFlow()
    override val discoveryState: StateFlow<FeatureState> = mutableDiscoveryState.asStateFlow()
    override val peers: StateFlow<List<Peer>> = mutablePeers.asStateFlow()
    override val incomingSessions: SharedFlow<P2pSession> = mutableIncomingSessions.asSharedFlow()
    override val sessions: StateFlow<List<P2pSession>> = mutableSessions.asStateFlow()
    override val permissions: P2pPermissionManager = object : P2pPermissionManager {
        override suspend fun requiredPermissions(): List<P2pPermission> = emptyList()
        override suspend fun missingPermissions(): List<P2pPermission> = emptyList()
        override suspend fun hasRequiredPermissions(): Boolean = true
    }
    override val networkProvisioning: NetworkProvisioningManager = UnsupportedNetworkProvisioningManager()
    override val networkPathStatus: StateFlow<NetworkPathStatus> = mutableNetworkPathStatus.asStateFlow()

    override suspend fun start() = Unit
    override suspend fun startAdvertising() = Unit
    override suspend fun stopAdvertising() = Unit
    override suspend fun startDiscovery() = Unit
    override suspend fun stopDiscovery() = Unit
    override suspend fun connect(peer: Peer): P2pSession = error("unused in unit test")
    override suspend fun connect(peer: Peer, expectedFingerprint: PeerFingerprint): P2pSession =
        error("unused in unit test")
    override fun lastSeen(peerId: PeerId): Long? = null
    override fun notifyAppBackgrounded() = Unit
    override fun notifyAppForegrounded() = Unit
    override suspend fun stop() = Unit
}

private class FakeSwiftHelpersSession(
    override val id: String,
    override val peer: Peer
) : P2pSession {
    val mutableState = MutableStateFlow(ConnectionState.Connected)
    val mutablePendingFileOffers = MutableStateFlow<List<P2pFileOffer>>(emptyList())
    private val mutableIncoming = MutableSharedFlow<P2pMessage>()
    private val mutableIncomingFiles = MutableSharedFlow<P2pFileOffer>()

    override val state: StateFlow<ConnectionState> = mutableState.asStateFlow()
    override val incoming: SharedFlow<P2pMessage> = mutableIncoming.asSharedFlow()
    override val pendingFileOffers: StateFlow<List<P2pFileOffer>> = mutablePendingFileOffers.asStateFlow()

    @Deprecated("Observe pendingFileOffers")
    override val incomingFiles: SharedFlow<P2pFileOffer> = mutableIncomingFiles.asSharedFlow()

    override suspend fun send(message: P2pMessage) = Unit

    @Deprecated("Legacy protocol-v1 transfer only; use sendFile(name, mimeType, PreparedFileSource)")
    override suspend fun sendFile(
        name: String,
        sizeBytes: Long,
        mimeType: String?,
        source: RawSource
    ): P2pFileTransfer = error("unused in unit test")

    override suspend fun close() {
        mutableState.value = ConnectionState.Closed
    }
}

private class FakeSwiftFileOffer(
    override val id: String,
    override val peer: Peer,
    override val name: String,
    override val sizeBytes: Long,
    override val mimeType: String?
) : P2pFileOffer {
    @Deprecated("Legacy flush-only transfer; use accept(FileTransferDestination)")
    override suspend fun accept(sink: RawSink): P2pFileTransfer = error("unused in unit test")

    override suspend fun reject(reason: String?) = Unit
}
