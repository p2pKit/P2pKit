package dev.p2pkit.rpc.internal

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.NetworkPathStatus
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.P2pState
import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.core.Platform
import dev.p2pkit.core.SessionConnectionInfo
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.permission.P2pPermission
import dev.p2pkit.core.permission.P2pPermissionManager
import dev.p2pkit.core.provisioning.NetworkProvisioningManager
import dev.p2pkit.core.provisioning.UnsupportedNetworkProvisioningManager
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import dev.p2pkit.rpc.RpcClient
import dev.p2pkit.rpc.RpcConnectionState
import dev.p2pkit.rpc.RpcEndpoint
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import dev.p2pkit.rpc.RpcPlatform
import dev.p2pkit.rpc.RpcSelectedHost
import dev.p2pkit.transport.lan.OrganizationLan
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.RawSource
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class)
class RpcClientAttachOrderTest {
    private val appId = AppId("rpc.attach.order.test")
    private val lan = OrganizationLan(listOf("10.0.0.0/24"), "en0", "10.0.0.1")
    private val hostPin = testFingerprint(1)
    private val selectedHost = RpcSelectedHost(hostPin, RpcEndpoint("10.0.0.2", 4321))

    private class FakeAttachSession(
        override val id: String,
        fingerprint: PeerFingerprint,
        initialState: ConnectionState,
        replayIncoming: Int = 0,
        private val replyReadyOnHello: Boolean = false,
    ) : P2pSession {
        override val peer = Peer(PeerId("peer-$id"), "host", Platform.UNKNOWN, setOf(TransportKind.LAN))
        override val peerIdentity = PeerIdentity(peer.id, fingerprint)
        override val admission = PeerAdmission.Trusted
        override val state = MutableStateFlow(initialState)
        override val connectionInfo = MutableStateFlow(SessionConnectionInfo(1))
        override val incoming = MutableSharedFlow<P2pMessage>(replay = replayIncoming, extraBufferCapacity = 4)

        @Deprecated("Observe pendingFileOffers")
        override val incomingFiles = MutableSharedFlow<P2pFileOffer>()
        var closeCalls = 0

        override suspend fun sendAtGeneration(message: P2pMessage, generation: Long) {
            if (generation != connectionInfo.value.generation) throw P2pError.ConnectionFailed("Stale generation")
            send(message)
        }

        override suspend fun send(message: P2pMessage) {
            if (!replyReadyOnHello) return
            val budget = PayloadBudget(1_048_576)
            val decoded = RpcWire.decode((message as P2pMessage.Binary).bytes, budget)
            try {
                if (decoded.kind == WireKind.Hello) {
                    val ready = WireMessage(WireKind.Ready, decoded.id, TEST_INCARNATION, code = 1)
                    incoming.emit(P2pMessage.Binary(RpcWire.encode(ready)))
                }
            } finally {
                decoded.release()
            }
        }

        @Deprecated("RPC must not invoke file-transfer paths")
        override suspend fun sendFile(
            name: String,
            sizeBytes: Long,
            mimeType: String?,
            source: RawSource,
        ): P2pFileTransfer = error("File-transfer bypass")

        override suspend fun close() {
            closeCalls++
            if (state.value != ConnectionState.Failed) state.value = ConnectionState.Closed
        }
    }

    private class FakeAttachKit(
        override val appId: AppId,
        private val sessionProvider: () -> P2pSession,
    ) : P2pKit {
        private val localPin = testFingerprint(0)
        override val localDeviceName: String = "rpc-attach-client"
        override val localPeerId: PeerId = PeerId("p2id2-attach-client")
        override val localFingerprint: PeerFingerprint = localPin
        override val localPairingQr: String = "p2pkit:v2:p2a1-" + "a".repeat(52) + ":" + localPin.value
        override fun parsePeerPairingQr(value: String): PeerFingerprint? = null

        private val _state = MutableStateFlow<P2pState>(P2pState.Running)
        override val state = _state.asStateFlow()
        override val peers = MutableStateFlow<List<Peer>>(emptyList()).asStateFlow()
        override val incomingSessions = MutableSharedFlow<P2pSession>()
        override val sessions = MutableStateFlow<List<P2pSession>>(emptyList()).asStateFlow()
        override val networkPathStatus = MutableStateFlow<NetworkPathStatus>(NetworkPathStatus.Unknown).asStateFlow()
        override val permissions: P2pPermissionManager = object : P2pPermissionManager {
            override suspend fun requiredPermissions(): List<P2pPermission> = emptyList()
            override suspend fun missingPermissions(): List<P2pPermission> = emptyList()
            override suspend fun hasRequiredPermissions(): Boolean = true
        }
        override val networkProvisioning: NetworkProvisioningManager =
            object : NetworkProvisioningManager by UnsupportedNetworkProvisioningManager() {
                @OptIn(ExperimentalP2pApi::class)
                override suspend fun createManualPeer(
                    host: String,
                    port: Int,
                    expectedFingerprint: PeerFingerprint,
                ): Peer = Peer(PeerId("manual-host"), "host", Platform.UNKNOWN, setOf(TransportKind.LAN))
            }

        override suspend fun start() = Unit
        override suspend fun startAdvertising() = Unit
        override suspend fun stopAdvertising() = Unit
        override suspend fun startDiscovery() = Unit
        override suspend fun stopDiscovery() = Unit
        override suspend fun connect(peer: Peer): P2pSession = sessionProvider()
        override suspend fun connect(peer: Peer, expectedFingerprint: PeerFingerprint): P2pSession = sessionProvider()
        override fun lastSeen(peerId: PeerId): Long? = null
        override fun notifyAppBackgrounded() = Unit
        override fun notifyAppForegrounded() = Unit
        override suspend fun stop() {
            _state.value = P2pState.Stopped
        }
    }

    @Test
    fun immediateLinkCloseDuringStartDoesNotLeaveStaleAttachmentOrStrandedMonitor() = runTest {
        for (terminal in listOf(ConnectionState.Closed, ConnectionState.Failed)) {
            val deadSession = FakeAttachSession("dead-$terminal", hostPin, initialState = terminal)
            val healthySession = FakeAttachSession(
                "healthy-$terminal", hostPin, initialState = ConnectionState.Connected, replyReadyOnHello = true,
            )
            var currentSession: P2pSession = deadSession
            val trustStore = LocalTestTrustStore().apply { pins = setOf(hostPin) }
            val kit = FakeAttachKit(appId) { currentSession }
            val client = RpcClient.create(RpcPlatform { kit }, backgroundScope) {
                appId = this@RpcClientAttachOrderTest.appId
                lan = this@RpcClientAttachOrderTest.lan
                this.trustStore = trustStore
            }
            try {
                val failure = assertFailsWith<RpcFailure> { client.connect(selectedHost) }
                assertEquals(RpcFailureKind.NotConnected, failure.kind)
                assertEquals(RpcFailurePhase.Negotiation, failure.phase)
                runCurrent()

                // Because engine.attach(link) ran before link.start(), the immediate close callback
                // detached the dead link and cancelled its observe() monitor instead of stranding it.
                assertEquals(0, deadSession.state.subscriptionCount.value)
                assertEquals(0, deadSession.connectionInfo.subscriptionCount.value)
                assertEquals(0, deadSession.incoming.subscriptionCount.value)
                val expectedState = if (terminal == ConnectionState.Failed) {
                    RpcConnectionState.Failed
                } else {
                    RpcConnectionState.Disconnected
                }
                assertEquals(expectedState, client.state.value)

                // A subsequent connect to a healthy session succeeds cleanly.
                currentSession = healthySession
                client.connect(selectedHost)
                assertEquals(RpcConnectionState.Ready, client.state.value)
            } finally {
                client.close()
            }
        }
    }

    @Test
    fun earlyInboundFrameDeliveredDuringLinkStartIsNotDropped() = runTest {
        val earlySession = FakeAttachSession(
            id = "early-frame",
            fingerprint = hostPin,
            initialState = ConnectionState.Connected,
            replayIncoming = 1,
        )
        // Pre-populate an inbound frame so SessionRpcLink.start()'s UNDISPATCHED collector delivers it immediately.
        val unexpected = WireMessage(WireKind.Invoke, TEST_REQUEST, TEST_INCARNATION, "unexpected", 1)
        assertTrue(earlySession.incoming.tryEmit(P2pMessage.Binary(RpcWire.encode(unexpected))))

        val trustStore = LocalTestTrustStore().apply { pins = setOf(hostPin) }
        val kit = FakeAttachKit(appId) { earlySession }
        val client = RpcClient.create(RpcPlatform { kit }, backgroundScope) {
            appId = this@RpcClientAttachOrderTest.appId
            lan = this@RpcClientAttachOrderTest.lan
            this.trustStore = trustStore
        }
        try {
            val failure = assertFailsWith<RpcFailure> { client.connect(selectedHost) }
            assertEquals(RpcFailurePhase.Negotiation, failure.phase)
            assertTrue(
                failure.kind == RpcFailureKind.Protocol || failure.kind == RpcFailureKind.NotConnected,
                "expected Protocol or NotConnected failure, got ${failure.kind}",
            )
            runCurrent()

            // Before the attach-order fix, engine.onMessage dropped this frame silently (protocolFailures == 0).
            assertEquals(1L, client.diagnostics.value.protocolFailures)
            assertTrue(earlySession.closeCalls >= 1)
            assertEquals(RpcConnectionState.Failed, client.state.value)
            assertEquals(0, earlySession.state.subscriptionCount.value)
            assertEquals(0, earlySession.connectionInfo.subscriptionCount.value)
            assertEquals(0, earlySession.incoming.subscriptionCount.value)
        } finally {
            client.close()
        }
    }
}
