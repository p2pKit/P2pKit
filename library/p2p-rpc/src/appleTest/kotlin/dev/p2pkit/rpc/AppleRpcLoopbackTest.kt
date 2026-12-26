@file:OptIn(
    ExperimentalForeignApi::class,
    ExperimentalP2pApi::class,
    ExperimentalAtomicApi::class,
)

package dev.p2pkit.rpc

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.FeatureState
import dev.p2pkit.core.NetworkPathStatus
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.P2pState
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.core.PeerPairingQr
import dev.p2pkit.core.Platform
import dev.p2pkit.core.SessionConnectionInfo
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.permission.P2pPermission
import dev.p2pkit.core.permission.P2pPermissionManager
import dev.p2pkit.core.provisioning.ManualConnectionInfo
import dev.p2pkit.core.provisioning.NetworkProvisioningManager
import dev.p2pkit.core.provisioning.UnsupportedNetworkProvisioningManager
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.HasLocalTcpEndpoint
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.RawConnection
import dev.p2pkit.core.transport.TransportHint
import dev.p2pkit.transport.lan.LanRole
import dev.p2pkit.transport.lan.OrganizationLan
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.set
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.RawSource
import kotlinx.serialization.builtins.serializer
import platform.posix.AF_INET
import platform.posix.EINTR
import platform.posix.POLLIN
import platform.posix.POLLNVAL
import platform.posix.SHUT_RDWR
import platform.posix.SOCK_STREAM
import platform.posix.SOL_SOCKET
import platform.posix.SO_NOSIGPIPE
import platform.posix.SO_REUSEADDR
import platform.posix.accept
import platform.posix.bind
import platform.posix.close
import platform.posix.connect
import platform.posix.errno
import platform.posix.getsockname
import platform.posix.listen
import platform.posix.memset
import platform.posix.poll
import platform.posix.pollfd
import platform.posix.read
import platform.posix.setsockopt
import platform.posix.shutdown
import platform.posix.sockaddr_in
import platform.posix.socklen_tVar
import platform.posix.socket
import platform.posix.write
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * End-to-end Apple loopback regression suite exercising real [RpcHost], [RpcClient],
 * `SessionRpcLink`, [RpcTrust], and `RpcNotifications` over real Darwin POSIX
 * `127.0.0.1:0` TCP loopback sockets.
 *
 * Unsigned Kotlin/Native iOS simulator test binaries cannot access Keychain items
 * (`errSecMissingEntitlement` / `-34018`), so this test provides a test [P2pKit]
 * delegate via [RpcPlatform] backed by real POSIX loopback TCP sockets and the
 * real [P2pSessionProfile] admission controller.
 */
class AppleRpcLoopbackTest {

    private val app = AppId("rpc.apple.loopback.test")
    private val lan = OrganizationLan(listOf("10.0.0.0/24"), "appleloop", TEST_ADDRESS)
    private val echoProcedure = RpcProcedure(
        name = "apple.echo",
        version = 1,
        request = String.serializer(),
        response = String.serializer(),
        applicationError = String.serializer(),
    )
    private val updateNotification = RpcNotification(
        name = "apple.status.update",
        version = 1,
        payload = String.serializer(),
    )

    @Test
    fun endToEndRpcOverDarwinLoopbackTcpCoversCallsErrorsNotificationsTrustAndClose() = runBlocking<Unit> {
        val hostPeer = DarwinLoopbackPeer(index = 0, role = LanRole.Host)
        val trustedPeer = DarwinLoopbackPeer(index = 1, role = LanRole.DialOnly)
        val untrustedPeer = DarwinLoopbackPeer(index = 2, role = LanRole.DialOnly)
        val hostStore = InMemoryTrustStore(app, RpcTrustPurpose.HostClients, setOf(trustedPeer.fingerprint))
        val holdEntered = CompletableDeferred<Unit>()
        val holdCancelled = CompletableDeferred<Unit>()

        val host = RpcHost.create(hostPeer.platform, this) {
            appId = app
            lan = this@AppleRpcLoopbackTest.lan
            trustStore = hostStore
            advertise = false
            notification(updateNotification)
            register(
                procedure = echoProcedure,
                authorize = { identity -> identity.fingerprint == trustedPeer.fingerprint },
            ) { _, request ->
                when (request) {
                    "domain-error" -> RpcReply.ApplicationError("invalid-input")
                    "hold" -> {
                        holdEntered.complete(Unit)
                        try {
                            awaitCancellation()
                        } finally {
                            holdCancelled.complete(Unit)
                        }
                    }
                    else -> RpcReply.Success("echo:$request")
                }
            }
        }

        val trustedClient = RpcClient.create(trustedPeer.platform, this) {
            appId = app
            lan = this@AppleRpcLoopbackTest.lan
            transportReconnect = false
            trustStore = InMemoryTrustStore(app, RpcTrustPurpose.SelectedHosts, setOf(host.fingerprint))
            notification(updateNotification)
        }

        val untrustedClient = RpcClient.create(untrustedPeer.platform, this) {
            appId = app
            lan = this@AppleRpcLoopbackTest.lan
            transportReconnect = false
            trustStore = InMemoryTrustStore(app, RpcTrustPurpose.SelectedHosts, setOf(host.fingerprint))
        }

        try {
            withTimeout(20_000) {
                host.start()
                assertEquals(RpcHostState.Running, host.state.value)
                val endpoint = host.endpoint()
                assertTrue(endpoint.port in 1..65_535)
                val target = RpcSelectedHost(host.fingerprint, endpoint)

                // 1. Echo call over real Darwin 127.0.0.1 TCP loopback.
                trustedClient.connect(target)
                assertEquals(RpcConnectionState.Ready, trustedClient.state.value)
                val echoDetails = trustedClient.callWithDetails(echoProcedure, "darwin-hello")
                assertEquals(RpcReply.Success("echo:darwin-hello"), echoDetails.reply)

                // 2. Typed domain error is returned as RpcReply.ApplicationError, not RpcFailure.
                val domainError = trustedClient.call(echoProcedure, "domain-error")
                assertEquals(RpcReply.ApplicationError("invalid-input"), domainError)

                // 3. Server-push notification over the active loopback session.
                val subscribed = CompletableDeferred<Unit>()
                val pushed = async {
                    trustedClient.notifications(updateNotification)
                        .onSubscription { subscribed.complete(Unit) }
                        .first()
                }
                subscribed.await()
                val notifyResult = host.tryNotify(
                    trustedClient.fingerprint,
                    updateNotification,
                    "darwin-push-1",
                )
                assertEquals(RpcNotifyResult.Enqueued, notifyResult)
                assertEquals("darwin-push-1", pushed.await())

                // 4. Untrusted client is rejected over real TCP by the host admission controller.
                val untrustedFailure = assertFailsWith<RpcFailure> {
                    untrustedClient.connect(target)
                }
                assertEquals(RpcFailureKind.Unauthorized, untrustedFailure.kind)
                assertEquals(1, untrustedPeer.dials.load())

                // 5. Trust revocation terminates the active session and cancels in-flight work.
                val inFlight = async {
                    assertFailsWith<RpcFailure> { trustedClient.call(echoProcedure, "hold") }
                }
                holdEntered.await()
                host.trust.revoke(trustedClient.fingerprint)
                holdCancelled.await()
                inFlight.await()

                assertFalse(host.trust.isTrusted(trustedClient.fingerprint))
                assertEquals(
                    RpcNotifyResult.NotAuthorized,
                    host.tryNotify(trustedClient.fingerprint, updateNotification, "after-revoke"),
                )
                assertFailsWith<RpcFailure> { trustedClient.call(echoProcedure, "after-revoke") }
                val reconnectFailure = assertFailsWith<RpcFailure> { trustedClient.connect(target) }
                assertEquals(RpcFailureKind.Unauthorized, reconnectFailure.kind)
            }
        } finally {
            // 6. Clean close of all clients and the host.
            try {
                trustedClient.close()
            } finally {
                try {
                    untrustedClient.close()
                } finally {
                    host.close()
                }
            }
        }

        assertEquals(RpcConnectionState.Closed, trustedClient.state.value)
        assertEquals(RpcConnectionState.Closed, untrustedClient.state.value)
        assertEquals(RpcHostState.Closed, host.state.value)
    }

    private class InMemoryTrustStore(
        private val expectedApp: AppId,
        private val expectedPurpose: RpcTrustPurpose,
        initial: Set<PeerFingerprint>,
    ) : RpcTrustStore {
        private val pins = MutableStateFlow(initial.toSet())

        override suspend fun load(appId: AppId, purpose: RpcTrustPurpose): Set<PeerFingerprint> {
            assertEquals(expectedApp, appId)
            assertEquals(expectedPurpose, purpose)
            return pins.value
        }

        override suspend fun replace(
            appId: AppId,
            purpose: RpcTrustPurpose,
            fingerprints: Set<PeerFingerprint>,
        ) {
            assertEquals(expectedApp, appId)
            assertEquals(expectedPurpose, purpose)
            pins.value = fingerprints.toSet()
        }
    }

    private class DarwinLoopbackPeer(index: Int, private val role: LanRole) {
        val peerId: PeerId = PeerId("apple-loopback-peer-$index")
        val fingerprint: PeerFingerprint = canonicalTestFingerprint(index)
        val dials: AtomicInt = AtomicInt(0)
        private val transport = DarwinLoopbackTransport(role, dials)

        val platform: RpcPlatform = RpcPlatform { settings ->
            check(settings.role == role)
            DarwinLoopbackP2pKit(
                settings = settings,
                localPeerId = peerId,
                localFingerprint = fingerprint,
                transport = transport,
            )
        }
    }

    private class DarwinLoopbackP2pKit(
        private val settings: RpcKitSettings,
        override val localPeerId: PeerId,
        override val localFingerprint: PeerFingerprint,
        private val transport: DarwinLoopbackTransport,
    ) : P2pKit {
        private val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
        private val lifecycleLock = Mutex()
        private val sessionsLock = Mutex()
        private val sessionCounter = AtomicInt(0)
        private val manualPeers = mutableMapOf<PeerId, ManualPeerTarget>()
        private val activeSessions = mutableListOf<DarwinLoopbackSession>()

        override val appId: AppId = settings.appId
        override val localDeviceName: String =
            settings.deviceName ?: if (settings.role == LanRole.Host) "Apple Host" else "Apple Client"
        override val localPairingQr: String =
            PeerPairingQr(CANONICAL_APP_BINDING, localFingerprint).encode()

        private val _state = MutableStateFlow<P2pState>(P2pState.Idle)
        override val state: StateFlow<P2pState> = _state.asStateFlow()
        override val advertisingState: StateFlow<FeatureState> =
            MutableStateFlow<FeatureState>(FeatureState.Idle).asStateFlow()
        override val discoveryState: StateFlow<FeatureState> =
            MutableStateFlow<FeatureState>(FeatureState.Idle).asStateFlow()
        override val peers: StateFlow<List<Peer>> = MutableStateFlow<List<Peer>>(emptyList()).asStateFlow()
        private val _incomingSessions = MutableSharedFlow<P2pSession>(replay = 0, extraBufferCapacity = 32)
        override val incomingSessions: SharedFlow<P2pSession> = _incomingSessions.asSharedFlow()
        private val _sessions = MutableStateFlow<List<P2pSession>>(emptyList())
        override val sessions: StateFlow<List<P2pSession>> = _sessions.asStateFlow()
        override val networkPathStatus: StateFlow<NetworkPathStatus> =
            MutableStateFlow<NetworkPathStatus>(NetworkPathStatus.Satisfied).asStateFlow()

        override val permissions: P2pPermissionManager = object : P2pPermissionManager {
            override suspend fun requiredPermissions(): List<P2pPermission> = emptyList()
            override suspend fun missingPermissions(): List<P2pPermission> = emptyList()
            override suspend fun hasRequiredPermissions(): Boolean = true
        }

        private val unsupportedProvisioning = UnsupportedNetworkProvisioningManager()
        override val networkProvisioning: NetworkProvisioningManager =
            object : NetworkProvisioningManager by unsupportedProvisioning {
                override suspend fun getManualConnectionInfo(): ManualConnectionInfo? {
                    val port = transport.tcpPort.value ?: return null
                    return ManualConnectionInfo(
                        hostAddresses = listOf(TEST_ADDRESS),
                        port = port,
                        appId = appId,
                        peerId = localPeerId,
                        deviceName = localDeviceName,
                        fingerprint = localFingerprint,
                        pairingQr = localPairingQr,
                    )
                }

                override suspend fun createManualPeer(
                    host: String,
                    port: Int,
                    expectedFingerprint: PeerFingerprint,
                ): Peer {
                    val id = PeerId("manual-${sessionCounter.fetchAndAdd(1)}-$port")
                    val peer = Peer(id, "Manual Peer", Platform.IOS, setOf(TransportKind.LAN))
                    sessionsLock.withLock {
                        manualPeers[id] = ManualPeerTarget(peer, host, port, expectedFingerprint)
                    }
                    return peer
                }
            }

        override fun parsePeerPairingQr(value: String): PeerFingerprint? {
            val parsed = PeerPairingQr.parseOrNull(value) ?: return null
            return parsed.fingerprint.takeIf { parsed.appBinding == CANONICAL_APP_BINDING }
        }

        override suspend fun start() = lifecycleLock.withLock {
            if (_state.value == P2pState.Stopped) {
                throw IllegalStateException("Kit has already been stopped")
            }
            if (_state.value == P2pState.Running) return@withLock
            _state.value = P2pState.Starting
            transport.start().getOrThrow()
            if (settings.role == LanRole.Host) {
                scope.launch { acceptIncomingLoop() }
            }
            _state.value = P2pState.Running
        }

        override suspend fun startAdvertising() = Unit
        override suspend fun stopAdvertising() = Unit
        override suspend fun startDiscovery() = Unit
        override suspend fun stopDiscovery() = Unit

        override suspend fun connect(peer: Peer): P2pSession {
            val target = sessionsLock.withLock { manualPeers[peer.id] }
                ?: throw P2pError.NoTransportAvailable(peer)
            return connect(peer, target.expectedFingerprint)
        }

        override suspend fun connect(peer: Peer, expectedFingerprint: PeerFingerprint): P2pSession {
            if (_state.value == P2pState.Stopped) {
                throw IllegalStateException("Kit has already been stopped")
            }
            if (_state.value != P2pState.Running) start()
            val target = sessionsLock.withLock { manualPeers[peer.id] }
                ?: throw P2pError.NoTransportAvailable(peer)
            val internalPeer = InternalPeer(
                publicPeer = target.peer,
                transportHints = listOf(TransportHint(TransportKind.LAN, target.host, target.port)),
            )
            val connection = transport.connect(internalPeer)
            val reader = FramedTcpReader(connection, scope)
            try {
                writeFramed(connection, encodeIdentity(localPeerId, localFingerprint))
                val remoteFrame = reader.nextFrame()
                    ?: throw P2pError.ConnectionFailed("Peer closed before identity exchange")
                val remoteIdentity = decodeIdentity(remoteFrame)
                if (remoteIdentity.fingerprint != expectedFingerprint) {
                    throw P2pError.AuthenticatedIdentityMismatch("Remote fingerprint mismatch")
                }
                val localDecision = settings.profile.admission.admission(remoteIdentity)
                if (localDecision == PeerAdmission.Rejected) {
                    throw P2pError.AuthorizationRejected("Local policy rejected peer")
                }
                val decisionFrame = reader.nextFrame()
                    ?: throw P2pError.AuthorizationRejected("Host closed during admission")
                val remoteAdmission = decodeAdmission(decisionFrame)
                if (remoteAdmission == PeerAdmission.Rejected) {
                    throw P2pError.AuthorizationRejected("Host rejected peer admission")
                }
                val remotePeer = Peer(
                    id = remoteIdentity.peerId,
                    name = "Loopback Host",
                    platform = Platform.IOS,
                    supportedTransports = setOf(TransportKind.LAN),
                )
                val session = DarwinLoopbackSession(
                    id = "client-session-${sessionCounter.fetchAndAdd(1)}",
                    peer = remotePeer,
                    peerIdentity = remoteIdentity,
                    admission = remoteAdmission,
                    connection = connection,
                    reader = reader,
                    parentScope = scope,
                    onClosed = ::removeSession,
                )
                addSession(session)
                session.startPumping()
                return session
            } catch (failure: Throwable) {
                reader.close()
                runCatching { connection.close() }
                throw failure
            }
        }

        override fun lastSeen(peerId: PeerId): Long? = null
        override fun notifyAppBackgrounded() = Unit
        override fun notifyAppForegrounded() = Unit

        override suspend fun stop() {
            lifecycleLock.withLock {
                if (_state.value == P2pState.Stopped) return@withLock
                _state.value = P2pState.Stopping
            }
            val toClose = sessionsLock.withLock { activeSessions.toList() }
            for (session in toClose) {
                runCatching { session.close() }
            }
            runCatching { transport.close() }
            scope.cancel()
            _sessions.value = emptyList()
            _state.value = P2pState.Stopped
        }

        private suspend fun acceptIncomingLoop() {
            try {
                transport.incomingConnections().collect { connection ->
                    scope.launch { handleIncoming(connection) }
                }
            } catch (_: CancellationException) {
                // Normal host shutdown.
            }
        }

        private suspend fun handleIncoming(connection: RawConnection) {
            val reader = FramedTcpReader(connection, scope)
            try {
                val remoteFrame = reader.nextFrame() ?: run {
                    reader.close()
                    connection.close()
                    return
                }
                val remoteIdentity = decodeIdentity(remoteFrame)
                writeFramed(connection, encodeIdentity(localPeerId, localFingerprint))
                val admission = settings.profile.admission.admission(remoteIdentity)
                writeFramed(connection, encodeAdmission(admission))
                if (admission == PeerAdmission.Rejected) {
                    reader.close()
                    connection.close()
                    return
                }
                val remotePeer = Peer(
                    id = remoteIdentity.peerId,
                    name = "Loopback Client",
                    platform = Platform.IOS,
                    supportedTransports = setOf(TransportKind.LAN),
                )
                val session = DarwinLoopbackSession(
                    id = "host-session-${sessionCounter.fetchAndAdd(1)}",
                    peer = remotePeer,
                    peerIdentity = remoteIdentity,
                    admission = admission,
                    connection = connection,
                    reader = reader,
                    parentScope = scope,
                    onClosed = ::removeSession,
                )
                addSession(session)
                session.startPumping()
                _incomingSessions.emit(session)
            } catch (_: Throwable) {
                reader.close()
                runCatching { connection.close() }
            }
        }

        private suspend fun addSession(session: DarwinLoopbackSession) {
            sessionsLock.withLock {
                activeSessions += session
                _sessions.value = activeSessions.toList()
            }
        }

        private suspend fun removeSession(session: DarwinLoopbackSession) {
            sessionsLock.withLock {
                activeSessions.remove(session)
                _sessions.value = activeSessions.toList()
            }
        }
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    private class DarwinLoopbackSession(
        override val id: String,
        override val peer: Peer,
        override val peerIdentity: PeerIdentity,
        override val admission: PeerAdmission,
        private val connection: RawConnection,
        private val reader: FramedTcpReader,
        parentScope: CoroutineScope,
        private val onClosed: suspend (DarwinLoopbackSession) -> Unit,
    ) : P2pSession {
        private val sessionScope = CoroutineScope(
            parentScope.coroutineContext + SupervisorJob(parentScope.coroutineContext[Job])
        )
        private val closeLock = Mutex()
        private val writeLock = Mutex()
        private val _state = MutableStateFlow(ConnectionState.Connected)
        override val state: StateFlow<ConnectionState> = _state.asStateFlow()
        override val connectionInfo: StateFlow<SessionConnectionInfo> =
            MutableStateFlow(SessionConnectionInfo(generation = 1L)).asStateFlow()
        private val _incoming = MutableSharedFlow<P2pMessage>(replay = 0, extraBufferCapacity = 64)
        override val incoming: SharedFlow<P2pMessage> = _incoming.asSharedFlow()
        override val incomingFiles: SharedFlow<P2pFileOffer> =
            MutableSharedFlow<P2pFileOffer>(replay = 0).asSharedFlow()

        fun startPumping() {
            sessionScope.launch {
                try {
                    for (payload in reader.frames) {
                        _incoming.subscriptionCount.first { it > 0 }
                        _incoming.emit(P2pMessage.Binary(payload))
                    }
                } catch (_: CancellationException) {
                    // Normal session close.
                } finally {
                    withContext(NonCancellable) { close() }
                }
            }
        }

        override suspend fun send(message: P2pMessage) {
            sendAtGeneration(message, 1L)
        }

        override suspend fun sendAtGeneration(message: P2pMessage, generation: Long) {
            if (generation != 1L || _state.value != ConnectionState.Connected) {
                throw P2pError.ConnectionFailed("Session not connected on generation $generation")
            }
            val payload = (message as? P2pMessage.Binary)?.bytes
                ?: throw P2pError.ProtocolError("RPC loopback session requires binary messages")
            writeLock.withLock {
                if (_state.value != ConnectionState.Connected) {
                    throw P2pError.ConnectionFailed("Session closed before write")
                }
                writeFramed(connection, payload)
            }
        }

        override suspend fun sendFile(
            name: String,
            sizeBytes: Long,
            mimeType: String?,
            source: RawSource,
        ): P2pFileTransfer {
            throw UnsupportedOperationException("File transfer is unused in RPC loopback test")
        }

        override suspend fun close() {
            val shouldClose = closeLock.withLock {
                if (_state.value == ConnectionState.Closing || _state.value == ConnectionState.Closed) {
                    return@withLock false
                }
                _state.value = ConnectionState.Closing
                true
            }
            if (!shouldClose) return
            try {
                reader.close()
                runCatching { connection.close() }
            } finally {
                _state.value = ConnectionState.Closed
                onClosed(this)
                sessionScope.cancel()
            }
        }
    }

    private data class ManualPeerTarget(
        val peer: Peer,
        val host: String,
        val port: Int,
        val expectedFingerprint: PeerFingerprint,
    )

    private class FramedTcpReader(
        connection: RawConnection,
        scope: CoroutineScope,
    ) {
        val frames: Channel<ByteArray> = Channel(Channel.UNLIMITED)
        private val job = scope.launch {
            var pending = ByteArray(0)
            try {
                connection.read().collect { chunk ->
                    pending = appendBytes(pending, chunk)
                    while (pending.size >= 4) {
                        val length = readIntBe(pending, 0)
                        if (length < 0 || length > MAX_FRAME_BYTES) {
                            throw P2pError.ProtocolError("Invalid frame length: $length")
                        }
                        if (pending.size < 4 + length) break
                        val payload = pending.copyOfRange(4, 4 + length)
                        pending = pending.copyOfRange(4 + length, pending.size)
                        frames.send(payload)
                    }
                }
            } catch (_: Throwable) {
                // Socket close / cancellation terminates framing cleanly.
            } finally {
                frames.close()
            }
        }

        suspend fun nextFrame(): ByteArray? = frames.receiveCatching().getOrNull()

        fun close() {
            frames.close()
            job.cancel()
        }
    }

    /** Real Darwin POSIX `127.0.0.1:0` TCP loopback [DataTransport]. */
    private class DarwinLoopbackTransport(
        private val role: LanRole,
        private val dials: AtomicInt,
    ) : DataTransport, HasLocalTcpEndpoint {
        override val type: TransportKind = TransportKind.LAN
        override val priority: Int = 1
        private val listener = MutableStateFlow<OwnedPosixFd?>(null)
        override val tcpPort: MutableStateFlow<Int?> = MutableStateFlow(null)

        override suspend fun start(): Result<Unit> = runCatching {
            if (role == LanRole.Host && listener.value == null) {
                val (ownedFd, boundPort) = withContext(Dispatchers.IO) { openLoopbackListener() }
                listener.value = ownedFd
                tcpPort.value = boundPort
            }
        }

        override suspend fun stop() {
            val server = listener.value
            listener.value = null
            tcpPort.value = null
            server?.close()
        }

        override suspend fun close() = stop()

        override fun canConnect(peer: InternalPeer): Boolean =
            role == LanRole.DialOnly && peer.transportHints.any { it.type == type && it.host == TEST_ADDRESS }

        override suspend fun connect(peer: InternalPeer): RawConnection {
            val hint = peer.transportHints.single { it.type == type && it.host == TEST_ADDRESS }
            val port = checkNotNull(hint.port)
            val fd = withContext(Dispatchers.IO) { connectLoopback(port) }
            dials.fetchAndAdd(1)
            return DarwinPosixRawConnection(fd)
        }

        override fun incomingConnections(): Flow<RawConnection> =
            if (role == LanRole.DialOnly) emptyFlow() else flow {
                val server = checkNotNull(listener.first { it != null })
                while (currentCoroutineContext().isActive && server.isOpen()) {
                    val acceptedFd = withContext(Dispatchers.IO) { acceptLoopbackOnce(server) }
                    if (acceptedFd >= 0) {
                        emit(DarwinPosixRawConnection(acceptedFd))
                    }
                }
            }
    }

    private class DarwinPosixRawConnection(fd: Int) : RawConnection {
        private val ownedFd = OwnedPosixFd(fd)
        private val writeLock = Mutex()
        private val _state = MutableStateFlow(ConnectionState.Connected)
        override val state: StateFlow<ConnectionState> = _state.asStateFlow()

        override suspend fun write(bytes: ByteArray) {
            writeLock.withLock {
                withContext(Dispatchers.IO) {
                    val written = ownedFd.withFd { fd ->
                        writeAllToFd(fd, bytes)
                        true
                    }
                    if (written != true) {
                        throw P2pError.ConnectionFailed("Loopback socket already closed")
                    }
                }
            }
        }

        override fun read(): Flow<ByteArray> = flow {
            val scratch = ByteArray(4096)
            while (currentCoroutineContext().isActive && ownedFd.isOpen()) {
                val count = withContext(Dispatchers.IO) { readChunkOnce(ownedFd, scratch) }
                if (count == 0) continue
                if (count < 0) break
                emit(scratch.copyOf(count))
            }
        }

        override suspend fun close() {
            ownedFd.close()
            _state.value = ConnectionState.Closed
        }
    }

    /** Reference-counted POSIX socket fd ensuring close() never races in-flight syscalls. */
    private class OwnedPosixFd(private val fd: Int) {
        private val open = AtomicInt(1)
        private val refs = AtomicInt(1)

        fun isOpen(): Boolean = open.load() == 1

        inline fun <T> withFd(block: (Int) -> T): T? {
            while (true) {
                val current = refs.load()
                if (current <= 0 || open.load() == 0) return null
                if (refs.compareAndSet(current, current + 1)) break
            }
            return try {
                block(fd)
            } finally {
                release()
            }
        }

        fun close() {
            if (open.compareAndSet(1, 0)) {
                shutdown(fd, SHUT_RDWR)
                release()
            }
        }

        private fun release() {
            if (refs.addAndFetch(-1) == 0) {
                close(fd)
            }
        }
    }

    private companion object {
        const val TEST_ADDRESS = "10.0.0.1"
        const val MAX_FRAME_BYTES = 2 * 1_048_576
        const val POLL_TIMEOUT_MS = 50
        val CANONICAL_APP_BINDING = "p2a1-" + "a".repeat(52)

        fun canonicalTestFingerprint(index: Int): PeerFingerprint {
            val ch = ('a'.code + index).toChar().toString()
            return PeerFingerprint("p2f1-" + ch.repeat(51) + "a")
        }

        fun portToNetworkOrder(port: Int): UShort =
            (((port and 0xff) shl 8) or ((port ushr 8) and 0xff)).toUShort()

        fun networkOrderToPort(port: UShort): Int {
            val raw = port.toInt() and 0xffff
            return ((raw and 0xff) shl 8) or ((raw ushr 8) and 0xff)
        }

        fun setSocketIntOption(fd: Int, option: Int, value: Int) = memScoped {
            val opt = alloc<IntVar>()
            opt.value = value
            check(setsockopt(fd, SOL_SOCKET, option, opt.ptr, sizeOf<IntVar>().convert()) == 0) {
                "setsockopt($option) failed (errno=$errno)"
            }
        }

        fun openLoopbackListener(): Pair<OwnedPosixFd, Int> = memScoped {
            val fd = socket(AF_INET, SOCK_STREAM, 0)
            check(fd >= 0) { "socket() failed (errno=$errno)" }
            try {
                setSocketIntOption(fd, SO_REUSEADDR, 1)
                setSocketIntOption(fd, SO_NOSIGPIPE, 1)
                val addr = alloc<sockaddr_in>()
                memset(addr.ptr, 0, sizeOf<sockaddr_in>().convert())
                addr.sin_len = sizeOf<sockaddr_in>().convert()
                addr.sin_family = AF_INET.convert()
                addr.sin_port = 0u
                val octets = addr.sin_addr.ptr.reinterpret<UByteVar>()
                octets[0] = 127u
                octets[1] = 0u
                octets[2] = 0u
                octets[3] = 1u
                check(bind(fd, addr.ptr.reinterpret(), sizeOf<sockaddr_in>().convert()) == 0) {
                    "bind(127.0.0.1:0) failed (errno=$errno)"
                }
                check(listen(fd, 16) == 0) { "listen() failed (errno=$errno)" }
                val bound = alloc<sockaddr_in>()
                val boundLen = alloc<socklen_tVar>()
                boundLen.value = sizeOf<sockaddr_in>().convert()
                check(getsockname(fd, bound.ptr.reinterpret(), boundLen.ptr) == 0) {
                    "getsockname() failed (errno=$errno)"
                }
                val port = networkOrderToPort(bound.sin_port)
                check(port in 1..65_535) { "Unexpected bound port: $port" }
                OwnedPosixFd(fd) to port
            } catch (failure: Throwable) {
                close(fd)
                throw failure
            }
        }

        fun connectLoopback(port: Int): Int = memScoped {
            val fd = socket(AF_INET, SOCK_STREAM, 0)
            check(fd >= 0) { "socket() failed (errno=$errno)" }
            try {
                setSocketIntOption(fd, SO_NOSIGPIPE, 1)
                val addr = alloc<sockaddr_in>()
                memset(addr.ptr, 0, sizeOf<sockaddr_in>().convert())
                addr.sin_len = sizeOf<sockaddr_in>().convert()
                addr.sin_family = AF_INET.convert()
                addr.sin_port = portToNetworkOrder(port)
                val octets = addr.sin_addr.ptr.reinterpret<UByteVar>()
                octets[0] = 127u
                octets[1] = 0u
                octets[2] = 0u
                octets[3] = 1u
                while (true) {
                    if (connect(fd, addr.ptr.reinterpret(), sizeOf<sockaddr_in>().convert()) == 0) {
                        return@memScoped fd
                    }
                    if (errno == EINTR) continue
                    throw P2pError.ConnectionFailed("connect(127.0.0.1:$port) failed (errno=$errno)")
                }
            } catch (failure: Throwable) {
                close(fd)
                throw failure
            }
        }

        fun acceptLoopbackOnce(server: OwnedPosixFd): Int = server.withFd { fd ->
            memScoped {
                val pfd = alloc<pollfd>()
                pfd.fd = fd
                pfd.events = POLLIN.convert()
                pfd.revents = 0
                val ready = poll(pfd.ptr, 1.convert(), POLL_TIMEOUT_MS)
                if (ready <= 0) return@withFd -1
                if ((pfd.revents.toInt() and POLLNVAL) != 0) return@withFd -1
                val accepted = accept(fd, null, null)
                if (accepted < 0) return@withFd -1
                try {
                    setSocketIntOption(accepted, SO_NOSIGPIPE, 1)
                    accepted
                } catch (failure: Throwable) {
                    close(accepted)
                    throw failure
                }
            }
        } ?: -1

        fun readChunkOnce(ownedFd: OwnedPosixFd, scratch: ByteArray): Int = ownedFd.withFd { fd ->
            memScoped {
                val pfd = alloc<pollfd>()
                pfd.fd = fd
                pfd.events = POLLIN.convert()
                pfd.revents = 0
                val ready = poll(pfd.ptr, 1.convert(), POLL_TIMEOUT_MS)
                if (ready == 0) return@withFd 0
                if (ready < 0) return@withFd if (errno == EINTR) 0 else -1
                if ((pfd.revents.toInt() and POLLNVAL) != 0) return@withFd -1
                val n = scratch.usePinned { pinned ->
                    read(fd, pinned.addressOf(0), scratch.size.toULong())
                }
                when {
                    n > 0L -> n.toInt()
                    n == 0L -> -1
                    errno == EINTR -> 0
                    else -> -1
                }
            }
        } ?: -1

        fun writeAllToFd(fd: Int, bytes: ByteArray) {
            if (bytes.isEmpty()) return
            bytes.usePinned { pinned ->
                var offset = 0
                while (offset < bytes.size) {
                    val written = write(
                        fd,
                        pinned.addressOf(offset),
                        (bytes.size - offset).toULong(),
                    )
                    when {
                        written > 0L -> offset += written.toInt()
                        written < 0L && errno == EINTR -> continue
                        else -> throw P2pError.ConnectionFailed("POSIX write failed (errno=$errno)")
                    }
                }
            }
        }

        suspend fun writeFramed(connection: RawConnection, payload: ByteArray) {
            val frame = ByteArray(4 + payload.size)
            frame[0] = ((payload.size ushr 24) and 0xff).toByte()
            frame[1] = ((payload.size ushr 16) and 0xff).toByte()
            frame[2] = ((payload.size ushr 8) and 0xff).toByte()
            frame[3] = (payload.size and 0xff).toByte()
            payload.copyInto(frame, destinationOffset = 4)
            connection.write(frame)
        }

        fun readIntBe(bytes: ByteArray, offset: Int): Int =
            ((bytes[offset].toInt() and 0xff) shl 24) or
                ((bytes[offset + 1].toInt() and 0xff) shl 16) or
                ((bytes[offset + 2].toInt() and 0xff) shl 8) or
                (bytes[offset + 3].toInt() and 0xff)

        fun appendBytes(left: ByteArray, right: ByteArray): ByteArray {
            if (left.isEmpty()) return right
            val merged = ByteArray(left.size + right.size)
            left.copyInto(merged, destinationOffset = 0)
            right.copyInto(merged, destinationOffset = left.size)
            return merged
        }

        fun encodeIdentity(peerId: PeerId, fingerprint: PeerFingerprint): ByteArray =
            "${peerId.value}\n${fingerprint.value}".encodeToByteArray()

        fun decodeIdentity(bytes: ByteArray): PeerIdentity {
            val parts = bytes.decodeToString().split('\n')
            check(parts.size == 2) { "Malformed loopback identity frame" }
            return PeerIdentity(PeerId(parts[0]), PeerFingerprint.parse(parts[1]))
        }

        fun encodeAdmission(admission: PeerAdmission): ByteArray = byteArrayOf(
            when (admission) {
                PeerAdmission.Rejected -> 0
                PeerAdmission.Trusted -> 1
                PeerAdmission.EnrollmentOnly -> 2
            }
        )

        fun decodeAdmission(bytes: ByteArray): PeerAdmission = when (bytes.singleOrNull()?.toInt()) {
            1 -> PeerAdmission.Trusted
            2 -> PeerAdmission.EnrollmentOnly
            else -> PeerAdmission.Rejected
        }
    }
}
