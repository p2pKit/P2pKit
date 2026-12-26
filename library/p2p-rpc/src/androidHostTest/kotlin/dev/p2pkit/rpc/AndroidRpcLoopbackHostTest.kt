package dev.p2pkit.rpc

import android.content.Context
import android.content.ContextWrapper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.android.P2pKitAndroid
import dev.p2pkit.core.provisioning.ManualConnectionInfo
import dev.p2pkit.core.provisioning.NetworkProvisioningFactory
import dev.p2pkit.core.provisioning.NetworkProvisioningManager
import dev.p2pkit.core.provisioning.ProvisioningContext
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.HasLocalTcpEndpoint
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.RawConnection
import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.core.transport.TransportDescriptor
import dev.p2pkit.core.transport.TransportFactory
import dev.p2pkit.core.transport.TransportPair
import dev.p2pkit.provisioning.android.AndroidProvisioningFactory
import dev.p2pkit.transport.lan.LanRole
import dev.p2pkit.transport.lan.OrganizationLan
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ClosedChannelException
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.security.InvalidAlgorithmParameterException
import java.security.Key
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.SecureRandom
import java.security.Security
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyGeneratorSpi
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.builtins.serializer
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

/**
 * Full Robolectric SDK 35 Android loopback suite exercising real `AuthenticatedV2` Noise XX,
 * `AndroidSecureIdentityStorage`, `RpcPlatform.android(context)`, `RpcHost`, `RpcClient`,
 * `RpcTrust`, and `RpcNotifications` over real `127.0.0.1:0` loopback TCP channels.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], manifest = Config.NONE)
class AndroidRpcLoopbackHostTest {
    private val app = AppId("rpc.android.loopback.host.test")
    private val lan = OrganizationLan(listOf("10.0.0.0/24"), "androidrpc", TEST_ADDRESS)
    private val echoProcedure = RpcProcedure(
        "android.echo", 1, String.serializer(), String.serializer(), String.serializer(),
    )
    private val deniedProcedure = RpcProcedure(
        "android.denied", 1, String.serializer(), String.serializer(), String.serializer(),
    )
    private val statusNotification = RpcNotification("android.status", 1, String.serializer())

    @Test
    fun rpcPlatformAndroidConstructsAndReloadsPersistentKeystoreIdentity() = runBlocking<Unit> {
        withAndroidKeyStore { harness ->
            val hostDir = harness.peerDir("platform-host")
            val hostContext = PeerContext(RuntimeEnvironment.getApplication(), hostDir)
            val clientDir = harness.peerDir("platform-client")
            val clientContext = PeerContext(RuntimeEnvironment.getApplication(), clientDir)

            val (firstFingerprint, firstPeerId) = run {
                val host = RpcHost.create(
                    partitionedAndroidPlatform(harness, "platform-host", hostContext),
                    this
                ) {
                    appId = app
                    lan = this@AndroidRpcLoopbackHostTest.lan
                    trustStore = MemoryTrustStore(app, RpcTrustPurpose.HostClients)
                    advertise = false
                }
                try {
                    assertEquals(RpcHostState.Idle, host.state.value)
                    assertEquals(host.fingerprint, host.localIdentity.fingerprint)
                    assertTrue(host.localIdentity.pairingQr.isNotBlank())
                    assertEquals(1, harness.keyStore.aliasCount("platform-host"))
                    assertTrue(hasDurableIdentityBlob(hostDir))
                    host.fingerprint to host.localIdentity.peerId
                } finally {
                    host.close()
                    assertEquals(RpcHostState.Closed, host.state.value)
                }
            }

            // Recreating via RpcPlatform.android on the same storage reloads the exact identity.
            val reloadedHost = RpcHost.create(
                partitionedAndroidPlatform(harness, "platform-host", hostContext),
                this
            ) {
                appId = app
                lan = this@AndroidRpcLoopbackHostTest.lan
                trustStore = MemoryTrustStore(app, RpcTrustPurpose.HostClients)
                advertise = false
            }
            try {
                assertEquals(firstFingerprint, reloadedHost.fingerprint)
                assertEquals(firstPeerId, reloadedHost.localIdentity.peerId)
            } finally {
                reloadedHost.close()
            }

            val client = RpcClient.create(
                partitionedAndroidPlatform(harness, "platform-client", clientContext),
                this
            ) {
                appId = app
                lan = this@AndroidRpcLoopbackHostTest.lan
                trustStore = MemoryTrustStore(app, RpcTrustPurpose.SelectedHosts)
            }
            try {
                assertEquals(RpcConnectionState.Disconnected, client.state.value)
                assertNotEquals(firstFingerprint, client.fingerprint)
                assertTrue(hasDurableIdentityBlob(clientDir))
            } finally {
                client.close()
                assertEquals(RpcConnectionState.Closed, client.state.value)
            }
        }
    }

    @Test
    fun authenticatedAndroidLoopbackExercisesCallsErrorsNotificationsUntrustedAndLiveRevocation() = runBlocking<Unit> {
        withAndroidKeyStore { harness ->
            val hostStore = MemoryTrustStore(app, RpcTrustPurpose.HostClients)
            val hostPeer = AndroidLoopbackPeer(harness, "host", LanRole.Host)
            val trustedPeer = AndroidLoopbackPeer(harness, "trusted", LanRole.DialOnly)
            val untrustedPeer = AndroidLoopbackPeer(harness, "untrusted", LanRole.DialOnly)
            val unpinnedPeer = AndroidLoopbackPeer(harness, "unpinned", LanRole.DialOnly)

            val scopes = MutableStateFlow<Map<PeerFingerprint, RpcAuthorizationScope>>(emptyMap())
            val latestContext = MutableStateFlow<RpcCallContext?>(null)
            val inFlightEntered = CompletableDeferred<Unit>()
            val inFlightCancelled = CompletableDeferred<Unit>()

            val host = RpcHost.create(hostPeer.platform, this) {
                appId = app
                lan = this@AndroidRpcLoopbackHostTest.lan
                trustStore = hostStore
                advertise = false
                notification(statusNotification)
                registerScopedWithPhysicalSession(
                    echoProcedure,
                    authenticate = { incoming, _ -> scopes.value[incoming.peer.fingerprint] },
                    authorize = { context -> scopes.value[context.peer.fingerprint] === context.scope },
                ) { context, request ->
                    latestContext.value = context
                    when (request) {
                        "domain-error" -> RpcReply.ApplicationError("invalid-input")
                        "hold" -> {
                            inFlightEntered.complete(Unit)
                            try {
                                awaitCancellation()
                            } finally {
                                inFlightCancelled.complete(Unit)
                            }
                        }
                        else -> RpcReply.Success("echo:$request")
                    }
                }
                register(
                    deniedProcedure,
                    authorize = { false },
                ) { _, request -> RpcReply.Success(request) }
            }

            try {
                withTimeout(25_000) {
                    host.start()
                    assertEquals(RpcHostState.Running, host.state.value)
                    val endpoint = host.endpoint()
                    val target = RpcSelectedHost(host.fingerprint, endpoint)

                    val trusted = createClient(trustedPeer, setOf(target.fingerprint))
                    try {
                        val untrusted = createClient(untrustedPeer, setOf(target.fingerprint))
                        try {
                            val unpinned = createClient(unpinnedPeer, emptySet())
                            try {
                                assertNotEquals(host.fingerprint, trusted.fingerprint)
                                assertNotEquals(trusted.fingerprint, untrusted.fingerprint)
                                assertTrue(hasDurableIdentityBlob(hostPeer.dir))
                                assertTrue(hasDurableIdentityBlob(trustedPeer.dir))
                                assertTrue(hasDurableIdentityBlob(untrustedPeer.dir))

                                // Admit only the trusted client on the host.
                                val scope = RpcAuthorizationScope(
                                    RpcApplicationSession(trusted.fingerprint, "alice", "android-session-1")
                                )
                                scopes.value = mapOf(trusted.fingerprint to scope)
                                hostStore.commit(setOf(trusted.fingerprint))
                                host.reloadTrustFromStore()

                                // Unpinned client fails closed locally with Unauthorized before dialing.
                                val unpinnedFailure = assertFailsWith<RpcFailure> { unpinned.connect(target) }
                                assertEquals(RpcFailureKind.Unauthorized, unpinnedFailure.kind)
                                assertEquals(0, unpinnedPeer.dials.get())

                                // Untrusted client dials over loopback Noise XX and is rejected by the host.
                                val dialsBeforeUntrusted = untrustedPeer.dials.get()
                                assertFailsWith<RpcFailure> { untrusted.connect(target) }
                                assertEquals(dialsBeforeUntrusted + 1, untrustedPeer.dials.get())
                                assertFalse(host.trust.isTrusted(untrusted.fingerprint))

                                // Trusted client authenticates over real loopback TCP + Noise XX.
                                trusted.connect(target)
                                assertEquals(RpcConnectionState.Ready, trusted.state.value)

                                // 1. Successful typed echo call.
                                assertEquals(
                                    RpcReply.Success("echo:hello-android"),
                                    trusted.call(echoProcedure, "hello-android")
                                )

                                // 2. Typed domain ApplicationError preserves business reply contract.
                                assertEquals(
                                    RpcReply.ApplicationError("invalid-input"),
                                    trusted.call(echoProcedure, "domain-error")
                                )

                                // 3. Unauthorized procedure call fails closed with Unauthorized.
                                val deniedFailure = assertFailsWith<RpcFailure> {
                                    trusted.call(deniedProcedure, "restricted")
                                }
                                assertEquals(RpcFailureKind.Unauthorized, deniedFailure.kind)

                                // 4. Real notification delivery over the authenticated loopback link.
                                val receivedNotification = CompletableDeferred<String>()
                                val collector = launch(start = CoroutineStart.UNDISPATCHED) {
                                    receivedNotification.complete(
                                        trusted.notifications(statusNotification).first()
                                    )
                                }
                                try {
                                    assertEquals(
                                        RpcNotifyResult.Enqueued,
                                        host.tryNotify(trusted.fingerprint, statusNotification, "android-ready")
                                    )
                                    assertEquals("android-ready", receivedNotification.await())
                                } finally {
                                    collector.cancel()
                                }

                                // 5. Live trust revocation terminates in-flight call & physical session.
                                val physicalSession = checkNotNull(latestContext.value?.physicalSession)
                                assertTrue(physicalSession.isConnected)
                                val inFlightCall = async {
                                    assertFailsWith<RpcFailure> { trusted.call(echoProcedure, "hold") }
                                }
                                inFlightEntered.await()
                                host.trust.revoke(trusted.fingerprint)
                                inFlightCancelled.await()
                                inFlightCall.await()

                                assertEquals(RpcPhysicalSessionClosure.Closed, physicalSession.closure.value)
                                assertFalse(physicalSession.isConnected)
                                assertFalse(host.trust.isTrusted(trusted.fingerprint))
                                assertFailsWith<RpcFailure> { trusted.call(echoProcedure, "after-revoke") }
                                val dialsBeforeRevokedRetry = trustedPeer.dials.get()
                                assertFailsWith<RpcFailure> { trusted.connect(target) }
                                assertEquals(dialsBeforeRevokedRetry + 1, trustedPeer.dials.get())
                            } finally {
                                unpinned.close()
                                assertEquals(RpcConnectionState.Closed, unpinned.state.value)
                            }
                        } finally {
                            untrusted.close()
                            assertEquals(RpcConnectionState.Closed, untrusted.state.value)
                        }
                    } finally {
                        trusted.close()
                        assertEquals(RpcConnectionState.Closed, trusted.state.value)
                    }
                }
            } finally {
                host.close()
                assertEquals(RpcHostState.Closed, host.state.value)
            }
        }
    }

    private fun partitionedAndroidPlatform(
        harness: KeyStoreHarness,
        partition: String,
        context: Context,
    ): RpcPlatform {
        val delegate = RpcPlatform.android(context)
        return RpcPlatform { settings ->
            harness.keyStore.withPartition(partition) {
                P2pKitAndroid.initialize(context)
                delegate.createKit(settings)
            }
        }
    }

    private suspend fun CoroutineScope.createClient(
        peer: AndroidLoopbackPeer,
        trustedHosts: Set<PeerFingerprint>,
    ): RpcClient = RpcClient.create(peer.platform, this) {
        appId = app
        lan = this@AndroidRpcLoopbackHostTest.lan
        transportReconnect = false
        trustStore = MemoryTrustStore(app, RpcTrustPurpose.SelectedHosts, trustedHosts)
        notification(statusNotification)
    }

    private fun hasDurableIdentityBlob(peerRoot: File): Boolean =
        peerRoot.walkTopDown().any { it.isFile && it.name == "identity.blob" && it.length() == 175L }

    private suspend fun withAndroidKeyStore(block: suspend (KeyStoreHarness) -> Unit) {
        val originalProvider = Security.getProvider(ANDROID_KEYSTORE)
        val originalContext = ReflectionHelpers.getStaticField<Context?>(
            P2pKitAndroid::class.java,
            "registeredContext"
        )
        val rootDir = Files.createTempDirectory("p2pkit-android-rpc-loopback-").toFile()
        val keyStoreState = PartitionedAndroidKeyStoreState()
        val provider = PartitionedAndroidKeyStoreProvider(keyStoreState)
        if (originalProvider != null) {
            Security.removeProvider(ANDROID_KEYSTORE)
        }
        Security.addProvider(provider)
        try {
            block(KeyStoreHarness(rootDir, keyStoreState))
        } finally {
            try {
                ReflectionHelpers.setStaticField(
                    P2pKitAndroid::class.java,
                    "registeredContext",
                    originalContext
                )
            } finally {
                try {
                    Security.removeProvider(ANDROID_KEYSTORE)
                    if (originalProvider != null) {
                        Security.addProvider(originalProvider)
                    }
                } finally {
                    rootDir.deleteRecursively()
                }
            }
        }
    }

    private class KeyStoreHarness(
        private val rootDir: File,
        val keyStore: PartitionedAndroidKeyStoreState,
    ) {
        fun peerDir(name: String): File = File(rootDir, name).also { it.mkdirs() }
    }

    private class PeerContext(
        base: Context,
        private val peerRoot: File,
    ) : ContextWrapper(base) {
        override fun getApplicationContext(): Context = this
        override fun getNoBackupFilesDir(): File = File(peerRoot, "no_backup").also { it.mkdirs() }
        override fun getFilesDir(): File = File(peerRoot, "files").also { it.mkdirs() }
    }

    private class AndroidLoopbackPeer(
        harness: KeyStoreHarness,
        private val partition: String,
        role: LanRole,
    ) {
        val dir: File = harness.peerDir(partition)
        private val context = PeerContext(RuntimeEnvironment.getApplication(), dir)
        val dials = AtomicInteger()
        private val transport = LoopbackTransport(role, dials)
        val platform = RpcPlatform { settings ->
            check(settings.role == role)
            harness.keyStore.withPartition(partition) {
                P2pKitAndroid.initialize(context)
                P2pKit.create {
                    settings.configure(this)
                    transports {
                        register(object : TransportFactory {
                            override val descriptor = TransportDescriptor.dataOnly(TransportKind.LAN)
                            override fun build(context: TransportContext) = TransportPair(data = transport)
                        })
                    }
                    networkProvisioning {
                        register(object : NetworkProvisioningFactory {
                            @OptIn(ExperimentalP2pApi::class)
                            override fun build(context: ProvisioningContext): NetworkProvisioningManager {
                                val delegate = AndroidProvisioningFactory(this@AndroidLoopbackPeer.context)
                                    .build(context)
                                return object : NetworkProvisioningManager by delegate {
                                    override suspend fun getManualConnectionInfo(): ManualConnectionInfo? {
                                        val port = context.lanTcpPort() ?: return null
                                        return ManualConnectionInfo(
                                            listOf(TEST_ADDRESS),
                                            port,
                                            context.appId,
                                            context.localPeerId,
                                            context.localDeviceName,
                                            context.localFingerprint,
                                            context.localPairingQr,
                                        )
                                    }
                                }
                            }
                        })
                    }
                }
            }
        }
    }

    private class MemoryTrustStore(
        private val app: AppId,
        private val purpose: RpcTrustPurpose,
        initial: Set<PeerFingerprint> = emptySet(),
    ) : RpcTrustStore {
        private val pins = MutableStateFlow(initial.toSet())
        fun commit(value: Set<PeerFingerprint>) {
            pins.value = value.toSet()
        }

        override suspend fun load(appId: AppId, purpose: RpcTrustPurpose): Set<PeerFingerprint> {
            assertEquals(app, appId)
            assertEquals(this.purpose, purpose)
            return pins.value
        }

        override suspend fun replace(appId: AppId, purpose: RpcTrustPurpose, fingerprints: Set<PeerFingerprint>) {
            assertEquals(app, appId)
            assertEquals(this.purpose, purpose)
            pins.value = fingerprints.toSet()
        }
    }

    private class LoopbackTransport(
        private val role: LanRole,
        private val dials: AtomicInteger,
    ) : DataTransport, HasLocalTcpEndpoint {
        override val type = TransportKind.LAN
        override val priority = 1
        private val listener = MutableStateFlow<ServerSocketChannel?>(null)
        override val tcpPort = MutableStateFlow<Int?>(null)

        override suspend fun start(): Result<Unit> {
            if (role == LanRole.Host && listener.value == null) {
                val server = ServerSocketChannel.open()
                try {
                    server.bind(InetSocketAddress(LOOPBACK, 0))
                    tcpPort.value = (server.localAddress as InetSocketAddress).port
                    listener.value = server
                } catch (failure: Throwable) {
                    server.close()
                    throw failure
                }
            }
            return Result.success(Unit)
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
            val channel = SocketChannel.open()
            try {
                runInterruptible(Dispatchers.IO) {
                    channel.socket().connect(InetSocketAddress(LOOPBACK, checkNotNull(hint.port)), 2_000)
                }
                dials.incrementAndGet()
                return SocketStream(channel)
            } catch (failure: Throwable) {
                channel.close()
                throw failure
            }
        }

        override fun incomingConnections() = if (role == LanRole.DialOnly) emptyFlow() else flow {
            val server = checkNotNull(listener.first { it != null })
            while (server.isOpen) {
                var accepted: SocketChannel? = null
                try {
                    runInterruptible(Dispatchers.IO) { accepted = server.accept() }
                    emit(SocketStream(checkNotNull(accepted)))
                    accepted = null
                } catch (closed: ClosedChannelException) {
                    if (!server.isOpen) break
                    throw closed
                } finally {
                    accepted?.close()
                }
            }
        }
    }

    private class SocketStream(private val channel: SocketChannel) : RawConnection {
        override val state = MutableStateFlow(ConnectionState.Connected)

        override suspend fun write(bytes: ByteArray) = runInterruptible(Dispatchers.IO) {
            val buffer = ByteBuffer.wrap(bytes)
            while (buffer.hasRemaining()) channel.write(buffer)
        }

        override fun read() = flow {
            val buffer = ByteBuffer.allocate(4096)
            while (channel.isOpen) {
                buffer.clear()
                val size = runInterruptible(Dispatchers.IO) { channel.read(buffer) }
                if (size < 0) break
                if (size > 0) emit(buffer.array().copyOf(size))
            }
        }

        override suspend fun close() {
            channel.close()
            state.value = ConnectionState.Closed
        }
    }

    private class PartitionedAndroidKeyStoreState {
        private val random = SecureRandom()
        private val activePartition = ThreadLocal<String>()
        private val partitions = mutableMapOf<String, MutableMap<String, SecretKey>>()
        private val creationDates = mutableMapOf<String, MutableMap<String, Date>>()

        inline fun <T> withPartition(name: String, block: () -> T): T {
            val previous = activePartition.get()
            activePartition.set(name)
            return try {
                block()
            } finally {
                if (previous == null) activePartition.remove() else activePartition.set(previous)
            }
        }

        private fun currentPartition(): String = activePartition.get() ?: "default"

        @Synchronized
        fun generateKey(spec: KeyGenParameterSpec): SecretKey {
            val partition = currentPartition()
            val raw = ByteArray(spec.keySize / 8).also(random::nextBytes)
            val key = SecretKeySpec(raw, KeyProperties.KEY_ALGORITHM_AES)
            partitions.getOrPut(partition) { mutableMapOf() }[spec.keystoreAlias] = key
            creationDates.getOrPut(partition) { mutableMapOf() }[spec.keystoreAlias] = Date()
            return key
        }

        @Synchronized
        fun getKey(alias: String?): Key? = if (alias == null) null else partitions[currentPartition()]?.get(alias)

        @Synchronized
        fun containsAlias(alias: String?): Boolean =
            alias != null && partitions[currentPartition()]?.containsKey(alias) == true

        @Synchronized
        fun deleteEntry(alias: String?) {
            if (alias == null) return
            val partition = currentPartition()
            partitions[partition]?.remove(alias)
            creationDates[partition]?.remove(alias)
        }

        @Synchronized
        fun creationDate(alias: String?): Date? =
            if (alias == null) null else creationDates[currentPartition()]?.get(alias)

        @Synchronized
        fun aliases(): List<String> = partitions[currentPartition()]?.keys?.toList().orEmpty()

        @Synchronized
        fun size(): Int = partitions[currentPartition()]?.size ?: 0

        @Synchronized
        fun aliasCount(partition: String): Int = partitions[partition]?.size ?: 0
    }

    @Suppress("DEPRECATION") // API 1-compatible Provider constructor avoids NewApi lint on minSdk 24.
    private class PartitionedAndroidKeyStoreProvider(
        private val state: PartitionedAndroidKeyStoreState,
    ) : Provider(ANDROID_KEYSTORE, 1.0, "Partitioned test AndroidKeyStore JCA provider for Robolectric") {
        init {
            putService(
                object : Service(
                    this@PartitionedAndroidKeyStoreProvider,
                    "KeyStore",
                    ANDROID_KEYSTORE,
                    PartitionedKeyStoreSpi::class.java.name,
                    null,
                    null
                ) {
                    override fun newInstance(constructorParameter: Any?): Any = PartitionedKeyStoreSpi(state)
                }
            )
            putService(
                object : Service(
                    this@PartitionedAndroidKeyStoreProvider,
                    "KeyGenerator",
                    KeyProperties.KEY_ALGORITHM_AES,
                    PartitionedKeyGeneratorSpi::class.java.name,
                    null,
                    null
                ) {
                    override fun newInstance(constructorParameter: Any?): Any = PartitionedKeyGeneratorSpi(state)
                }
            )
        }
    }

    private class PartitionedKeyStoreSpi(
        private val state: PartitionedAndroidKeyStoreState,
    ) : KeyStoreSpi() {
        override fun engineGetKey(alias: String?, password: CharArray?): Key? = state.getKey(alias)
        override fun engineGetCertificateChain(alias: String?): Array<Certificate>? = null
        override fun engineGetCertificate(alias: String?): Certificate? = null
        override fun engineGetCreationDate(alias: String?): Date? = state.creationDate(alias)
        override fun engineSetKeyEntry(
            alias: String?,
            key: Key?,
            password: CharArray?,
            chain: Array<Certificate>?
        ) {
            throw KeyStoreException("Import not supported by test AndroidKeyStore")
        }

        override fun engineSetKeyEntry(alias: String?, key: ByteArray?, chain: Array<Certificate>?) {
            throw KeyStoreException("Import not supported by test AndroidKeyStore")
        }

        override fun engineSetCertificateEntry(alias: String?, cert: Certificate?) {
            throw KeyStoreException("Certificates not supported by test AndroidKeyStore")
        }

        override fun engineDeleteEntry(alias: String?) = state.deleteEntry(alias)
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(state.aliases())
        override fun engineContainsAlias(alias: String?): Boolean = state.containsAlias(alias)
        override fun engineSize(): Int = state.size()
        override fun engineIsKeyEntry(alias: String?): Boolean = state.containsAlias(alias)
        override fun engineIsCertificateEntry(alias: String?): Boolean = false
        override fun engineGetCertificateAlias(cert: Certificate?): String? = null
        override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    }

    private class PartitionedKeyGeneratorSpi(
        private val state: PartitionedAndroidKeyStoreState,
    ) : KeyGeneratorSpi() {
        private var spec: KeyGenParameterSpec? = null

        override fun engineInit(random: SecureRandom?) {
            throw UnsupportedOperationException("AndroidKeyStore requires KeyGenParameterSpec")
        }

        override fun engineInit(params: AlgorithmParameterSpec?, random: SecureRandom?) {
            val keyGenSpec = params as? KeyGenParameterSpec
                ?: throw InvalidAlgorithmParameterException("Expected KeyGenParameterSpec")
            spec = keyGenSpec
        }

        override fun engineInit(keysize: Int, random: SecureRandom?) {
            throw UnsupportedOperationException("AndroidKeyStore requires KeyGenParameterSpec")
        }

        override fun engineGenerateKey(): SecretKey {
            val activeSpec = checkNotNull(spec) { "KeyGenerator was not initialized with KeyGenParameterSpec" }
            return state.generateKey(activeSpec)
        }
    }

    private companion object {
        const val ANDROID_KEYSTORE: String = "AndroidKeyStore"
        const val TEST_ADDRESS: String = "10.0.0.1"
        val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    }
}
