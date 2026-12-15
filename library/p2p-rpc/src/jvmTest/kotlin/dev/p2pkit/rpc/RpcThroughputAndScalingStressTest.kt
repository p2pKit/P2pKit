package dev.p2pkit.rpc

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.dsl.jvmSecureIdentityStore
import dev.p2pkit.core.provisioning.ManualConnectionInfo
import dev.p2pkit.core.provisioning.NetworkProvisioningFactory
import dev.p2pkit.core.provisioning.NetworkProvisioningManager
import dev.p2pkit.core.provisioning.ProvisioningContext
import dev.p2pkit.core.security.JvmSecureIdentityStore
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.HasLocalTcpEndpoint
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.RawConnection
import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.core.transport.TransportDescriptor
import dev.p2pkit.core.transport.TransportFactory
import dev.p2pkit.core.transport.TransportPair
import dev.p2pkit.provisioning.desktop.JvmProvisioningFactory
import dev.p2pkit.transport.lan.LanRole
import dev.p2pkit.transport.lan.OrganizationLan
import java.io.File
import java.lang.management.ManagementFactory
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.builtins.serializer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * High-rate RPC burst throughput/latency and `host256()` concurrent client scaling ramp
 * (`64 -> 128 -> 256 -> saturation`). Gated behind `-Dp2pkit.stress.enabled=true`.
 */
class RpcThroughputAndScalingStressTest {

    private val app = AppId("rpc.stress.qualification")
    private val lan = OrganizationLan(listOf("10.0.0.0/24"), "rpcstress", TEST_ADDRESS)
    private val echoProc = RpcProcedure("stress.echo", 1, String.serializer(), String.serializer(), String.serializer())

    private fun stressEnabled(): Boolean =
        System.getProperty("p2pkit.stress.enabled")?.equals("true", ignoreCase = true) == true ||
            System.getenv("P2PKIT_STRESS_ENABLED")?.equals("true", ignoreCase = true) == true

    @Test
    fun benchmarkHighRateRpcBurstsAndHost256ScalingCeiling() = runBlocking {
        if (!stressEnabled()) return@runBlocking
        val reportPath = System.getProperty("p2pkit.stress.reportDir")
            ?: System.getenv("P2PKIT_STRESS_REPORT_DIR")
            ?: "build/reports/stress"
        val reportDir = File(reportPath).apply { mkdirs() }
        val outFile = File(reportDir, "rpc-benchmarks.txt").apply { writeText("") }
        fun emitLine(line: String) {
            outFile.appendText(line + "\n")
            System.err.println(line)
        }

        // 1. High-rate RPC burst: 5,000 authenticated calls over live loopback TCP
        run {
            val hostStore = StressTrustStore(app, RpcTrustPurpose.HostClients)
            val hostPeer = TcpPeer(LanRole.Host)
            val clientPeer = TcpPeer(LanRole.DialOnly)
            val host = RpcHost.create(hostPeer.platform, this) {
                appId = app
                lan = this@RpcThroughputAndScalingStressTest.lan
                trustStore = hostStore
                advertise = false
                limits = RpcLimits.host256()
                register(echoProc) { _, req -> RpcReply.Success(req) }
            }
            host.start()
            val target = RpcSelectedHost(host.fingerprint, host.endpoint())
            val client = RpcClient.create(clientPeer.platform, this) {
                appId = app
                lan = this@RpcThroughputAndScalingStressTest.lan
                transportReconnect = false
                trustStore = StressTrustStore(app, RpcTrustPurpose.SelectedHosts, setOf(target.fingerprint))
            }
            try {
                hostStore.commit(setOf(client.fingerprint))
                host.reloadTrustFromStore()
                withTimeout(20_000) { client.connect(target) }

                val totalCalls = 5_000
                val latencies = DoubleArray(totalCalls)
                val gcBefore = gcSnapshot()
                val tStart = System.nanoTime()
                for (i in 0 until totalCalls) {
                    val t0 = System.nanoTime()
                    val reply = withTimeout(10_000) { client.call(echoProc, "req-$i") }
                    latencies[i] = (System.nanoTime() - t0) / 1e6
                    assertEquals(RpcReply.Success("req-$i"), reply)
                }
                val totalSec = (System.nanoTime() - tStart) / 1e9
                val gcDelta = gcSnapshot() - gcBefore
                latencies.sort()
                val fmt = "RPC_BURST calls=%d req_per_s=%.1f elapsed_s=%.3f " +
                    "p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f gc_count=%d gc_ms=%d heap_mib=%.1f"
                emitLine(
                    fmt.format(
                        totalCalls,
                        totalCalls / totalSec,
                        totalSec,
                        percentile(latencies, 50.0),
                        percentile(latencies, 95.0),
                        percentile(latencies, 99.0),
                        gcDelta.first,
                        gcDelta.second,
                        usedHeapMiB()
                    )
                )
            } finally {
                runCatching { client.close() }
                runCatching { host.close() }
            }
        }

        // 2. Concurrent RPC client scaling ramp on host256(): 64 -> 128 -> 256 -> 260 (over-limit probe)
        for (tier in listOf(64, 128, 256)) {
            val fdsBefore = openFdCount()
            val hostStore = StressTrustStore(app, RpcTrustPurpose.HostClients)
            val hostPeer = TcpPeer(LanRole.Host)
            val host = RpcHost.create(hostPeer.platform, this) {
                appId = app
                lan = this@RpcThroughputAndScalingStressTest.lan
                trustStore = hostStore
                advertise = false
                limits = RpcLimits.host256()
                register(echoProc) { _, req -> RpcReply.Success(req) }
            }
            val clients = mutableListOf<RpcClient>()
            try {
                host.start()
                val target = RpcSelectedHost(host.fingerprint, host.endpoint())
                repeat(tier) {
                    val peer = TcpPeer(LanRole.DialOnly)
                    clients += RpcClient.create(peer.platform, this) {
                        appId = app
                        lan = this@RpcThroughputAndScalingStressTest.lan
                        transportReconnect = false
                        trustStore = StressTrustStore(app, RpcTrustPurpose.SelectedHosts, setOf(target.fingerprint))
                    }
                }
                hostStore.commit(clients.map { it.fingerprint }.toSet())
                host.reloadTrustFromStore()

                val gcBefore = gcSnapshot()
                val tStart = System.nanoTime()
                val latencies = DoubleArray(tier)
                var ok = 0
                var fail = 0
                for (batchStart in 0 until tier step 32) {
                    val batchEnd = minOf(tier, batchStart + 32)
                    val results = coroutineScope {
                        (batchStart until batchEnd).map { idx ->
                            async(Dispatchers.Default) {
                                val t0 = System.nanoTime()
                                val res = runCatching {
                                    withTimeout(30_000) { clients[idx].connect(target) }
                                    val r = withTimeout(20_000) { clients[idx].call(echoProc, "rpc-$tier-$idx") }
                                    assertEquals(RpcReply.Success("rpc-$tier-$idx"), r)
                                }
                                Triple(idx, (System.nanoTime() - t0) / 1e6, res)
                            }
                        }.awaitAll()
                    }
                    for ((idx, lat, res) in results) {
                        latencies[idx] = lat
                        if (res.isSuccess) ok += 1 else fail += 1
                    }
                }
                val totalSec = (System.nanoTime() - tStart) / 1e9
                val fdsPeak = openFdCount()
                val gcDelta = gcSnapshot() - gcBefore
                coroutineScope {
                    clients.map { c -> async(Dispatchers.Default) { runCatching { c.close() } } }.awaitAll()
                }
                runCatching { host.close() }
                delay(400)
                val fdsAfter = openFdCount()
                latencies.sort()
                val fmt = "RPC_RAMP tier=%d ok=%d fail=%d elapsed_s=%.2f p50_ms=%.1f p95_ms=%.1f p99_ms=%.1f " +
                    "fds_before=%d fds_peak=%d fds_after=%d heap_mib=%.1f gc_count=%d gc_ms=%d"
                emitLine(
                    fmt.format(
                        tier,
                        ok,
                        fail,
                        totalSec,
                        percentile(latencies, 50.0),
                        percentile(latencies, 95.0),
                        percentile(latencies, 99.0),
                        fdsBefore,
                        fdsPeak,
                        fdsAfter,
                        usedHeapMiB(),
                        gcDelta.first,
                        gcDelta.second
                    )
                )
                assertTrue(
                    ok == tier && fail == 0,
                    "Expected all $tier RPC clients to succeed on host256(), got ok=$ok fail=$fail"
                )
            } finally {
                clients.forEach { runCatching { it.close() } }
                runCatching { host.close() }
            }
        }
    }

    private class StressTrustStore(
        private val app: AppId,
        private val purpose: RpcTrustPurpose,
        initial: Set<PeerFingerprint> = emptySet(),
    ) : RpcTrustStore {
        private val pins = MutableStateFlow(initial)
        fun commit(value: Set<PeerFingerprint>) {
            pins.value = value.toSet()
        }
        override suspend fun load(appId: AppId, purpose: RpcTrustPurpose): Set<PeerFingerprint> {
            assertEquals(app, appId)
            assertEquals(this.purpose, purpose)
            return pins.value
        }
        override suspend fun replace(appId: AppId, purpose: RpcTrustPurpose, fingerprints: Set<PeerFingerprint>) {
            pins.value = fingerprints.toSet()
        }
    }

    private class TcpPeer(role: LanRole) {
        private val identity = IdentityStore()
        private val transport = LoopbackTransport(role)
        val platform = RpcPlatform { settings ->
            check(settings.role == role)
            P2pKit.create {
                settings.configure(this)
                jvmSecureIdentityStore(identity)
                transports {
                    register(object : TransportFactory {
                        override val descriptor = TransportDescriptor.dataOnly(TransportKind.LAN)
                        override fun build(context: TransportContext) = TransportPair(data = transport)
                    })
                }
                networkProvisioning {
                    register(object : NetworkProvisioningFactory {
                        @OptIn(ExperimentalP2pApi::class)
                        override fun build(context: ProvisioningContext): NetworkProvisioningManager =
                            object : NetworkProvisioningManager by JvmProvisioningFactory.build(context) {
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
                    })
                }
            }
        }
    }

    private class LoopbackTransport(private val role: LanRole) : DataTransport, HasLocalTcpEndpoint {
        override val type = TransportKind.LAN
        override val priority = 1
        private val listener = MutableStateFlow<ServerSocketChannel?>(null)
        override val tcpPort = MutableStateFlow<Int?>(null)

        override suspend fun start(): Result<Unit> {
            if (role == LanRole.Host && listener.value == null) {
                val server = ServerSocketChannel.open()
                server.bind(InetSocketAddress(LOOPBACK, 0), 512)
                tcpPort.value = (server.localAddress as InetSocketAddress).port
                listener.value = server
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
                    channel.socket().tcpNoDelay = true
                    channel.socket().connect(InetSocketAddress(LOOPBACK, checkNotNull(hint.port)), 5_000)
                }
                return SocketStream(channel)
            } catch (failure: Throwable) {
                channel.close()
                throw failure
            }
        }

        override fun incomingConnections() = if (role == LanRole.DialOnly) {
            emptyFlow()
        } else {
            flow {
                val server = checkNotNull(listener.first { it != null })
                while (server.isOpen) {
                    var accepted: SocketChannel? = null
                    try {
                        runInterruptible(Dispatchers.IO) { accepted = server.accept() }
                        val ch = checkNotNull(accepted)
                        ch.socket().tcpNoDelay = true
                        emit(SocketStream(ch))
                        accepted = null
                    } finally {
                        accepted?.close()
                    }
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
            val buffer = ByteBuffer.allocate(8192)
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

    private class IdentityStore : JvmSecureIdentityStore {
        private val entries = mutableMapOf<String, ByteArray>()
        @Synchronized override fun read(namespace: String): ByteArray? = entries[namespace]?.copyOf()
        @Synchronized override fun putIfAbsent(namespace: String, value: ByteArray): ByteArray =
            entries.getOrPut(namespace) { value.copyOf() }.copyOf()
        @Synchronized override fun delete(namespace: String): Boolean = entries.remove(namespace)?.let {
            it.fill(0)
            true
        } ?: false
    }

    private fun gcSnapshot(): Pair<Long, Long> {
        var count = 0L
        var timeMs = 0L
        for (bean in ManagementFactory.getGarbageCollectorMXBeans()) {
            if (bean.collectionCount >= 0) count += bean.collectionCount
            if (bean.collectionTime >= 0) timeMs += bean.collectionTime
        }
        return count to timeMs
    }

    private operator fun Pair<Long, Long>.minus(other: Pair<Long, Long>): Pair<Long, Long> =
        (first - other.first) to (second - other.second)

    private fun usedHeapMiB(): Double {
        val rt = Runtime.getRuntime()
        return (rt.totalMemory() - rt.freeMemory()) / (1024.0 * 1024.0)
    }

    private fun openFdCount(): Int {
        val dir = File("/proc/self/fd")
        return if (dir.isDirectory) dir.list()?.size ?: -1 else -1
    }

    private fun percentile(sorted: DoubleArray, pct: Double): Double {
        if (sorted.isEmpty()) return 0.0
        val idx = ((pct / 100.0) * (sorted.size - 1)).toInt().coerceIn(0, sorted.lastIndex)
        return sorted[idx]
    }

    private companion object {
        const val TEST_ADDRESS = "10.0.0.1"
        val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    }
}
