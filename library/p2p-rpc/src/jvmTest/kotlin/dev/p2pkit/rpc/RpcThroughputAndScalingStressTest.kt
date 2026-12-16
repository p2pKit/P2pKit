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
import java.io.IOException
import java.lang.management.ManagementFactory
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectableChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.serialization.builtins.serializer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * High-rate RPC burst throughput/latency and `host256()` concurrent client scaling ramp
 * (`64 -> 128 -> 256`). Gated behind `-Dp2pkit.stress.enabled=true`.
 */
class RpcThroughputAndScalingStressTest {

    private val app = AppId("rpc.stress.qualification")
    private val lan = OrganizationLan(listOf("10.0.0.0/24"), "rpcstress", TEST_ADDRESS)
    private val echoProc = RpcProcedure("stress.echo", 1, String.serializer(), String.serializer(), String.serializer())
    private val idempotentEchoProc = RpcProcedure(
        "stress.echo.idem",
        1,
        String.serializer(),
        String.serializer(),
        String.serializer(),
        retrySafety = RpcRetrySafety.Idempotent,
    )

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

        val hub = NioLoopbackHub()
        try {
            // 1. Single-client sequential RPC burst up to the exact recordsPerClient=1024 retention cap,
            //    followed by deterministic Overloaded rejection on call #1025.
            run {
                val hostStore = StressTrustStore(app, RpcTrustPurpose.HostClients)
                val hostPeer = TcpPeer(LanRole.Host, hub)
                val clientPeer = TcpPeer(LanRole.DialOnly, hub)
                val host = RpcHost.create(hostPeer.platform, this) {
                    appId = app
                    lan = this@RpcThroughputAndScalingStressTest.lan
                    trustStore = hostStore
                    advertise = false
                    limits = RpcLimits.host256()
                    register(echoProc, authorize = { true }) { _, req -> RpcReply.Success(req) }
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

                    val totalCalls = RpcLimits.host256().recordsPerClient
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
                    // Call #(recordsPerClient + 1) within the retention window must be rejected Overloaded.
                    val overflow = assertFailsWith<RpcFailure> {
                        withTimeout(10_000) { client.call(echoProc, "req-overflow") }
                    }
                    assertEquals(RpcFailureKind.Overloaded, overflow.kind)
                    latencies.sort()
                    val fmt = "RPC_SINGLE_BURST calls=%d overflow=%s req_per_s=%.1f elapsed_s=%.3f " +
                        "p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f gc_count=%d gc_ms=%d heap_mib=%.1f rss_mib=%.1f"
                    emitLine(
                        fmt.format(
                            totalCalls,
                            overflow.kind.name,
                            totalCalls / totalSec,
                            totalSec,
                            percentile(latencies, 50.0),
                            percentile(latencies, 95.0),
                            percentile(latencies, 99.0),
                            gcDelta.first,
                            gcDelta.second,
                            usedHeapMiB(),
                            rssMiB(),
                        )
                    )
                } finally {
                    runCatching { client.close() }
                    runCatching { host.close() }
                }
            }

            // 1b. Single-client sustained Idempotent RPC burst beyond recordsPerClient=1024 (2,500 calls)
            //     verifying the 17.07 req/s single-client ceiling is lifted for Idempotent procedures.
            run {
                val hostStore = StressTrustStore(app, RpcTrustPurpose.HostClients)
                val hostPeer = TcpPeer(LanRole.Host, hub)
                val clientPeer = TcpPeer(LanRole.DialOnly, hub)
                val host = RpcHost.create(hostPeer.platform, this) {
                    appId = app
                    lan = this@RpcThroughputAndScalingStressTest.lan
                    trustStore = hostStore
                    advertise = false
                    limits = RpcLimits.host256()
                    register(idempotentEchoProc, authorize = { true }) { _, req -> RpcReply.Success(req) }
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

                    val totalCalls = 2_500
                    val latencies = DoubleArray(totalCalls)
                    val gcBefore = gcSnapshot()
                    val tStart = System.nanoTime()
                    for (i in 0 until totalCalls) {
                        val t0 = System.nanoTime()
                        val reply = withTimeout(10_000) { client.call(idempotentEchoProc, "idem-$i") }
                        latencies[i] = (System.nanoTime() - t0) / 1e6
                        assertEquals(RpcReply.Success("idem-$i"), reply)
                    }
                    val totalSec = (System.nanoTime() - tStart) / 1e9
                    val gcDelta = gcSnapshot() - gcBefore
                    latencies.sort()
                    val fmt = "RPC_SINGLE_IDEMPOTENT_SUSTAINED calls=%d req_per_s=%.1f elapsed_s=%.3f " +
                        "p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f gc_count=%d gc_ms=%d heap_mib=%.1f rss_mib=%.1f"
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
                            usedHeapMiB(),
                            rssMiB(),
                        )
                    )
                } finally {
                    runCatching { client.close() }
                    runCatching { host.close() }
                }
            }

            // 2. Multi-client aggregate RPC throughput burst: 16 clients x 250 calls = 4,000 authenticated calls
            run {
                val clientCount = 16
                val callsPerClient = 250
                val totalCalls = clientCount * callsPerClient
                val hostStore = StressTrustStore(app, RpcTrustPurpose.HostClients)
                val hostPeer = TcpPeer(LanRole.Host, hub)
                val host = RpcHost.create(hostPeer.platform, this) {
                    appId = app
                    lan = this@RpcThroughputAndScalingStressTest.lan
                    trustStore = hostStore
                    advertise = false
                    limits = RpcLimits.host256()
                    register(echoProc, authorize = { true }) { _, req -> RpcReply.Success(req) }
                }
                val clients = mutableListOf<RpcClient>()
                try {
                    host.start()
                    val target = RpcSelectedHost(host.fingerprint, host.endpoint())
                    repeat(clientCount) {
                        val peer = TcpPeer(LanRole.DialOnly, hub)
                        clients += RpcClient.create(peer.platform, this) {
                            appId = app
                            lan = this@RpcThroughputAndScalingStressTest.lan
                            transportReconnect = false
                            trustStore = StressTrustStore(app, RpcTrustPurpose.SelectedHosts, setOf(target.fingerprint))
                        }
                    }
                    hostStore.commit(clients.map { it.fingerprint }.toSet())
                    host.reloadTrustFromStore()
                    coroutineScope {
                        clients.map { c -> async(Dispatchers.Default) { withTimeout(20_000) { c.connect(target) } } }
                            .awaitAll()
                    }
                    val latencies = DoubleArray(totalCalls)
                    val gcBefore = gcSnapshot()
                    val tStart = System.nanoTime()
                    coroutineScope {
                        clients.mapIndexed { ci, client ->
                            async(Dispatchers.Default) {
                                val base = ci * callsPerClient
                                for (j in 0 until callsPerClient) {
                                    val t0 = System.nanoTime()
                                    val payload = "m-$ci-$j"
                                    val reply = withTimeout(10_000) { client.call(echoProc, payload) }
                                    latencies[base + j] = (System.nanoTime() - t0) / 1e6
                                    assertEquals(RpcReply.Success(payload), reply)
                                }
                            }
                        }.awaitAll()
                    }
                    val totalSec = (System.nanoTime() - tStart) / 1e9
                    val gcDelta = gcSnapshot() - gcBefore
                    latencies.sort()
                    val fmt = "RPC_MULTI_BURST clients=%d calls=%d req_per_s=%.1f elapsed_s=%.3f " +
                        "p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f gc_count=%d gc_ms=%d heap_mib=%.1f rss_mib=%.1f"
                    emitLine(
                        fmt.format(
                            clientCount,
                            totalCalls,
                            totalCalls / totalSec,
                            totalSec,
                            percentile(latencies, 50.0),
                            percentile(latencies, 95.0),
                            percentile(latencies, 99.0),
                            gcDelta.first,
                            gcDelta.second,
                            usedHeapMiB(),
                            rssMiB(),
                        )
                    )
                } finally {
                    clients.forEach { runCatching { it.close() } }
                    runCatching { host.close() }
                }
            }

            // 3. Concurrent RPC client scaling ramp on host256(): 64 -> 128 -> 256
            //    with simultaneous wave of N concurrent RPC calls across all N connected clients.
            for (tier in listOf(64, 128, 256)) {
                delay(200)
                val fdsBefore = openFdCount()
                val hostStore = StressTrustStore(app, RpcTrustPurpose.HostClients)
                val hostPeer = TcpPeer(LanRole.Host, hub)
                val host = RpcHost.create(hostPeer.platform, this) {
                    appId = app
                    lan = this@RpcThroughputAndScalingStressTest.lan
                    trustStore = hostStore
                    advertise = false
                    limits = RpcLimits.host256()
                    register(echoProc, authorize = { true }) { _, req -> RpcReply.Success(req) }
                }
                val clients = mutableListOf<RpcClient>()
                try {
                    host.start()
                    val target = RpcSelectedHost(host.fingerprint, host.endpoint())
                    repeat(tier) {
                        val peer = TcpPeer(LanRole.DialOnly, hub)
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
                    val connectLatencies = DoubleArray(tier)
                    var ok = 0
                    var fail = 0
                    val errors = mutableMapOf<String, Int>()
                    for (batchStart in 0 until tier step 16) {
                        val batchEnd = minOf(tier, batchStart + 16)
                        val results = coroutineScope {
                            (batchStart until batchEnd).map { idx ->
                                async(Dispatchers.Default) {
                                    val t0 = System.nanoTime()
                                    val res = runCatching {
                                        withTimeout(30_000) { clients[idx].connect(target) }
                                    }
                                    Triple(idx, (System.nanoTime() - t0) / 1e6, res)
                                }
                            }.awaitAll()
                        }
                        for ((idx, lat, res) in results) {
                            connectLatencies[idx] = lat
                            if (res.isSuccess) {
                                ok += 1
                            } else {
                                fail += 1
                                val msg = res.exceptionOrNull()?.let { "${it::class.simpleName}:${it.message}" }
                                    ?: "unknown"
                                errors[msg] = (errors[msg] ?: 0) + 1
                            }
                        }
                    }

                    // Simultaneous wave across all connected clients (exercises runningCalls = 256)
                    val waveLatencies = DoubleArray(tier)
                    var waveOk = 0
                    val waveStart = System.nanoTime()
                    val waveResults = coroutineScope {
                        (0 until tier).map { idx ->
                            async(Dispatchers.Default) {
                                val t0 = System.nanoTime()
                                val res = runCatching {
                                    val r = withTimeout(20_000) { clients[idx].call(echoProc, "wave-$tier-$idx") }
                                    assertEquals(RpcReply.Success("wave-$tier-$idx"), r)
                                }
                                Triple(idx, (System.nanoTime() - t0) / 1e6, res)
                            }
                        }.awaitAll()
                    }
                    val waveSec = (System.nanoTime() - waveStart) / 1e9
                    for ((idx, lat, res) in waveResults) {
                        waveLatencies[idx] = lat
                        if (res.isSuccess) {
                            waveOk += 1
                        } else {
                            val msg = res.exceptionOrNull()?.let { "wave:${it::class.simpleName}:${it.message}" }
                                ?: "wave:unknown"
                            errors[msg] = (errors[msg] ?: 0) + 1
                        }
                    }

                    val totalSec = (System.nanoTime() - tStart) / 1e9
                    val fdsPeak = openFdCount()
                    val threadsPeak = Thread.activeCount()
                    val gcDelta = gcSnapshot() - gcBefore
                    coroutineScope {
                        clients.map { c -> async(Dispatchers.Default) { runCatching { c.close() } } }.awaitAll()
                    }
                    runCatching { host.close() }
                    delay(400)
                    val fdsAfter = openFdCount()
                    connectLatencies.sort()
                    waveLatencies.sort()
                    val errSummary = if (errors.isEmpty()) "none" else errors.entries.joinToString(",") {
                        "${it.key}=${it.value}"
                    }
                    val fmt = "RPC_RAMP tier=%d ok=%d fail=%d wave_ok=%d wave_s=%.3f elapsed_s=%.2f " +
                        "conn_p50_ms=%.1f conn_p95_ms=%.1f conn_p99_ms=%.1f " +
                        "wave_p50_ms=%.1f wave_p99_ms=%.1f threads=%d " +
                        "fds_before=%d fds_peak=%d fds_after=%d heap_mib=%.1f rss_mib=%.1f " +
                        "gc_count=%d gc_ms=%d errors=%s"
                    emitLine(
                        fmt.format(
                            tier,
                            ok,
                            fail,
                            waveOk,
                            waveSec,
                            totalSec,
                            percentile(connectLatencies, 50.0),
                            percentile(connectLatencies, 95.0),
                            percentile(connectLatencies, 99.0),
                            percentile(waveLatencies, 50.0),
                            percentile(waveLatencies, 99.0),
                            threadsPeak,
                            fdsBefore,
                            fdsPeak,
                            fdsAfter,
                            usedHeapMiB(),
                            rssMiB(),
                            gcDelta.first,
                            gcDelta.second,
                            errSummary,
                        )
                    )
                    assertTrue(
                        ok == tier && fail == 0 && waveOk == tier,
                        "Expected all $tier RPC clients to succeed on host256(), " +
                            "got ok=$ok fail=$fail waveOk=$waveOk errors=$errSummary"
                    )
                } finally {
                    clients.forEach { runCatching { it.close() } }
                    runCatching { host.close() }
                }
            }
        } finally {
            hub.close()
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

    private class TcpPeer(role: LanRole, hub: NioLoopbackHub) {
        private val identity = IdentityStore()
        private val transport = LoopbackTransport(role, hub)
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

    private class NioLoopbackHub : AutoCloseable {
        private val selector: Selector = Selector.open()
        private val closed = AtomicBoolean(false)
        private val pending = ConcurrentLinkedQueue<() -> Unit>()
        private val worker = Thread(::runLoop, "rpc-stress-nio-selector").apply {
            isDaemon = true
            start()
        }

        fun registerAccept(server: ServerSocketChannel, onAccept: (SocketChannel) -> Unit) {
            server.configureBlocking(false)
            enqueue {
                if (server.isOpen) {
                    server.register(selector, SelectionKey.OP_ACCEPT, AcceptAttachment(onAccept))
                }
            }
        }

        fun registerRead(channel: SocketChannel, incoming: Channel<ByteArray>) {
            channel.configureBlocking(false)
            enqueue {
                if (channel.isOpen) {
                    channel.register(selector, SelectionKey.OP_READ, ReadAttachment(incoming))
                } else {
                    incoming.close()
                }
            }
        }

        fun closeChannel(channel: SelectableChannel) {
            enqueue {
                runCatching { channel.keyFor(selector)?.cancel() }
                runCatching { channel.close() }
            }
        }

        private fun enqueue(task: () -> Unit) {
            if (closed.get()) return
            pending.add(task)
            selector.wakeup()
        }

        private fun runLoop() {
            val readBuf = ByteBuffer.allocate(16_384)
            try {
                while (!closed.get() && selector.isOpen) {
                    while (true) {
                        val task = pending.poll() ?: break
                        runCatching { task() }
                    }
                    if (closed.get() || !selector.isOpen) break
                    selector.select(50L)
                    val iter = selector.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val key = iter.next()
                        iter.remove()
                        if (!key.isValid) continue
                        try {
                            if (key.isAcceptable) {
                                val server = key.channel() as ServerSocketChannel
                                val att = key.attachment() as AcceptAttachment
                                while (true) {
                                    val accepted = server.accept() ?: break
                                    accepted.socket().tcpNoDelay = true
                                    att.onAccept(accepted)
                                }
                            } else if (key.isReadable) {
                                val ch = key.channel() as SocketChannel
                                val att = key.attachment() as ReadAttachment
                                while (true) {
                                    readBuf.clear()
                                    val n = ch.read(readBuf)
                                    if (n > 0) {
                                        val copy = ByteArray(n)
                                        readBuf.flip()
                                        readBuf.get(copy)
                                        att.incoming.trySend(copy)
                                    } else {
                                        if (n < 0) {
                                            key.cancel()
                                            runCatching { ch.close() }
                                            att.incoming.close()
                                        }
                                        break
                                    }
                                }
                            }
                        } catch (_: Throwable) {
                            key.cancel()
                            val att = key.attachment()
                            if (att is ReadAttachment) att.incoming.close()
                            runCatching { key.channel().close() }
                        }
                    }
                }
            } finally {
                for (key in selector.keys()) {
                    val att = key.attachment()
                    if (att is ReadAttachment) att.incoming.close()
                    runCatching { key.channel().close() }
                }
                runCatching { selector.close() }
            }
        }

        override fun close() {
            if (closed.compareAndSet(false, true)) {
                selector.wakeup()
                worker.join(5_000)
            }
        }

        private class AcceptAttachment(val onAccept: (SocketChannel) -> Unit)
        private class ReadAttachment(val incoming: Channel<ByteArray>)
    }

    private class LoopbackTransport(
        private val role: LanRole,
        private val hub: NioLoopbackHub,
    ) : DataTransport, HasLocalTcpEndpoint {
        override val type = TransportKind.LAN
        override val priority = 1
        private val listener = MutableStateFlow<ServerSocketChannel?>(null)
        override val tcpPort = MutableStateFlow<Int?>(null)
        private val accepted = Channel<RawConnection>(Channel.UNLIMITED)

        override suspend fun start(): Result<Unit> {
            if (role == LanRole.Host && listener.value == null) {
                val server = ServerSocketChannel.open()
                server.bind(InetSocketAddress(LOOPBACK, 0), 512)
                tcpPort.value = (server.localAddress as InetSocketAddress).port
                listener.value = server
                hub.registerAccept(server) { ch ->
                    accepted.trySend(SocketStream(ch, hub))
                }
            }
            return Result.success(Unit)
        }

        override suspend fun stop() {
            val server = listener.value
            listener.value = null
            tcpPort.value = null
            if (server != null) {
                hub.closeChannel(server)
            }
            accepted.close()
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
                return SocketStream(channel, hub)
            } catch (failure: Throwable) {
                channel.close()
                throw failure
            }
        }

        override fun incomingConnections() = if (role == LanRole.DialOnly) {
            emptyFlow()
        } else {
            flow {
                for (conn in accepted) {
                    emit(conn)
                }
            }
        }
    }

    private class SocketStream(
        private val channel: SocketChannel,
        private val hub: NioLoopbackHub,
    ) : RawConnection {
        override val state = MutableStateFlow(ConnectionState.Connected)
        private val incoming = Channel<ByteArray>(Channel.UNLIMITED)
        private val writeMutex = Mutex()

        init {
            hub.registerRead(channel, incoming)
        }

        override suspend fun write(bytes: ByteArray) {
            writeMutex.withLock {
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) {
                    if (!channel.isOpen) throw IOException("Channel closed")
                    val written = channel.write(buffer)
                    if (written == 0) yield()
                }
            }
        }

        override fun read() = flow {
            for (chunk in incoming) {
                emit(chunk)
            }
        }

        override suspend fun close() {
            incoming.close()
            hub.closeChannel(channel)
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

    private fun rssMiB(): Double {
        val status = File("/proc/self/status")
        if (!status.isFile) return -1.0
        val line = status.readLines().firstOrNull { it.startsWith("VmRSS:") } ?: return -1.0
        val kb = line.substringAfter(":").trim().substringBefore(" ").toLongOrNull() ?: return -1.0
        return kb / 1024.0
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
