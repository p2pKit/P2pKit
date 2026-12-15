package dev.p2pkit.transport.lan

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.ExplicitSecurityRisk
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.P2pSessionProfile
import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerAdmissionController
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.dsl.jvmSecureIdentityStore
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.durableFileDestination
import dev.p2pkit.core.transfer.sendFile
import java.io.File
import java.lang.management.ManagementFactory
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * High-volume throughput, latency, memory/GC, and concurrency-ceiling benchmark suite.
 *
 * Gated behind `-Dp2pkit.stress.enabled=true` so standard unit-test runs remain fast while
 * `.github/workflows/stress-qualification.yml` executes the full multi-hundred-MiB, 1 GiB,
 * and 64 -> 128 -> 256 -> saturation concurrency ramp on `ubuntu-24.04`.
 */
@OptIn(ExplicitSecurityRisk::class)
class ThroughputAndScalingStressTest {

    private fun stressEnabled(): Boolean =
        System.getProperty("p2pkit.stress.enabled")?.equals("true", ignoreCase = true) == true ||
            System.getenv("P2PKIT_STRESS_ENABLED")?.equals("true", ignoreCase = true) == true

    @Test
    fun benchmarkSha256AndSecureV2ThroughputAndDurableFileTransfers() = runBlocking {
        if (!stressEnabled()) return@runBlocking
        val reportDir = reportDirectory()
        val outFile = File(reportDir, "data-plane-benchmarks.txt").apply { writeText("") }
        fun emitLine(line: String) {
            outFile.appendText(line + "\n")
            System.err.println(line)
        }

        // 1. SHA-256 256 MiB streaming throughput
        run {
            val block = ByteArray(1024 * 1024) { (it * 13).toByte() }
            val totalBytes = 256L * 1024L * 1024L
            val gcBefore = gcSnapshot()
            val startNs = System.nanoTime()
            val md = MessageDigest.getInstance("SHA-256")
            repeat(256) { md.update(block) }
            val digestHex = md.digest().joinToString("") { "%02x".format(it) }
            val elapsedSec = (System.nanoTime() - startNs) / 1e9
            val mbps = (totalBytes / (1024.0 * 1024.0)) / elapsedSec
            val gcDelta = gcSnapshot() - gcBefore
            val fmt = "BENCH sha256_256mib mb_per_s=%.2f elapsed_s=%.3f " +
                "gc_count=%d gc_ms=%d heap_mib=%.1f rss_hwm_mib=%.1f sha=%s"
            emitLine(
                fmt.format(
                    mbps,
                    elapsedSec,
                    gcDelta.first,
                    gcDelta.second,
                    usedHeapMiB(),
                    rssHwmMiB(),
                    digestHex.take(16)
                )
            )
        }

        // 2. Live secure-v2 Noise AEAD messaging throughput + per-message p50/p95/p99 latency
        val backend = JvmDeterministicDiscoveryTestBackend()
        val appId = AppId("p2pkit-stress-${System.currentTimeMillis()}")
        val alice = newKit(appId, "StressAlice", backend)
        val bob = newKit(appId, "StressBob", backend)
        try {
            alice.startAdvertising()
            alice.startDiscovery()
            bob.startAdvertising()
            bob.startDiscovery()

            val bobPeer = withTimeout(30_000) {
                alice.peers.first { it.any { p -> p.name == "StressBob" } }.first { it.name == "StressBob" }
            }
            val inReady = CompletableDeferred<Unit>()
            val inDef = async {
                bob.incomingSessions.onSubscription { inReady.complete(Unit) }.first()
            }
            inReady.await()
            val outSession = withTimeout(30_000) { alice.connect(bobPeer) }
            val inSession = withTimeout(30_000) { inDef.await() }

            // Measure 128 MiB of 64 KiB encrypted secure-v2 binary messages (2048 messages)
            run {
                val msgCount = 2048
                val msgSize = 64 * 1024
                val payload = ByteArray(msgSize) { (it * 29).toByte() }
                val latenciesMs = DoubleArray(msgCount)
                val rxReady = CompletableDeferred<Unit>()
                val rxDone = CompletableDeferred<Long>()
                val rxJob = launch(Dispatchers.Default) {
                    var received = 0
                    var bytes = 0L
                    inSession.incoming.onSubscription { rxReady.complete(Unit) }.collect { msg ->
                        if (msg is P2pMessage.Binary) {
                            bytes += msg.bytes.size
                            received += 1
                            if (received == msgCount) {
                                rxDone.complete(bytes)
                            }
                        }
                    }
                }
                rxReady.await()
                val gcBefore = gcSnapshot()
                val totalStart = System.nanoTime()
                for (i in 0 until msgCount) {
                    val t0 = System.nanoTime()
                    outSession.send(P2pMessage.Binary(payload))
                    latenciesMs[i] = (System.nanoTime() - t0) / 1e6
                }
                val totalRxBytes = withTimeout(120_000) { rxDone.await() }
                val totalSec = (System.nanoTime() - totalStart) / 1e9
                rxJob.cancel()
                val gcDelta = gcSnapshot() - gcBefore
                latenciesMs.sort()
                val mbps = (totalRxBytes / (1024.0 * 1024.0)) / totalSec
                val fmt = "BENCH secure_v2_aead_128mib mb_per_s=%.2f elapsed_s=%.3f " +
                    "p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f gc_count=%d gc_ms=%d heap_mib=%.1f rss_hwm_mib=%.1f"
                emitLine(
                    fmt.format(
                        mbps,
                        totalSec,
                        percentile(latenciesMs, 50.0),
                        percentile(latenciesMs, 95.0),
                        percentile(latenciesMs, 99.0),
                        gcDelta.first,
                        gcDelta.second,
                        usedHeapMiB(),
                        rssHwmMiB()
                    )
                )
            }

            // 3. Streaming durable file transfers: 256 MiB and 1 GiB
            for (sizeMiB in listOf(256, 1024)) {
                val tmpDir = Files.createTempDirectory("p2pkit-stress-file-${sizeMiB}m-").toFile()
                try {
                    val srcFile = File(tmpDir, "src-${sizeMiB}m.bin")
                    val dstFile = File(tmpDir, "dst-${sizeMiB}m.bin")
                    val block = ByteArray(1024 * 1024) { ((it * 37) and 0xFF).toByte() }
                    srcFile.outputStream().buffered(1024 * 1024).use { out ->
                        repeat(sizeMiB) { out.write(block) }
                    }

                    val gcBefore = gcSnapshot()
                    val t0 = System.nanoTime()
                    val tx = outSession.sendFile(srcFile)
                    val offer = withTimeout(60_000) {
                        inSession.pendingFileOffers.first { it.isNotEmpty() }.first()
                    }
                    val rx = offer.accept(durableFileDestination(dstFile))
                    val txFinal = withTimeout(300_000) {
                        tx.state.first { it is FileTransferState.Completed || it is FileTransferState.Failed }
                    }
                    val rxFinal = withTimeout(300_000) {
                        rx.state.first { it is FileTransferState.Completed || it is FileTransferState.Failed }
                    }
                    val elapsedSec = (System.nanoTime() - t0) / 1e9
                    val gcDelta = gcSnapshot() - gcBefore
                    assertIs<FileTransferState.Completed>(txFinal)
                    assertIs<FileTransferState.Completed>(rxFinal)
                    assertEquals(srcFile.length(), dstFile.length())
                    val mbps = sizeMiB.toDouble() / elapsedSec
                    val fmt = "BENCH durable_file_${sizeMiB}mib mb_per_s=%.2f elapsed_s=%.3f " +
                        "gc_count=%d gc_ms=%d heap_mib=%.1f rss_hwm_mib=%.1f"
                    emitLine(
                        fmt.format(
                            mbps,
                            elapsedSec,
                            gcDelta.first,
                            gcDelta.second,
                            usedHeapMiB(),
                            rssHwmMiB()
                        )
                    )
                } finally {
                    tmpDir.deleteRecursively()
                }
            }
        } finally {
            runCatching { withTimeout(15_000) { alice.stop() } }
            runCatching { withTimeout(15_000) { bob.stop() } }
        }
    }

    @Test
    fun rampConcurrentPeersToFindScalingCeilingAndVerifyCleanTeardown() = runBlocking {
        if (!stressEnabled()) return@runBlocking
        val reportDir = reportDirectory()
        val outFile = File(reportDir, "concurrency-ramp.txt").apply { writeText("") }
        fun emitLine(line: String) {
            outFile.appendText(line + "\n")
            System.err.println(line)
        }
        val tiers = listOf(
            "ordinary" to 64,
            "ordinary_sat" to 72,
            "profiled256" to 64,
            "profiled256" to 128,
            "profiled256" to 256,
            "profiled256_sat" to 272
        )

        for ((modeName, tier) in tiers) {
            val isProfiled = modeName.startsWith("profiled256")
            val fdsBefore = openFdCount()
            val backend = JvmDeterministicDiscoveryTestBackend()
            val appId = AppId("p2pkit-ramp-$modeName-$tier-${System.currentTimeMillis()}")
            val hostProfile = if (isProfiled) {
                P2pSessionProfile(
                    admission = PeerAdmissionController { PeerAdmission.Trusted },
                    payloadBudget = PayloadBudget(64L * 1024L * 1024L),
                    maxTrustedSessions = 256
                )
            } else {
                null
            }
            val host = newKit(appId, "RampHost-$tier", backend, role = LanRole.Host, profile = hostProfile)
            val clients = mutableListOf<P2pKit>()
            val sessions = mutableListOf<P2pSession>()
            try {
                host.startAdvertising()
                host.startDiscovery()
                val hostSubscribed = ConcurrentHashMap<PeerId, CompletableDeferred<Unit>>()
                val incomingJob = launch(Dispatchers.Default, start = CoroutineStart.UNDISPATCHED) {
                    host.incomingSessions.collect { incoming ->
                        launch(Dispatchers.Default, start = CoroutineStart.UNDISPATCHED) {
                            incoming.incoming
                                .onSubscription {
                                    hostSubscribed.computeIfAbsent(incoming.peer.id) {
                                        CompletableDeferred()
                                    }.complete(Unit)
                                }
                                .collect { msg ->
                                    when (msg) {
                                        is P2pMessage.Text ->
                                            runCatching { incoming.send(P2pMessage.Text("ack:${msg.value}")) }
                                        is P2pMessage.Binary ->
                                            runCatching {
                                                val text = msg.bytes.decodeToString()
                                                incoming.send(P2pMessage.Binary("ack:$text".encodeToByteArray()))
                                            }
                                    }
                                }
                        }
                    }
                }

                val gcBefore = gcSnapshot()
                val tierStart = System.nanoTime()
                val connectLatencies = DoubleArray(tier)
                var succeeded = 0
                var failed = 0
                val errors = mutableMapOf<String, Int>()

                // Connect in bounded batches of 2 from 127.0.0.1 to stay within
                // PerSourceAdmissionLimiter (MAX_PRE_HANDSHAKE_CONNECTIONS_PER_SOURCE = 2/IP)
                // while keeping all `tier` established sessions simultaneously active.
                for (batchStart in 0 until tier step 2) {
                    val batchEnd = minOf(tier, batchStart + 2)
                    val batchResults = coroutineScope {
                        (batchStart until batchEnd).map { idx ->
                            async(Dispatchers.Default) {
                                val clientProfile = if (isProfiled) {
                                    P2pSessionProfile(
                                        admission = PeerAdmissionController { PeerAdmission.Trusted },
                                        payloadBudget = PayloadBudget(4L * 1024L * 1024L),
                                        maxTrustedSessions = 4
                                    )
                                } else {
                                    null
                                }
                                val c = newKit(
                                    appId,
                                    "Client-$tier-$idx",
                                    backend,
                                    role = LanRole.DialOnly,
                                    profile = clientProfile
                                )
                                synchronized(clients) { clients += c }
                                val t0 = System.nanoTime()
                                val res = runCatching {
                                    withTimeout(10_000) {
                                        c.startDiscovery()
                                        val hostPeer = c.peers
                                            .first { list -> list.any { it.name == "RampHost-$tier" } }
                                            .first { it.name == "RampHost-$tier" }
                                        val s = c.connect(hostPeer)
                                        val admittedDef = hostSubscribed.computeIfAbsent(c.localPeerId) {
                                            CompletableDeferred()
                                        }
                                        val closedWatcher = launch(Dispatchers.Default) {
                                            val st = s.state.first {
                                                it == ConnectionState.Closed || it == ConnectionState.Failed
                                            }
                                            admittedDef.completeExceptionally(
                                                IllegalStateException("CapacityRejected:$st")
                                            )
                                        }
                                        try {
                                            admittedDef.await()
                                        } finally {
                                            closedWatcher.cancel()
                                        }
                                        val ready = CompletableDeferred<Unit>()
                                        val replyDef = async {
                                            s.incoming.onSubscription { ready.complete(Unit) }.first()
                                        }
                                        try {
                                            ready.await()
                                            if (isProfiled) {
                                                s.send(P2pMessage.Binary("ping-$idx".encodeToByteArray()))
                                                val reply = replyDef.await()
                                                assertIs<P2pMessage.Binary>(reply)
                                                assertEquals("ack:ping-$idx", reply.bytes.decodeToString())
                                            } else {
                                                s.send(P2pMessage.Text("ping-$idx"))
                                                val reply = replyDef.await()
                                                assertIs<P2pMessage.Text>(reply)
                                                assertEquals("ack:ping-$idx", reply.value)
                                            }
                                        } finally {
                                            replyDef.cancel()
                                        }
                                        s
                                    }
                                }
                                Triple(idx, (System.nanoTime() - t0) / 1e6, res)
                            }
                        }.awaitAll()
                    }
                    for ((idx, latMs, res) in batchResults) {
                        connectLatencies[idx] = latMs
                        res.onSuccess { s ->
                            succeeded += 1
                            sessions += s
                        }.onFailure { err ->
                            failed += 1
                            val key = if (err.message?.startsWith("CapacityRejected") == true) {
                                "CapacityRejected"
                            } else {
                                err::class.simpleName ?: "Throwable"
                            }
                            errors[key] = (errors[key] ?: 0) + 1
                        }
                    }
                }

                // Simultaneous echo wave across every currently active session.
                val waveLatencies = DoubleArray(sessions.size)
                var waveOk = 0
                if (sessions.isNotEmpty()) {
                    val waveResults = coroutineScope {
                        sessions.mapIndexed { idx, s ->
                            async(Dispatchers.Default) {
                                val t0 = System.nanoTime()
                                val ok = runCatching {
                                    withTimeout(15_000) {
                                        val ready = CompletableDeferred<Unit>()
                                        val replyDef = async {
                                            s.incoming.onSubscription { ready.complete(Unit) }.first()
                                        }
                                        try {
                                            ready.await()
                                            if (isProfiled) {
                                                s.send(P2pMessage.Binary("wave-$idx".encodeToByteArray()))
                                                val reply = replyDef.await()
                                                assertIs<P2pMessage.Binary>(reply)
                                                assertEquals("ack:wave-$idx", reply.bytes.decodeToString())
                                            } else {
                                                s.send(P2pMessage.Text("wave-$idx"))
                                                val reply = replyDef.await()
                                                assertIs<P2pMessage.Text>(reply)
                                                assertEquals("ack:wave-$idx", reply.value)
                                            }
                                        } finally {
                                            replyDef.cancel()
                                        }
                                    }
                                }.isSuccess
                                Triple(idx, (System.nanoTime() - t0) / 1e6, ok)
                            }
                        }.awaitAll()
                    }
                    for ((idx, latMs, ok) in waveResults) {
                        waveLatencies[idx] = latMs
                        if (ok) waveOk += 1
                    }
                }

                val totalSec = (System.nanoTime() - tierStart) / 1e9
                val threadsPeak = ManagementFactory.getThreadMXBean().threadCount
                val fdsPeak = openFdCount()
                val heapPeak = usedHeapMiB()
                val rssPeak = rssHwmMiB()
                val gcDelta = gcSnapshot() - gcBefore

                // Clean teardown of all clients & host
                coroutineScope {
                    clients.map { c ->
                        async(Dispatchers.Default) { runCatching { withTimeout(10_000) { c.stop() } } }
                    }.awaitAll()
                }
                incomingJob.cancel()
                runCatching { withTimeout(15_000) { host.stop() } }
                delay(500)
                val fdsAfter = openFdCount()
                val remainingHostSessions = host.sessions.value.size

                connectLatencies.sort()
                waveLatencies.sort()
                val fmt = "RAMP mode=%s tier=%d ok=%d fail=%d wave_ok=%d elapsed_s=%.2f " +
                    "p50_ms=%.1f p95_ms=%.1f p99_ms=%.1f wave_p50_ms=%.1f wave_p95_ms=%.1f wave_p99_ms=%.1f " +
                    "threads_peak=%d fds_before=%d fds_peak=%d fds_after=%d host_sessions_after=%d " +
                    "heap_mib=%.1f rss_hwm_mib=%.1f gc_count=%d gc_ms=%d errors=%s"
                emitLine(
                    fmt.format(
                        modeName,
                        tier,
                        succeeded,
                        failed,
                        waveOk,
                        totalSec,
                        percentile(connectLatencies, 50.0),
                        percentile(connectLatencies, 95.0),
                        percentile(connectLatencies, 99.0),
                        percentile(waveLatencies, 50.0),
                        percentile(waveLatencies, 95.0),
                        percentile(waveLatencies, 99.0),
                        threadsPeak,
                        fdsBefore,
                        fdsPeak,
                        fdsAfter,
                        remainingHostSessions,
                        heapPeak,
                        rssPeak,
                        gcDelta.first,
                        gcDelta.second,
                        errors.entries.joinToString(",") { "${it.key}:${it.value}" }.ifEmpty { "none" }
                    )
                )
                assertEquals(0, remainingHostSessions, "Host must have 0 sessions after teardown at tier=$tier")
            } finally {
                clients.forEach { runCatching { withTimeout(5_000) { it.stop() } } }
                runCatching { withTimeout(10_000) { host.stop() } }
            }
        }
    }

    private fun newKit(
        appId: AppId,
        name: String,
        backend: JvmTestDiscoveryBackend,
        role: LanRole = LanRole.Host,
        profile: P2pSessionProfile? = null
    ): P2pKit =
        P2pKit.create {
            this.appId = appId
            deviceName = name
            sessionProfile = profile
            jvmSecureIdentityStore(InMemoryTestJvmSecureIdentityStore())
            security {
                mode = SecurityMode.AuthenticatedV2(PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp)
            }
            keepAlive {
                pingIntervalMillis = 60_000
                timeoutMillis = 120_000
            }
            transports {
                register(JvmDeterministicLanTestFactory(backend, role = role))
            }
        }

    private fun reportDirectory(): File {
        val path = System.getProperty("p2pkit.stress.reportDir")
            ?: System.getenv("P2PKIT_STRESS_REPORT_DIR")
            ?: "build/reports/stress"
        val dir = File(path)
        dir.mkdirs()
        return dir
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

    private fun rssHwmMiB(): Double {
        val status = File("/proc/self/status")
        if (!status.isFile) return -1.0
        val line = runCatching {
            status.readLines().firstOrNull { it.startsWith("VmHWM:") }
        }.getOrNull() ?: return -1.0
        val kb = line.substringAfter("VmHWM:").trim().split(" ").firstOrNull()?.toDoubleOrNull() ?: return -1.0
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
}
