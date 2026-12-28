package dev.p2pkit.transport.lan

import dev.p2pkit.core.ConnectionState
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Regression & latency proof for issue #671:
 * Verifies that active OrganizationLan connections incur zero per-frame OS NetworkInterface
 * enumerations on `read()`/`write()`, keeping round-trip latency well below 15 ms across
 * concurrent peers even when the OS snapshot call itself takes 200 ms (simulating Windows JDK 17),
 * while still failing closed on the next watchdog pass when topology becomes invalid.
 */
class OrganizationLanHotPathPerfTest {

    @Test
    fun concurrentOrganizationLanRoundTripsStayUnder15msEvenWith200msOsSnapshots() = runBlocking {
        val watchdogScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val topologyAllowed = AtomicBoolean(true)
        val snapshotCalls = AtomicInteger(0)
        val slowSnapshotReports = AtomicInteger(0)
        val watchdog = SocketPathWatchdog(
            scope = watchdogScope,
            readSnapshot = {
                snapshotCalls.incrementAndGet()
                // Simulate a 200 ms Windows JDK 17 NetworkInterface.getNetworkInterfaces() call.
                Thread.sleep(200)
                topologyAllowed.get()
            },
            onSlowSnapshot = { slowSnapshotReports.incrementAndGet() },
        )

        val peerCount = 16
        val roundTripsPerPeer = 25
        val payload = ByteArray(128) { it.toByte() }
        val server = ServerSocketChannel.open()
        val pairs = mutableListOf<Pair<JvmRawConnection, JvmRawConnection>>()
        val io = JvmLanIo(restricted = true)
        try {
            server.bind(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
            val port = (server.localAddress as InetSocketAddress).port

            repeat(peerCount) {
                val clientChannel = SocketChannel.open(InetSocketAddress(InetAddress.getLoopbackAddress(), port))
                val serverChannel = server.accept()
                clientChannel.socket().tcpNoDelay = true
                serverChannel.socket().tcpNoDelay = true
                val clientConn = JvmRawConnection(
                    socket = clientChannel.socket(),
                    io = io,
                    pathAllowed = null,
                    watchPath = { rejected -> watchdog.register({ it }, rejected) },
                )
                val serverConn = JvmRawConnection(
                    socket = serverChannel.socket(),
                    io = io,
                    pathAllowed = null,
                    watchPath = { rejected -> watchdog.register({ it }, rejected) },
                )
                pairs += clientConn to serverConn
            }

            // Start echo responders and client readers (kept open across the topology-rejection check).
            val echoJobs = pairs.map { (_, serverConn) ->
                launch(Dispatchers.Default) {
                    runCatching {
                        serverConn.read().collect { chunk ->
                            serverConn.write(chunk)
                        }
                    }
                }
            }
            val responseChannels = List(peerCount) { kotlinx.coroutines.channels.Channel<ByteArray>(1) }
            val clientReadJobs = pairs.mapIndexed { index, (clientConn, _) ->
                launch(Dispatchers.Default) {
                    var collected = 0
                    runCatching {
                        clientConn.read().collect { chunk ->
                            collected += chunk.size
                            if (collected >= payload.size) {
                                responseChannels[index].send(ByteArray(collected))
                                collected = 0
                            }
                        }
                    }
                }
            }

            val benchmarkStartNanos = System.nanoTime()
            val perCallMillis = pairs.mapIndexed { index, (clientConn, _) ->
                async(Dispatchers.Default) {
                    val durations = mutableListOf<Double>()
                    repeat(roundTripsPerPeer) {
                        val start = System.nanoTime()
                        clientConn.write(payload)
                        withTimeout(5_000) { responseChannels[index].receive() }
                        durations += (System.nanoTime() - start) / 1_000_000.0
                    }
                    durations
                }
            }.awaitAll().flatten()
            val benchmarkElapsedMs = ((System.nanoTime() - benchmarkStartNanos) / 1_000_000L).coerceAtLeast(1L)

            val totalRoundTrips = peerCount * roundTripsPerPeer
            assertEquals(totalRoundTrips, perCallMillis.size)
            val sorted = perCallMillis.sorted()
            val medianMs = sorted[sorted.size / 2]
            val p95Ms = sorted[(sorted.size * 95) / 100]
            val maxMs = sorted.last()

            // Before #671, 4x 200ms checks per round-trip would take >= 800 ms per RPC.
            // With O(1) watchdog-backed hot-path checks, median stays < 15 ms and p95 < 50 ms even on busy CI.
            assertTrue(
                medianMs < 15.0,
                "Expected median RTT < 15 ms across $peerCount concurrent peers, got median=${medianMs}ms " +
                    "p95=${p95Ms}ms max=${maxMs}ms (snapshots=${snapshotCalls.get()})",
            )
            assertTrue(
                p95Ms < 50.0,
                "Expected p95 RTT < 50 ms across $peerCount concurrent peers, got median=${medianMs}ms " +
                    "p95=${p95Ms}ms max=${maxMs}ms (snapshots=${snapshotCalls.get()})",
            )
            // Zero per-frame snapshots: only periodic 250 ms cohort passes ran (vs 1,600 per-frame scans).
            val maxAllowedSnapshots = (benchmarkElapsedMs / 200L).toInt() + 4
            assertTrue(
                snapshotCalls.get() <= maxAllowedSnapshots,
                "Expected O(1) background cohort snapshots (<= $maxAllowedSnapshots in ${benchmarkElapsedMs}ms), " +
                    "got ${snapshotCalls.get()} for $totalRoundTrips round-trips",
            )
            // All 32 sockets must still be live before the topology flip.
            pairs.forEach { (clientConn, serverConn) ->
                assertEquals(ConnectionState.Connected, clientConn.state.value)
                assertEquals(ConnectionState.Connected, serverConn.state.value)
            }

            // Flip topology to invalid (e.g., VPN came UP): watchdog must close every connection fail-closed.
            topologyAllowed.set(false)
            withTimeout(5_000) {
                pairs.forEach { (clientConn, serverConn) ->
                    clientConn.state.first { it == ConnectionState.Closed }
                    serverConn.state.first { it == ConnectionState.Closed }
                }
            }
            assertTrue(slowSnapshotReports.get() >= 1, "200 ms simulated snapshot must trigger slow-path diagnostic")
            // Any subsequent write on a rejected connection fails closed with IOException.
            val writeError = runCatching { pairs.first().first.write(payload) }.exceptionOrNull()
            assertTrue(writeError is IOException, "Expected IOException after topology rejection, got $writeError")

            clientReadJobs.forEach { it.cancel() }
            responseChannels.forEach { it.close() }
            echoJobs.forEach { it.cancel() }
        } finally {
            pairs.forEach { (clientConn, serverConn) ->
                runCatching { clientConn.close() }
                runCatching { serverConn.close() }
            }
            runCatching { server.close() }
            watchdogScope.cancel()
        }
    }
}
