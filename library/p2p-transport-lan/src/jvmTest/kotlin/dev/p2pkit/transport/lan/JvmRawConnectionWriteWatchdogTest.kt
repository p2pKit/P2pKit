package dev.p2pkit.transport.lan

import dev.p2pkit.core.ConnectionState
import java.io.Closeable
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * 2026-07 P1-15 (CON-14): transport-level coverage for the V0.6-WRITE-TIMEOUT
 * watchdog on the REAL [JvmRawConnection] over a real loopback TCP pair — the
 * f4dd3a9 mechanism previously had only a FakeRawConnection-driven test.
 * Exercised via the AUDIT-2026-07 (CON-14) injectable-timeout seam
 * (production call sites keep the 30 s default; `AndroidRawConnection` is the
 * behavior-parity twin changed in lockstep).
 *
 * Pins the row's three observables for a wedged write: IOException surfaced
 * to the caller, `socket.isClosed`, and `ConnectionState.Closed` — plus the
 * false-positive guard (a draining peer under the same short deadline
 * completes normally and the socket stays open).
 */
class JvmRawConnectionWriteWatchdogTest {

    private class FailingWriteSocket : Socket() {
        override fun getOutputStream(): OutputStream = object : OutputStream() {
            override fun write(value: Int) {
                throw IOException("forced write failure")
            }

            override fun write(bytes: ByteArray, offset: Int, length: Int) {
                throw IOException("forced write failure")
            }
        }
    }

    private class LoopbackPair(
        val server: ServerSocket,
        val local: Socket,
        val remote: Socket
    ) : Closeable {
        override fun close() {
            runCatching { local.close() }
            runCatching { remote.close() }
            runCatching { server.close() }
        }
    }

    /**
     * Small socket buffers on both ends so a multi-megabyte write cannot be
     * absorbed by the kernel: once the peer's receive buffer and our send
     * buffer are full, `OutputStream.write` parks exactly like the field
     * failure mode (peer's TCP receive window wedged).
     */
    private fun openThrottledLoopbackPair(): LoopbackPair {
        val server = ServerSocket()
        server.receiveBufferSize = SMALL_BUFFER_BYTES
        server.bind(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 1)
        val local = Socket()
        local.sendBufferSize = SMALL_BUFFER_BYTES
        local.connect(
            InetSocketAddress(InetAddress.getLoopbackAddress(), server.localPort),
            CONNECT_TIMEOUT_MS
        )
        val remote = server.accept()
        return LoopbackPair(server, local, remote)
    }

    @Test
    fun wedgedWriteTimesOutClosesSocketAndReportsClosed() {
        runBlocking {
            openThrottledLoopbackPair().use { pair ->
                // The remote NEVER reads: the write must park, the watchdog
                // must fire at the injected deadline and close the socket.
                val connection = JvmRawConnection(pair.local, writeTimeoutMillis = SHORT_TIMEOUT_MS)
                val payload = ByteArray(WEDGE_PAYLOAD_BYTES)

                val error = assertFailsWith<IOException>("wedged write must surface an IOException") {
                    withTimeout(TEST_BOUND_MS) { connection.write(payload) }
                }
                assertTrue(
                    error.message.orEmpty().contains("timed out"),
                    "watchdog outcome must be reported as the timeout, not a raw close error " +
                        "(was: ${error.message})"
                )
                assertTrue(pair.local.isClosed, "the watchdog must release the wedged socket fd")
                assertEquals(ConnectionState.Closed, connection.state.value)
            }
        }
    }

    @Test
    fun drainingPeerWriteCompletesWithinInjectedTimeoutAndSocketStaysOpen() {
        runBlocking {
            openThrottledLoopbackPair().use { pair ->
                val connection = JvmRawConnection(pair.local, writeTimeoutMillis = SHORT_TIMEOUT_MS)
                val payload = ByteArray(WEDGE_PAYLOAD_BYTES)

                // A peer that drains keeps the write moving; the watchdog must
                // NOT fire (false-positive guard on the CAS race).
                val drainer = launch(Dispatchers.IO) {
                    val sink = ByteArray(64 * 1024)
                    val input = pair.remote.getInputStream()
                    var total = 0L
                    while (total < payload.size) {
                        val n = input.read(sink)
                        if (n < 0) break
                        total += n
                    }
                }

                withTimeout(TEST_BOUND_MS) { connection.write(payload) }
                drainer.join()

                assertFalse(pair.local.isClosed, "a completed write must leave the socket open")
                assertEquals(ConnectionState.Connected, connection.state.value)
                connection.close()
            }
        }
    }

    @Test
    fun ordinaryWriteFailureClosesSocketAndConnectionState() {
        runBlocking {
            val socket = FailingWriteSocket()
            val connection = JvmRawConnection(socket)

            val error = assertFailsWith<IOException> {
                connection.write(byteArrayOf(1, 2, 3))
            }

            assertEquals("forced write failure", error.message)
            assertTrue(socket.isClosed, "ordinary write failure must release the socket")
            assertEquals(ConnectionState.Closed, connection.state.value)
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun staleWatchdogWakeupCannotAbortSubsequentWrite() = runBlocking {
        val write1Entered = CountDownLatch(1)
        val write1Release = CountDownLatch(1)
        val write2Entered = CountDownLatch(1)
        val write2Release = CountDownLatch(1)
        val write3Entered = CountDownLatch(1)
        val write3Release = CountDownLatch(1)
        val writeCalls = AtomicInteger(0)
        val socket = object : Socket() {
            override fun getOutputStream(): OutputStream = object : OutputStream() {
                override fun write(value: Int) = write(byteArrayOf(value.toByte()), 0, 1)

                override fun write(bytes: ByteArray, offset: Int, length: Int) {
                    when (writeCalls.incrementAndGet()) {
                        1 -> {
                            write1Entered.countDown()
                            check(write1Release.await(TEST_BOUND_MS, TimeUnit.MILLISECONDS)) {
                                "write #1 gate timed out"
                            }
                            if (isClosed) throw IOException("socket closed during write #1")
                        }
                        2 -> {
                            write2Entered.countDown()
                            check(write2Release.await(TEST_BOUND_MS, TimeUnit.MILLISECONDS)) {
                                "write #2 gate timed out"
                            }
                            if (isClosed) throw IOException("socket closed during write #2")
                        }
                        3 -> {
                            write3Entered.countDown()
                            check(write3Release.await(TEST_BOUND_MS, TimeUnit.MILLISECONDS)) {
                                "write #3 gate timed out"
                            }
                            if (isClosed) throw IOException("socket closed during write #3")
                        }
                    }
                }
            }

            override fun close() {
                try {
                    super.close()
                } finally {
                    write1Release.countDown()
                    write2Release.countDown()
                    write3Release.countDown()
                }
            }
        }
        // Drive the watchdog on a dedicated TestCoroutineScheduler under runBlocking so awaiting
        // real Dispatchers.Default/IO writes never lets runTest auto-advance virtual time early.
        val watchdogScheduler = TestCoroutineScheduler()
        val watchdogScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(watchdogScheduler))
        val connection = SocketRawConnection(
            socket = socket,
            writeTimeoutMillis = 50L,
            connectionScopeForTest = watchdogScope,
            setupDispatcher = Dispatchers.IO,
            readDispatcher = Dispatchers.IO,
            writeDispatcher = Dispatchers.IO,
            pathAllowed = null,
            outboundRoute = null,
            watchPath = null,
            logConn = {},
            logFrame = { _, _, _ -> },
            nanoTime = { watchdogScheduler.currentTime * 1_000_000L },
        )
        try {
            // Write #1 arms the watchdog for generation 1 (deadline = 50ms).
            val write1 = async(Dispatchers.Default) { connection.write(byteArrayOf(1)) }
            assertTrue(write1Entered.await(TEST_BOUND_MS, TimeUnit.MILLISECONDS))
            watchdogScheduler.runCurrent()

            // Write #1 finishes at t = 40ms, then Write #2 starts (generation 2, deadline = 90ms)
            // while Write #1's watchdog delay is still pending for t = 50ms.
            watchdogScheduler.advanceTimeBy(40L)
            watchdogScheduler.runCurrent()
            write1Release.countDown()
            withTimeout(TEST_BOUND_MS) { write1.await() }

            val write2 = async(Dispatchers.Default) { connection.write(byteArrayOf(2)) }
            assertTrue(write2Entered.await(TEST_BOUND_MS, TimeUnit.MILLISECONDS))

            // Write #1's stale watchdog fires at t = 50ms while Write #2 is WRITE_INFLIGHT.
            // Checking generation + writeState atomically under watchdogLock must not abort Write #2.
            watchdogScheduler.advanceTimeBy(10L)
            watchdogScheduler.runCurrent()
            assertFalse(socket.isClosed, "stale watchdog from Write #1 must not close Write #2's socket")
            assertEquals(ConnectionState.Connected, connection.state.value)
            assertFalse(write2.isCompleted)

            write2Release.countDown()
            withTimeout(TEST_BOUND_MS) { write2.await() }
            assertFalse(socket.isClosed)
            assertEquals(ConnectionState.Connected, connection.state.value)

            // Write #3 starts at t = 50ms (deadline = 100ms). Write #2's stale wakeup at t = 90ms
            // must leave Write #3 alive, and Write #3's own deadline at t = 100ms must still fire.
            val write3 = async(Dispatchers.Default) { runCatching { connection.write(byteArrayOf(3)) } }
            assertTrue(write3Entered.await(TEST_BOUND_MS, TimeUnit.MILLISECONDS))

            watchdogScheduler.advanceTimeBy(40L)
            watchdogScheduler.runCurrent()
            assertFalse(socket.isClosed, "stale watchdog from Write #2 must not close Write #3's socket")
            assertEquals(ConnectionState.Connected, connection.state.value)

            watchdogScheduler.advanceTimeBy(10L)
            watchdogScheduler.runCurrent()
            val error = assertIs<IOException>(withTimeout(TEST_BOUND_MS) { write3.await() }.exceptionOrNull())
            assertTrue(error.message.orEmpty().contains("timed out"))
            assertTrue(socket.isClosed)
            assertEquals(ConnectionState.Closed, connection.state.value)
        } finally {
            write1Release.countDown()
            write2Release.countDown()
            write3Release.countDown()
            connection.close()
            watchdogScope.cancel()
        }
    }

    private companion object {
        const val CONNECT_TIMEOUT_MS = 5_000
        const val TEST_BOUND_MS = 30_000L

        /** Injected watchdog deadline — long enough for a draining peer, short enough to test. */
        const val SHORT_TIMEOUT_MS = 1_500L

        /** Kernel-buffer hint keeping the unread backlog far below the payload size. */
        const val SMALL_BUFFER_BYTES = 16 * 1024

        /** Comfortably exceeds both kernel buffers even if the OS inflates the hints. */
        const val WEDGE_PAYLOAD_BYTES = 8 * 1024 * 1024
    }
}
