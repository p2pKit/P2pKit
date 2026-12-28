package dev.p2pkit.transport.lan

import dev.p2pkit.core.ConnectionState
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Socket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame

@OptIn(ExperimentalCoroutinesApi::class)
class JvmRawConnectionPathWatchTest {
    private class OwnedSocket : Socket() {
        val bytes = ByteArrayOutputStream()
        var closes = 0
        override fun getOutputStream() = bytes
        override fun getInputStream() = ByteArrayInputStream(byteArrayOf(1))
        override fun close() { closes++; super.close() }
    }

    @Test fun aHealthyBackgroundObservationCannotAuthorizeALaterProhibitedWrite() = runTest {
        val socket = OwnedSocket()
        var removed = 0
        val connection = JvmRawConnection(socket, pathAllowed = { false },
            watchPath = { SocketPathWatch { removed++ } })
        assertFailsWith<IOException> { connection.write(byteArrayOf(1, 2, 3)) }
        assertEquals(0, socket.bytes.size())
        assertEquals(ConnectionState.Closed, connection.state.value)
        connection.close()
        assertEquals(1, removed)
        assertEquals(1, socket.closes)
    }

    @Test fun changedPathAfterAReadCannotDeliverBytesBasedOnAnEarlierHealthyWatchdog() = runTest {
        val socket = OwnedSocket()
        var checks = 0
        val connection = JvmRawConnection(socket, pathAllowed = { ++checks == 1 },
            watchPath = { SocketPathWatch {} })
        var delivered = 0
        assertFailsWith<IOException> { connection.read().collect { delivered += it.size } }
        assertEquals(0, delivered)
        assertEquals(ConnectionState.Closed, connection.state.value)
        connection.close()
        assertEquals(1, socket.closes)
    }

    @Test fun immediateWatchdogRejectionDuringRegistrationStillRetiresItsOriginalWatch() = runTest {
        val socket = OwnedSocket()
        var removed = 0
        val connection = JvmRawConnection(socket, pathAllowed = { true }, watchPath = { reject ->
            reject() // Before the constructor has received the registration.
            SocketPathWatch { removed++ }
        })
        connection.close()
        assertEquals(ConnectionState.Closed, connection.state.value)
        assertEquals(1, removed)
        assertEquals(1, socket.closes)
    }

    @Test fun watchdogStartupFailureCannotAbandonTheOriginalSocket() {
        val socket = OwnedSocket()
        assertFailsWith<IOException> {
            JvmRawConnection(socket, pathAllowed = { true }, watchPath = { throw IOException("synthetic startup") })
        }
        assertEquals(1, socket.closes)
    }

    @Test fun watchdogCleanupFailureStillReleasesTheSocketAndRemainsObservable() = runTest {
        val socket = OwnedSocket()
        val original = IOException("synthetic watch retirement failure")
        val connection = JvmRawConnection(socket, pathAllowed = { true },
            watchPath = { SocketPathWatch { throw original } })
        repeat(2) { assertSame(original, assertFailsWith<IOException> { connection.close() }) }
        assertEquals(1, socket.closes)
    }

    @Test fun writeChecksPathAllowedExactlyOncePerWrite() = runTest {
        val socket = OwnedSocket()
        var checks = 0
        val connection = JvmRawConnection(
            socket,
            pathAllowed = {
                checks++
                true
            },
            watchPath = { SocketPathWatch {} },
        )
        repeat(10) { connection.write(byteArrayOf(1, 2, 3)) }
        assertEquals(10, checks, "write() must not perform duplicate back-to-back path checks")
        connection.close()
    }

    @Test fun staleWatchdogRegistrationFailsHotPathWriteClosedWithoutPerFrameSnapshot() = runTest {
        val socket = OwnedSocket()
        var nowNanos = 0L
        var snapshotCalls = 0
        val dispatcher = StandardTestDispatcher(testScheduler)
        val watchdog = SocketPathWatchdog(
            scope = backgroundScope,
            nanoTime = { nowNanos },
            maxStalenessNanos = 3_000_000_000L,
            readSnapshot = {
                snapshotCalls++
                true
            },
        )
        val connection = SocketRawConnection(
            socket = socket,
            writeTimeoutMillis = 30_000L,
            connectionScopeForTest = backgroundScope,
            setupDispatcher = dispatcher,
            readDispatcher = dispatcher,
            writeDispatcher = dispatcher,
            pathAllowed = null,
            outboundRoute = null,
            watchPath = { rejected -> watchdog.register({ it }, rejected) },
            logConn = {},
            logFrame = { _, _, _ -> },
            nanoTime = { nowNanos },
        )
        repeat(20) { connection.write(byteArrayOf(42)) }
        assertEquals(0L, testScheduler.currentTime)
        assertEquals(0, snapshotCalls, "Hot-path writes must never trigger OS snapshot enumeration")

        // Advancing past staleness bound without a completed watchdog refresh fails closed immediately.
        nowNanos = 3_001_000_000L
        assertFailsWith<IOException> { connection.write(byteArrayOf(99)) }
        assertEquals(ConnectionState.Closed, connection.state.value)
        connection.close()
    }

    @Test fun slowPathDiagnosticsEmitAt100msAndThrottle() = runTest {
        val socket = OwnedSocket()
        var nowNanos = 1_000_000_000L
        val slowLogs = mutableListOf<String>()
        val connection = JvmRawConnection(
            socket,
            pathAllowed = {
                nowNanos += 125_000_000L
                true
            },
            watchPath = { SocketPathWatch {} },
            nanoTime = { nowNanos },
            logSlowPath = { slowLogs += it },
        )
        connection.write(byteArrayOf(1))
        connection.write(byteArrayOf(2))
        assertEquals(1, slowLogs.size, "Repeated slow checks within 5s must be throttled")
        assertEquals("slow path-check elapsed=125ms", slowLogs.single())

        nowNanos += 5_000_000_000L
        connection.write(byteArrayOf(3))
        assertEquals(2, slowLogs.size, "Slow check must log again after 5s throttle window")
        connection.close()
    }
}
