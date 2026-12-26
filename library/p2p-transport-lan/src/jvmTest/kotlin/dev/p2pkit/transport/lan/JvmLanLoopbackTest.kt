package dev.p2pkit.transport.lan

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.ExplicitSecurityRisk
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.dsl.jvmSecureIdentityStore
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.durableFileDestination
import dev.p2pkit.core.transfer.sendFile
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.security.MessageDigest
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Integration test: two [P2pKit] instances on `127.0.0.1`, both using the
 * real JVM LAN data transport, discover each other via deterministic
 * production-parser callbacks, and exchange messages over real TCP.
 *
 * The test exercises real TCP, secure-v2, message, and durable-transfer paths.
 * Real multicast remains a physical/hostile-network validation because hosted
 * macOS networks do not reliably reflect mDNS. Production discovery remains
 * JmDNS-only; the callback backend implementation is test-source-only.
 */
@OptIn(ExplicitSecurityRisk::class)
@Suppress("DEPRECATION")
class JvmLanLoopbackTest {

    private val unique = "p2pkit-itest-${System.currentTimeMillis()}"
    private val discoveryBackend = JvmDeterministicDiscoveryTestBackend()

    private fun newKit(name: String): P2pKit = diagnostics.create { recording ->
        P2pKit.create {
            logger = recording
            appId = AppId(unique)
            deviceName = name
            jvmSecureIdentityStore(InMemoryTestJvmSecureIdentityStore())
            security {
                mode = SecurityMode.AuthenticatedV2(
                    PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                )
            }
            keepAlive {
                pingIntervalMillis = 60_000
                timeoutMillis = 120_000
            }
            transports {
                register(JvmDeterministicLanTestFactory(discoveryBackend))
            }
        }
    }

    private val diagnostics = KitTestDiagnostics()

    @AfterTest
    fun teardown() {
        runBlocking {
            diagnostics.finish {
                tempFiles.forEach { runCatching { it.delete() } }
                tempFiles.clear()
            }
        }
    }

    /** Each kit has its own in-memory secure identity store, independent of user.home. */
    private suspend fun startAndAdvertise(name: String): P2pKit {
        val kit = newKit(name)
        kit.startAdvertising()
        kit.startDiscovery()
        return kit
    }

    @Test
    fun twoKitsDiscoverEachOtherAndExchangeText() {
        runBlocking {
            val alice = startAndAdvertise("Alice")
            val bob = startAndAdvertise("Bob")

            val bobAsSeenByAlice = withTimeout(DISCOVERY_TIMEOUT_MS) {
                alice.peers.first { peers -> peers.any { it.name == "Bob" } }
                    .first { it.name == "Bob" }
            }

            val outgoingDeferred = async { alice.connect(bobAsSeenByAlice) }
            val incomingSession = withTimeout(HANDSHAKE_TIMEOUT_MS) { bob.incomingSessions.first() }
            val outgoing = withTimeout(HANDSHAKE_TIMEOUT_MS) { outgoingDeferred.await() }

            assertEquals("Alice", incomingSession.peer.name)
            assertEquals("Bob", outgoing.peer.name)

            // Alice → Bob text
            val ready = CompletableDeferred<Unit>()
            val received = async {
                incomingSession.incoming.onSubscription { ready.complete(Unit) }.first()
            }
            ready.await()
            outgoing.send(P2pMessage.Text("hi from Alice"))
            val msg = assertIs<P2pMessage.Text>(withTimeout(MESSAGE_TIMEOUT_MS) { received.await() })
            assertEquals("hi from Alice", msg.value)
        }
    }

    @Test
    fun largeBinaryPayloadRoundTripsOverTcp() {
        runBlocking {
            val alice = startAndAdvertise("Alice")
            val bob = startAndAdvertise("Bob")

            val bobAsSeenByAlice = withTimeout(DISCOVERY_TIMEOUT_MS) {
                alice.peers.first { peers -> peers.any { it.name == "Bob" } }
                    .first { it.name == "Bob" }
            }
            val outgoingDeferred = async { alice.connect(bobAsSeenByAlice) }
            val incomingSession = withTimeout(HANDSHAKE_TIMEOUT_MS) { bob.incomingSessions.first() }
            val outgoing = withTimeout(HANDSHAKE_TIMEOUT_MS) { outgoingDeferred.await() }

            // 200 KB — well over the default 64 KB chunk size, so this also
            // exercises chunking + reassembly over a real TCP socket.
            val payload = ByteArray(200 * 1024) { (it and 0xFF).toByte() }

            val ready = CompletableDeferred<Unit>()
            val received = async {
                outgoing.incoming.onSubscription { ready.complete(Unit) }.first()
            }
            ready.await()
            incomingSession.send(P2pMessage.Binary(payload))
            val bin = assertIs<P2pMessage.Binary>(withTimeout(MESSAGE_TIMEOUT_MS) { received.await() })
            assertContentEquals(payload, bin.bytes)
        }
    }

    @Test
    fun fileTransferRoundTripsOverTcpWithMatchingHash() {
        runBlocking {
            val alice = startAndAdvertise("Alice")
            val bob = startAndAdvertise("Bob")

            val bobAsSeenByAlice = withTimeout(DISCOVERY_TIMEOUT_MS) {
                alice.peers.first { peers -> peers.any { it.name == "Bob" } }
                    .first { it.name == "Bob" }
            }
            val outgoingDeferred = async { alice.connect(bobAsSeenByAlice) }
            val incomingSession = withTimeout(HANDSHAKE_TIMEOUT_MS) { bob.incomingSessions.first() }
            val outgoing = withTimeout(HANDSHAKE_TIMEOUT_MS) { outgoingDeferred.await() }

            // 5 MiB temp file with reproducible content so the receiver-side
            // hash check is deterministic.
            val srcFile = Files.createTempFile("p2pkit-itest-src-", ".bin").toFile()
            tempFiles.add(srcFile)
            val dstFile = Files.createTempFile("p2pkit-itest-dst-", ".bin").toFile()
            tempFiles.add(dstFile)

            val random = java.util.Random(20260516L)
            val totalBytes = 5L * 1024 * 1024
            val payloadHashHex = computeHash(srcFile.also { f ->
                f.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    var written = 0L
                    while (written < totalBytes) {
                        val want = minOf(buf.size.toLong(), totalBytes - written).toInt()
                        random.nextBytes(buf)
                        out.write(buf, 0, want)
                        written += want
                    }
                }
            })

            // Subscribe to incomingFiles BEFORE the sender opens the offer.
            val offerReady = CompletableDeferred<Unit>()
            val offerDeferred = async {
                incomingSession.incomingFiles.onSubscription { offerReady.complete(Unit) }.first()
            }
            offerReady.await()

            val transfer = outgoing.sendFile(srcFile).also {
                val offer = withTimeout(MESSAGE_TIMEOUT_MS) { offerDeferred.await() }
                val incomingTransfer = offer.accept(durableFileDestination(dstFile))
                val senderFinal = withTimeout(FILE_TRANSFER_TIMEOUT_MS) {
                    it.state.first { s ->
                        s is FileTransferState.Completed || s is FileTransferState.Failed
                    }
                }
                val receiverFinal = withTimeout(FILE_TRANSFER_TIMEOUT_MS) {
                    incomingTransfer.state.first { s ->
                        s is FileTransferState.Completed || s is FileTransferState.Failed
                    }
                }
                assertIs<FileTransferState.Completed>(senderFinal)
                assertIs<FileTransferState.Completed>(receiverFinal)
            }
            assertEquals(srcFile.length(), transfer.bytesTransferred.value)
            assertEquals(srcFile.length(), dstFile.length())
            assertEquals(payloadHashHex, computeHash(dstFile))
        }
    }

    /**
     * AUDIT-2026-06 fd-leak fix: a remote-initiated disconnect must close the
     * LOCAL socket fd, not just flip the connection state to Closed.
     *
     * The public P2pKit harness cannot reach the underlying [java.net.Socket]
     * (sessions wrap the raw connection privately), so this test drives
     * [JvmRawConnection] directly over a real loopback TCP pair — that is the
     * exact object the fix lives in, and `socket.isClosed` is the direct
     * observable. Pre-fix, the read loop set state to Closed without closing
     * the socket, and close() early-returned on Closed, leaking the fd.
     */
    @Test
    fun remoteDisconnectClosesLocalSocketFd() {
        runBlocking {
            val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
            try {
                val localSocket = Socket()
                localSocket.connect(
                    InetSocketAddress(InetAddress.getLoopbackAddress(), server.localPort),
                    5_000
                )
                val remoteSide = server.accept()
                val connection = JvmRawConnection(localSocket)

                // Consume the read flow the way the protocol reader does; the
                // EOF from the remote close ends the loop.
                val reader = launch { connection.read().collect { } }

                remoteSide.close()

                withTimeout(MESSAGE_TIMEOUT_MS) {
                    connection.state.first { it == ConnectionState.Closed }
                }
                withTimeout(MESSAGE_TIMEOUT_MS) { reader.join() }

                assertTrue(
                    localSocket.isClosed,
                    "remote disconnect must close the local socket fd (not just state)"
                )

                // close() after a remote-initiated close stays a safe no-op.
                connection.close()
                assertEquals(ConnectionState.Closed, connection.state.value)
                assertTrue(localSocket.isClosed)
            } finally {
                runCatching { server.close() }
            }
        }
    }

    @Test
    fun jvmRawConnectionEmitsBufferedCloseBytesBeforeResetIoException() {
        runBlocking {
            val expectedChunk = ByteArray(54) { (it + 1).toByte() }
            val syntheticSocket = object : Socket() {
                private var closedFlag = false
                private val input = object : InputStream() {
                    private var emitted = false
                    override fun read(): Int = throw UnsupportedOperationException()
                    override fun read(b: ByteArray, off: Int, len: Int): Int {
                        if (!emitted) {
                            emitted = true
                            val count = minOf(len, expectedChunk.size)
                            expectedChunk.copyInto(b, off, 0, count)
                            return count
                        }
                        throw IOException(
                            "An existing connection was forcibly closed by the remote host"
                        )
                    }
                }
                private val output = ByteArrayOutputStream()

                override fun getInputStream(): InputStream = input
                override fun getOutputStream(): OutputStream = output
                override fun isClosed(): Boolean = closedFlag
                override fun close() {
                    closedFlag = true
                }
            }

            val connection = JvmRawConnection(syntheticSocket)
            val received = mutableListOf<ByteArray>()
            withTimeout(MESSAGE_TIMEOUT_MS) {
                connection.read().collect { received += it }
            }

            assertEquals(1, received.size)
            assertContentEquals(expectedChunk, received.single())
            assertEquals(ConnectionState.Closed, connection.state.value)
            assertTrue(syntheticSocket.isClosed)
        }
    }

    @Test
    fun gracefulRemoteCloseTransitionsToClosedOverRealLoopbackTcp() {
        runBlocking {
            val alice = startAndAdvertise("Alice")
            val bob = startAndAdvertise("Bob")

            val bobAsSeenByAlice = withTimeout(DISCOVERY_TIMEOUT_MS) {
                alice.peers.first { peers -> peers.any { it.name == "Bob" } }
                    .first { it.name == "Bob" }
            }

            repeat(5) {
                val outgoingDeferred = async { alice.connect(bobAsSeenByAlice) }
                val incomingSession = withTimeout(HANDSHAKE_TIMEOUT_MS) {
                    bob.incomingSessions.first()
                }
                val outgoing = withTimeout(HANDSHAKE_TIMEOUT_MS) { outgoingDeferred.await() }

                outgoing.close()

                val incomingTerminal = withTimeout(MESSAGE_TIMEOUT_MS) {
                    incomingSession.state.first {
                        it == ConnectionState.Closed || it == ConnectionState.Failed
                    }
                }
                assertEquals(
                    ConnectionState.Closed,
                    incomingTerminal,
                    "graceful remote close must classify as Closed on real TCP loopback"
                )
            }
        }
    }

    private fun computeHash(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { stream ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private val tempFiles: MutableList<File> = mutableListOf()

    private companion object {
        const val DISCOVERY_TIMEOUT_MS: Long = 30_000
        const val HANDSHAKE_TIMEOUT_MS: Long = 10_000
        const val MESSAGE_TIMEOUT_MS: Long = 10_000
        const val FILE_TRANSFER_TIMEOUT_MS: Long = 60_000
    }
}
