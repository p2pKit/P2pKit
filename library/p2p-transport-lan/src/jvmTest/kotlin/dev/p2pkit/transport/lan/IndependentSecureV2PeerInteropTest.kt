package dev.p2pkit.transport.lan

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.dsl.jvmSecureIdentityStore
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.sendFile
import dev.p2pkit.transport.lan.internal.jmdns.ServiceInfo
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.nio.file.Files
import java.security.MessageDigest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Live TCP interoperability and negative-control suite against the independently
 * implemented zero-dependency Python `secure-v2` reference peer
 * (`scripts/independent_secure_v2_peer.py`, Issue #550).
 */
class IndependentSecureV2PeerInteropTest {

    private val appIdValue = "p2pkit-interop-550-${System.currentTimeMillis()}"
    private val diagnostics = KitTestDiagnostics()
    private val processes = mutableListOf<Process>()
    private val tempFiles = mutableListOf<File>()

    @AfterTest
    fun teardown() {
        runBlocking {
            diagnostics.finish {
                processes.forEach { proc -> runCatching { proc.destroyForcibly() } }
                processes.clear()
                tempFiles.forEach { file -> runCatching { file.delete() } }
                tempFiles.clear()
            }
        }
    }

    @Test
    fun p2pKitInitiatorInteropWithIndependentPythonResponder() = runBlocking {
        val discoveryBackend = JvmDeterministicDiscoveryTestBackend()
        val peerProc = startPythonServer(
            appId = appIdValue,
            staticKeyHex = PYTHON_RESPONDER_KEY_HEX,
            scenario = "roundtrip"
        )
        val ready = peerProc.readyFields
        val pythonPort = ready.getValue("port").toInt()
        val pythonPeerId = PeerId(ready.getValue("peerId"))
        val pythonFp = assertNotNull(
            PeerFingerprint.parseOrNull(ready.getValue("fingerprint")),
            "Independent peer fingerprint must parse as canonical p2f1-*"
        )

        val kit = newKit(
            name = "KotlinInitiator",
            appId = appIdValue,
            policy = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
            discoveryBackend = discoveryBackend
        )
        kit.startDiscovery()

        assertEquals(pythonFp, kit.parsePeerPairingQr(ready.getValue("pairingQr")))

        advertisePythonPeer(
            backend = discoveryBackend,
            appId = AppId(appIdValue),
            peerId = pythonPeerId,
            fingerprint = pythonFp,
            port = pythonPort,
            name = "IndependentPythonResponder"
        )

        val discovered = withTimeout(TIMEOUT_MS) {
            kit.peers.first { list -> list.any { it.id == pythonPeerId } }.first { it.id == pythonPeerId }
        }
        val session = withTimeout(TIMEOUT_MS) { kit.connect(discovered, pythonFp) }
        assertEquals(pythonPeerId, session.peer.id)
        assertEquals(pythonFp, session.peerIdentity.fingerprint)

        // 1. Bidirectional text message with unsorted metadata keys.
        val textReady = CompletableDeferred<Unit>()
        val textDeferred = async {
            session.incoming.onSubscription { textReady.complete(Unit) }.first()
        }
        textReady.await()
        session.send(
            P2pMessage.Text(
                value = "secure-v2-hello",
                metadata = linkedMapOf("z-key" to "last", "a-key" to "first")
            )
        )
        val echoedText = assertIs<P2pMessage.Text>(withTimeout(TIMEOUT_MS) { textDeferred.await() })
        assertEquals("echo:secure-v2-hello", echoedText.value)
        assertEquals("python-independent", echoedText.metadata["peer"])
        assertEquals("first", echoedText.metadata["a-key"])
        assertEquals("last", echoedText.metadata["z-key"])

        // 2. Multi-chunk binary payload (> 64 KiB chunk size) round-trip.
        val binPayload = ByteArray(80 * 1024) { ((it * 31) and 0xFF).toByte() }
        val binReady = CompletableDeferred<Unit>()
        val binDeferred = async {
            session.incoming.onSubscription { binReady.complete(Unit) }.first()
        }
        binReady.await()
        session.send(P2pMessage.Binary(binPayload))
        val echoedBin = assertIs<P2pMessage.Binary>(withTimeout(TIMEOUT_MS) { binDeferred.await() })
        assertContentEquals("bin:".encodeToByteArray() + binPayload, echoedBin.bytes)

        // 3. Durable file transfer with SHA-256 verification and FILE_COMMIT.
        val srcFile = Files.createTempFile("p2pkit-interop-550-", ".bin").toFile().also { tempFiles += it }
        val fileBytes = ByteArray(128 * 1024) { ((it * 17 + 5) and 0xFF).toByte() }
        srcFile.writeBytes(fileBytes)
        val expectedSha256 = sha256Hex(fileBytes)
        val transfer = session.sendFile(srcFile)
        val finalState = withTimeout(FILE_TIMEOUT_MS) {
            transfer.state.first { it is FileTransferState.Completed || it is FileTransferState.Failed }
        }
        assertIs<FileTransferState.Completed>(finalState)

        session.close()
        val result = peerProc.awaitResult()
        assertEquals(0, peerProc.exitCode)
        assertEquals("2", result["echoed"])
        assertEquals("1", result["committedCount"])
        assertEquals(expectedSha256, result["fileSha256"])
        assertEquals(fileBytes.size.toString(), result["fileSize"])
    }

    @Test
    fun independentPythonInitiatorInteropWithP2pKitResponder() = runBlocking {
        val pythonIdentity = queryPythonIdentity(appIdValue, PYTHON_INITIATOR_KEY_HEX)
        val pythonPeerId = PeerId(pythonIdentity.getValue("peerId"))
        val pythonFp = assertNotNull(PeerFingerprint.parseOrNull(pythonIdentity.getValue("fingerprint")))

        val discoveryBackend = JvmDeterministicDiscoveryTestBackend()
        val advertisedPort = CompletableDeferred<Int>()
        val listenerBackend = object : JvmTestDiscoveryBackend by discoveryBackend {
            override fun advertise(advertisement: JvmTestDiscoveryAdvertisement) {
                discoveryBackend.advertise(advertisement)
                advertisedPort.complete(advertisement.info.port)
            }
        }

        val responderKit = newKit(
            name = "KotlinResponder",
            appId = appIdValue,
            policy = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
            discoveryBackend = listenerBackend
        )
        val incomingDeferred = async { responderKit.incomingSessions.first() }
        responderKit.startAdvertising()
        val port = withTimeout(TIMEOUT_MS) { advertisedPort.await() }
        val expectedKotlinFp = assertNotNull(responderKit.localFingerprint).value

        val dialProc = startPythonDial(
            port = port,
            appId = appIdValue,
            staticKeyHex = PYTHON_INITIATOR_KEY_HEX,
            expectedFingerprint = expectedKotlinFp,
            scenario = "initiator-roundtrip"
        )

        val session = withTimeout(TIMEOUT_MS) { incomingDeferred.await() }
        assertEquals(pythonPeerId, session.peer.id)
        assertEquals(pythonFp, session.peerIdentity.fingerprint)

        // Subscribe to the hot incoming flow before signaling readiness so the peer's
        // first message cannot race ahead of collector registration.
        val incomingReady = CompletableDeferred<Unit>()
        val incomingMsgDeferred = async {
            session.incoming.onSubscription { incomingReady.complete(Unit) }.first()
        }
        incomingReady.await()
        session.send(P2pMessage.Text("ready-from-kotlin-responder"))

        val received = assertIs<P2pMessage.Text>(withTimeout(TIMEOUT_MS) { incomingMsgDeferred.await() })
        assertEquals("hello-from-independent-python", received.value)
        assertEquals("initiator", received.metadata["role"])
        assertEquals("1", received.metadata["a"])

        session.send(P2pMessage.Text("reply-from-kotlin-responder"))
        val dialResult = dialProc.awaitResult()
        assertEquals(0, dialProc.exitCode)
        assertEquals(
            "ready-from-kotlin-responder,reply-from-kotlin-responder",
            dialResult["receivedTexts"]
        )
    }

    @Test
    fun responderRejectsUnauthorizedStaticKeyAndPlaintextV1Downgrade() = runBlocking {
        val allowedIdentity = queryPythonIdentity(appIdValue, PYTHON_RESPONDER_KEY_HEX)
        val allowedFp = assertNotNull(PeerFingerprint.parseOrNull(allowedIdentity.getValue("fingerprint")))

        val discoveryBackend = JvmDeterministicDiscoveryTestBackend()
        val advertisedPort = CompletableDeferred<Int>()
        val listenerBackend = object : JvmTestDiscoveryBackend by discoveryBackend {
            override fun advertise(advertisement: JvmTestDiscoveryAdvertisement) {
                discoveryBackend.advertise(advertisement)
                advertisedPort.complete(advertisement.info.port)
            }
        }
        val responderKit = newKit(
            name = "StrictKotlinResponder",
            appId = appIdValue,
            policy = PeerAuthorizationPolicy.PinnedOnly(setOf(allowedFp)),
            discoveryBackend = listenerBackend,
            verifyDiagnostics = {}
        )
        responderKit.startAdvertising()
        val port = withTimeout(TIMEOUT_MS) { advertisedPort.await() }

        val unauthorizedDial = startPythonDial(
            port = port,
            appId = appIdValue,
            staticKeyHex = PYTHON_INITIATOR_KEY_HEX,
            expectedFingerprint = assertNotNull(responderKit.localFingerprint).value,
            scenario = "initiator-roundtrip"
        )
        unauthorizedDial.awaitResult()
        assertTrue(unauthorizedDial.exitCode != 0, "Unauthorized static key must be rejected")

        val downgradeDial = startPythonDial(
            port = port,
            appId = appIdValue,
            staticKeyHex = PYTHON_RESPONDER_KEY_HEX,
            expectedFingerprint = "",
            scenario = "downgrade-v1-preface"
        )
        downgradeDial.awaitResult()
        assertTrue(downgradeDial.exitCode != 0, "Plaintext v1 downgrade must fail closed")

        val lowOrderDial = startPythonDial(
            port = port,
            appId = appIdValue,
            staticKeyHex = PYTHON_RESPONDER_KEY_HEX,
            expectedFingerprint = "",
            scenario = "low-order-flight1"
        )
        lowOrderDial.awaitResult()
        assertTrue(lowOrderDial.exitCode != 0, "RFC 7748 low-order Curve25519 Flight 1 must fail closed")
        assertTrue(responderKit.sessions.value.isEmpty(), "No session may be admitted after failed handshakes")
    }

    @Test
    fun initiatorRejectsDowngradeTamperingAndProtocolViolations() = runBlocking {
        val scenarios = listOf(
            "downgrade-v1-preface",
            "bad-preface-version",
            "bad-preface-reserved",
            "wrong-appid",
            "tampered-flight2",
            "tampered-transport-tag",
            "duplicate-escaped-hello",
            "low-order-flight2"
        )
        for (scenario in scenarios) {
            val discoveryBackend = JvmDeterministicDiscoveryTestBackend()
            val peerProc = startPythonServer(
                appId = appIdValue,
                staticKeyHex = PYTHON_RESPONDER_KEY_HEX,
                scenario = scenario
            )
            val ready = peerProc.readyFields
            val pythonPort = ready.getValue("port").toInt()
            val pythonPeerId = PeerId(ready.getValue("peerId"))
            val pythonFp = assertNotNull(PeerFingerprint.parseOrNull(ready.getValue("fingerprint")))

            val kit = newKit(
                name = "NegativeCheck-$scenario",
                appId = appIdValue,
                policy = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
                discoveryBackend = discoveryBackend,
                verifyDiagnostics = {}
            )
            kit.startDiscovery()
            advertisePythonPeer(
                backend = discoveryBackend,
                appId = AppId(appIdValue),
                peerId = pythonPeerId,
                fingerprint = pythonFp,
                port = pythonPort,
                name = "Hostile-$scenario"
            )
            val discovered = withTimeout(TIMEOUT_MS) {
                kit.peers.first { list -> list.any { it.id == pythonPeerId } }.first { it.id == pythonPeerId }
            }
            assertFails("Scenario '$scenario' must fail closed during connect/handshake") {
                withTimeout(TIMEOUT_MS) { kit.connect(discovered, pythonFp) }
            }
            val result = peerProc.awaitResult()
            if (scenario == "duplicate-escaped-hello") {
                assertEquals(
                    "1",
                    result["rejected"],
                    "duplicate-escaped-hello must be rejected promptly rather than timing out"
                )
            }
            kit.stop()
        }
    }

    @Test
    fun initiatorTerminatesSessionOnReplayedRecordAndForgedEnvelopeSender() = runBlocking {
        for (scenario in listOf("replayed-transport-record", "wrong-envelope-sender")) {
            val discoveryBackend = JvmDeterministicDiscoveryTestBackend()
            val peerProc = startPythonServer(
                appId = appIdValue,
                staticKeyHex = PYTHON_RESPONDER_KEY_HEX,
                scenario = scenario
            )
            val ready = peerProc.readyFields
            val pythonPort = ready.getValue("port").toInt()
            val pythonPeerId = PeerId(ready.getValue("peerId"))
            val pythonFp = assertNotNull(PeerFingerprint.parseOrNull(ready.getValue("fingerprint")))

            val kit = newKit(
                name = "PostHandshake-$scenario",
                appId = appIdValue,
                policy = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
                discoveryBackend = discoveryBackend,
                verifyDiagnostics = {}
            )
            kit.startDiscovery()
            advertisePythonPeer(
                backend = discoveryBackend,
                appId = AppId(appIdValue),
                peerId = pythonPeerId,
                fingerprint = pythonFp,
                port = pythonPort,
                name = "Hostile-$scenario"
            )
            val discovered = withTimeout(TIMEOUT_MS) {
                kit.peers.first { list -> list.any { it.id == pythonPeerId } }.first { it.id == pythonPeerId }
            }
            val session = withTimeout(TIMEOUT_MS) { kit.connect(discovered, pythonFp) }
            val terminalState = withTimeout(TIMEOUT_MS) {
                session.state.first { it == ConnectionState.Failed || it == ConnectionState.Closed }
            }
            assertTrue(
                terminalState == ConnectionState.Failed || terminalState == ConnectionState.Closed,
                "Scenario '$scenario' must terminate the session"
            )
            peerProc.awaitResult()
            kit.stop()
        }
    }

    private fun newKit(
        name: String,
        appId: String,
        policy: PeerAuthorizationPolicy,
        discoveryBackend: JvmTestDiscoveryBackend,
        verifyDiagnostics: (KitTestDiagnostics.Recording) -> Unit = { it.assertQuiet() }
    ): P2pKit = diagnostics.create(verifyDiagnostics = verifyDiagnostics) { recording ->
        P2pKit.create {
            logger = recording
            this.appId = AppId(appId)
            deviceName = name
            jvmSecureIdentityStore(InMemoryTestJvmSecureIdentityStore())
            security {
                mode = SecurityMode.AuthenticatedV2(policy)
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

    private fun advertisePythonPeer(
        backend: JvmDeterministicDiscoveryTestBackend,
        appId: AppId,
        peerId: PeerId,
        fingerprint: PeerFingerprint,
        port: Int,
        name: String
    ) {
        backend.advertise(
            JvmTestDiscoveryAdvertisement(
                instanceName = peerId.value,
                info = ServiceInfo.create(
                    LanConstants.SECURE_SERVICE_TYPE_JMDNS,
                    peerId.value,
                    port,
                    0,
                    0,
                    buildLanTxtProperties(
                        peerId = peerId,
                        appId = appId,
                        deviceName = name,
                        platform = Platform.JVM_DESKTOP,
                        supportedTransports = setOf(TransportKind.LAN),
                        protocolVersion = LanConstants.SECURE_PROTOCOL_VERSION,
                        fingerprint = fingerprint
                    )
                )
            )
        )
    }

    private fun findScriptFile(): File {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null) {
            val candidate = File(dir, "scripts/independent_secure_v2_peer.py")
            if (candidate.isFile) return candidate
            dir = dir.parentFile
        }
        error("Could not locate scripts/independent_secure_v2_peer.py from ${System.getProperty("user.dir")}")
    }

    private fun pythonExecutable(): String {
        val osName = System.getProperty("os.name").lowercase()
        val candidates = if (osName.contains("win")) listOf("python", "python3") else listOf("python3", "python")
        for (bin in candidates) {
            val ok = runCatching {
                ProcessBuilder(bin, "--version").start().waitFor() == 0
            }.getOrDefault(false)
            if (ok) return bin
        }
        return candidates.first()
    }

    private fun queryPythonIdentity(appId: String, staticKeyHex: String): Map<String, String> {
        val script = findScriptFile()
        val proc = ProcessBuilder(
            pythonExecutable(),
            "-B",
            script.absolutePath,
            "identity",
            "--app-id",
            appId,
            "--static-key-hex",
            staticKeyHex
        ).redirectErrorStream(false).start()
        processes += proc
        val lines = proc.inputStream.bufferedReader().readLines()
        val stderr = proc.errorStream.bufferedReader().readText().trim()
        val code = proc.waitFor()
        assertEquals(0, code, "python identity failed: $stderr")
        val kvLine = lines.lastOrNull { it.startsWith("IDENTITY_KV\t") }
            ?: error("Missing IDENTITY_KV line in output: $lines")
        return parseKvLine(kvLine, "IDENTITY_KV")
    }

    private fun startPythonServer(appId: String, staticKeyHex: String, scenario: String): PythonPeerHandle {
        val script = findScriptFile()
        val proc = ProcessBuilder(
            pythonExecutable(),
            "-B",
            script.absolutePath,
            "serve",
            "--app-id",
            appId,
            "--static-key-hex",
            staticKeyHex,
            "--scenario",
            scenario
        ).redirectErrorStream(false).start()
        processes += proc
        val reader = BufferedReader(InputStreamReader(proc.inputStream))
        val readyLine = reader.readLine()
            ?: error("Python server exited before READY_KV: ${proc.errorStream.bufferedReader().readText()}")
        assertTrue(readyLine.startsWith("READY_KV\t"), "Expected READY_KV line, got: $readyLine")
        return PythonPeerHandle(proc, reader, parseKvLine(readyLine, "READY_KV"))
    }

    private fun startPythonDial(
        port: Int,
        appId: String,
        staticKeyHex: String,
        expectedFingerprint: String,
        scenario: String
    ): PythonPeerHandle {
        val script = findScriptFile()
        val args = mutableListOf(
            pythonExecutable(),
            "-B",
            script.absolutePath,
            "dial",
            "--port",
            port.toString(),
            "--app-id",
            appId,
            "--static-key-hex",
            staticKeyHex,
            "--scenario",
            scenario
        )
        if (expectedFingerprint.isNotEmpty()) {
            args += listOf("--expected-fingerprint", expectedFingerprint)
        }
        val proc = ProcessBuilder(args).redirectErrorStream(false).start()
        processes += proc
        val reader = BufferedReader(InputStreamReader(proc.inputStream))
        return PythonPeerHandle(proc, reader, emptyMap())
    }

    private class PythonPeerHandle(
        private val process: Process,
        private val reader: BufferedReader,
        val readyFields: Map<String, String>
    ) {
        var exitCode: Int = -1
            private set

        fun awaitResult(): Map<String, String> {
            val lines = mutableListOf<String>()
            while (true) {
                val line = reader.readLine() ?: break
                lines += line
            }
            exitCode = process.waitFor()
            val resultLine = lines.lastOrNull { it.startsWith("RESULT_KV\t") } ?: return emptyMap()
            return parseKvLine(resultLine, "RESULT_KV")
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private companion object {
        const val TIMEOUT_MS: Long = 15_000
        const val FILE_TIMEOUT_MS: Long = 30_000
        const val PYTHON_RESPONDER_KEY_HEX: String =
            "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
        const val PYTHON_INITIATOR_KEY_HEX: String =
            "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"

        fun parseKvLine(line: String, prefix: String): Map<String, String> =
            line.removePrefix("$prefix\t")
                .split('\t')
                .mapNotNull { token ->
                    val idx = token.indexOf('=')
                    if (idx <= 0) null else token.substring(0, idx) to token.substring(idx + 1)
                }
                .toMap()
    }
}
