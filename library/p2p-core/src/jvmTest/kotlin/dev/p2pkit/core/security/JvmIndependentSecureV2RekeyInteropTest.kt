package dev.p2pkit.core.security

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.internal.security.noise.NoiseKeyPair
import dev.p2pkit.core.internal.security.noise.NoiseRole
import dev.p2pkit.core.internal.security.noise.SecureV2HandshakeDriver
import dev.p2pkit.core.internal.security.noise.SingleCollectorRawPump
import dev.p2pkit.core.internal.security.noise.wipe
import dev.p2pkit.core.transport.RawConnection
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Live loopback TCP interoperability test verifying synchronized Noise Rev. 34 §11.3
 * periodic `Rekey()` across multiple key transitions in both directions between Kotlin JVM
 * (`SecureV2HandshakeDriver`) and the independent pure-Python peer (`scripts/independent_secure_v2_peer.py`).
 */
class JvmIndependentSecureV2RekeyInteropTest {

    private val cryptography: PlatformSecurityCryptography = platformSecurityCryptography()
    private val processes = mutableListOf<Process>()

    @AfterTest
    fun teardown() {
        processes.forEach { proc -> runCatching { proc.destroyForcibly() } }
        processes.clear()
    }

    @Test
    fun kotlinInitiatorLivePeriodicRekeyWithPythonResponder() = runBlocking {
        val appId = "p2pkit-rekey-interop-init-${System.currentTimeMillis()}"
        val pyServer = startPythonServer(appId, PYTHON_RESPONDER_KEY_HEX, REKEY_INTERVAL)
        val port = pyServer.readyFields.getValue("port").toInt()
        val localStatic = generatedKeyPair()
        val socket = Socket().apply {
            tcpNoDelay = true
            soTimeout = 10_000
            connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 5_000)
        }
        val raw = LoopbackSocketRawConnection(socket)
        val pump = SingleCollectorRawPump(raw, this)
        val driver = SecureV2HandshakeDriver(cryptography, rekeyIntervalRecords = REKEY_INTERVAL)
        val outcome = withTimeout(TIMEOUT_MS) {
            driver.establish(pump, NoiseRole.Initiator, appId, localStatic) { true }
        }
        val incoming = Channel<ByteArray>(Channel.UNLIMITED)
        val reader = launch {
            try {
                outcome.connection.read().collect { incoming.send(it) }
            } finally {
                incoming.close()
            }
        }
        try {
            withTimeout(TIMEOUT_MS) {
                for (index in 0 until RECORD_COUNT) {
                    val payload = "kt-init-$index".encodeToByteArray()
                    outcome.connection.write(payload)
                    val echoed = incoming.receive()
                    assertContentEquals("rekey-echo:kt-init-$index".encodeToByteArray(), echoed)
                }
                outcome.connection.write("DONE".encodeToByteArray())
                assertContentEquals("ACK-DONE".encodeToByteArray(), incoming.receive())
            }
        } finally {
            outcome.clearMetadata()
            outcome.connection.close()
            reader.cancel()
            localStatic.destroy()
        }
        val result = pyServer.awaitResult()
        assertEquals(0, pyServer.exitCode)
        assertEquals(RECORD_COUNT.toString(), result["recordCount"])
        assertTrue(
            (result["rekeySendCount"]?.toIntOrNull() ?: 0) >= 3,
            "Expected >= 3 Python sendCipher rekeys, got ${result["rekeySendCount"]}",
        )
        assertTrue(
            (result["rekeyRecvCount"]?.toIntOrNull() ?: 0) >= 3,
            "Expected >= 3 Python receiveCipher rekeys, got ${result["rekeyRecvCount"]}",
        )
    }

    @Test
    fun pythonInitiatorLivePeriodicRekeyWithKotlinResponder() = runBlocking {
        val appId = "p2pkit-rekey-interop-resp-${System.currentTimeMillis()}"
        val localStatic = generatedKeyPair()
        val serverSocket = ServerSocket().apply {
            reuseAddress = true
            soTimeout = 10_000
            bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        }
        try {
            val pyDial = startPythonDial(
                port = serverSocket.localPort,
                appId = appId,
                staticKeyHex = PYTHON_INITIATOR_KEY_HEX,
                rekeyInterval = REKEY_INTERVAL,
            )
            val accepted = withContext(Dispatchers.IO) { serverSocket.accept() }.apply {
                tcpNoDelay = true
                soTimeout = 10_000
            }
            val raw = LoopbackSocketRawConnection(accepted)
            val pump = SingleCollectorRawPump(raw, this)
            val driver = SecureV2HandshakeDriver(cryptography, rekeyIntervalRecords = REKEY_INTERVAL)
            val outcome = withTimeout(TIMEOUT_MS) {
                driver.establish(pump, NoiseRole.Responder, appId, localStatic) { true }
            }
            var echoedCount = 0
            try {
                withTimeout(TIMEOUT_MS) {
                    outcome.connection.read().collect { record ->
                        if (record.contentEquals("DONE".encodeToByteArray())) {
                            outcome.connection.write("ACK-DONE".encodeToByteArray())
                        } else {
                            outcome.connection.write("kt-echo:".encodeToByteArray() + record)
                            echoedCount += 1
                        }
                    }
                }
            } finally {
                outcome.clearMetadata()
                outcome.connection.close()
            }
            assertEquals(RECORD_COUNT, echoedCount)
            val result = pyDial.awaitResult()
            assertEquals(0, pyDial.exitCode)
            assertEquals(RECORD_COUNT.toString(), result["recordCount"])
            assertTrue(
                (result["rekeySendCount"]?.toIntOrNull() ?: 0) >= 3,
                "Expected >= 3 Python sendCipher rekeys, got ${result["rekeySendCount"]}",
            )
            assertTrue(
                (result["rekeyRecvCount"]?.toIntOrNull() ?: 0) >= 3,
                "Expected >= 3 Python receiveCipher rekeys, got ${result["rekeyRecvCount"]}",
            )
        } finally {
            runCatching { serverSocket.close() }
            localStatic.destroy()
        }
    }

    private fun generatedKeyPair(): NoiseKeyPair {
        val encoded = cryptography.generateX25519KeyPair()
        val privateKey = encoded.privateKeyBytes()
        val publicKey = encoded.publicKeyBytes()
        return try {
            NoiseKeyPair(privateKey, publicKey)
        } finally {
            encoded.clearPrivate()
            privateKey.wipe()
            publicKey.wipe()
        }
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
            val ok = runCatching { ProcessBuilder(bin, "--version").start().waitFor() == 0 }.getOrDefault(false)
            if (ok) return bin
        }
        return candidates.first()
    }

    private fun startPythonServer(appId: String, staticKeyHex: String, rekeyInterval: ULong): PythonHandle {
        val proc = ProcessBuilder(
            pythonExecutable(),
            "-B",
            findScriptFile().absolutePath,
            "serve",
            "--app-id",
            appId,
            "--static-key-hex",
            staticKeyHex,
            "--scenario",
            "raw-rekey-roundtrip",
            "--rekey-interval",
            rekeyInterval.toString(),
        ).redirectErrorStream(false).start()
        processes += proc
        val reader = BufferedReader(InputStreamReader(proc.inputStream))
        val readyLine = reader.readLine()
            ?: error("Python server exited early: ${proc.errorStream.bufferedReader().readText()}")
        assertTrue(readyLine.startsWith("READY_KV\t"), "Expected READY_KV, got: $readyLine")
        return PythonHandle(proc, reader, parseKvLine(readyLine, "READY_KV"))
    }

    private fun startPythonDial(
        port: Int,
        appId: String,
        staticKeyHex: String,
        rekeyInterval: ULong,
    ): PythonHandle {
        val proc = ProcessBuilder(
            pythonExecutable(),
            "-B",
            findScriptFile().absolutePath,
            "dial",
            "--port",
            port.toString(),
            "--app-id",
            appId,
            "--static-key-hex",
            staticKeyHex,
            "--scenario",
            "raw-rekey-roundtrip",
            "--rekey-interval",
            rekeyInterval.toString(),
        ).redirectErrorStream(false).start()
        processes += proc
        val reader = BufferedReader(InputStreamReader(proc.inputStream))
        return PythonHandle(proc, reader, emptyMap())
    }

    private class PythonHandle(
        private val process: Process,
        private val reader: BufferedReader,
        val readyFields: Map<String, String>,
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

    private class LoopbackSocketRawConnection(
        private val socket: Socket,
    ) : RawConnection {
        private val closed = AtomicBoolean(false)
        private val _state = MutableStateFlow(ConnectionState.Connected)
        override val state: StateFlow<ConnectionState> = _state.asStateFlow()

        override suspend fun write(bytes: ByteArray) {
            withContext(Dispatchers.IO) {
                val out = socket.getOutputStream()
                out.write(bytes)
                out.flush()
            }
        }

        override fun read(): Flow<ByteArray> = flow {
            val input = socket.getInputStream()
            val buffer = ByteArray(16_384)
            try {
                while (!closed.get()) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count > 0) emit(buffer.copyOf(count))
                }
            } catch (_: Exception) {
                // Socket closed / EOF collapses to clean stream completion.
            } finally {
                _state.value = ConnectionState.Closed
            }
        }.flowOn(Dispatchers.IO)

        override suspend fun close() {
            if (closed.compareAndSet(false, true)) {
                _state.value = ConnectionState.Closed
                withContext(Dispatchers.IO) {
                    runCatching { socket.shutdownOutput() }
                    runCatching { socket.close() }
                }
            }
        }
    }

    private companion object {
        const val TIMEOUT_MS: Long = 20_000
        const val REKEY_INTERVAL: ULong = 4uL
        const val RECORD_COUNT: Int = 14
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
