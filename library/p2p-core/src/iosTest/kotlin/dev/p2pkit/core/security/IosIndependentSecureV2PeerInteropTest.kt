@file:OptIn(
    kotlinx.cinterop.ExperimentalForeignApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package dev.p2pkit.core.security

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.internal.security.noise.NoiseKeyPair
import dev.p2pkit.core.internal.security.noise.NoiseRole
import dev.p2pkit.core.internal.security.noise.SecureV2HandshakeDriver
import dev.p2pkit.core.internal.security.noise.SingleCollectorRawPump
import dev.p2pkit.core.internal.security.noise.wipe
import dev.p2pkit.core.internal.security.sha256
import dev.p2pkit.core.testfixtures.FakeDiscoveryTransport
import dev.p2pkit.core.testfixtures.MemorySecureIdentityStorage
import dev.p2pkit.core.testfixtures.createSecureTestKit
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.sendFile
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.PeerAuthenticationHint
import dev.p2pkit.core.transport.PeerEvent
import dev.p2pkit.core.transport.RawConnection
import dev.p2pkit.core.transport.TransportHint
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.UIntVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSUUID
import platform.posix.AF_INET
import platform.posix.EAGAIN
import platform.posix.EINTR
import platform.posix.IPPROTO_TCP
import platform.posix.O_CREAT
import platform.posix.O_TRUNC
import platform.posix.O_WRONLY
import platform.posix.POLLIN
import platform.posix.POLLNVAL
import platform.posix.SHUT_RDWR
import platform.posix.SHUT_WR
import platform.posix.SOCK_STREAM
import platform.posix.SOL_SOCKET
import platform.posix.SO_NOSIGPIPE
import platform.posix.SO_RCVTIMEO
import platform.posix.SO_REUSEADDR
import platform.posix.SO_SNDTIMEO
import platform.posix.S_IRUSR
import platform.posix.S_IWUSR
import platform.posix.TCP_NODELAY
import platform.posix.accept
import platform.posix.bind
import platform.posix.close
import platform.posix.connect
import platform.posix.errno
import platform.posix.getenv
import platform.posix.getsockname
import platform.posix.listen
import platform.posix.memset
import platform.posix.open
import platform.posix.poll
import platform.posix.pollfd
import platform.posix.recv
import platform.posix.send
import platform.posix.setsockopt
import platform.posix.shutdown
import platform.posix.sockaddr_in
import platform.posix.socket
import platform.posix.timeval
import platform.posix.write

/**
 * Live iOS `x86sim` (real Apple CryptoKit + POSIX loopback TCP) interoperability suite
 * against the independent zero-dependency Python `secure-v2` reference peer broker
 * (`scripts/independent_secure_v2_peer.py broker`).
 *
 * Uses `MemorySecureIdentityStorage` because unsigned standalone `test.kexe` binaries
 * lack the iOS Keychain entitlement (`errSecMissingEntitlement` -34018) inside `x86sim`.
 */
class IosIndependentSecureV2PeerInteropTest {

    private val brokerPort: Int
        get() = getenv("P2PKIT_INTEROP_BROKER_PORT")?.toKString()?.toIntOrNull() ?: DEFAULT_BROKER_PORT

    private val cryptography: PlatformSecurityCryptography = platformSecurityCryptography()

    @Test
    fun iosInitiatorInteropWithIndependentPythonResponder() = runBlocking<Unit>(Dispatchers.Default) {
        assertTrue(isIosCryptoKitSliceBridgeActive(), "CryptoKit slice bridge must be active during live interop")
        val appIdValue = "p2pkit-ios-interop-${NSUUID().UUIDString.take(8)}"
        val started = brokerRpc(
            buildJsonObject {
                put("op", "start_server")
                put("appId", appIdValue)
                put("staticKeyHex", PYTHON_RESPONDER_KEY_HEX)
                put("scenario", "roundtrip")
            },
        )
        val sessionId = started.getValue("sessionId").jsonPrimitive.content
        val pythonPort = started.getValue("port").jsonPrimitive.int
        val pyIdentity = started.getValue("identity").jsonObject
        val pythonPeerId = PeerId(pyIdentity.getValue("peerId").jsonPrimitive.content)
        val pythonFp = assertNotNull(
            PeerFingerprint.parseOrNull(pyIdentity.getValue("fingerprint").jsonPrimitive.content),
        )

        val store = MemorySecureIdentityStorage()
        val discovery = FakeDiscoveryTransport()
        val transport = PosixLoopbackDataTransport()
        val kit = createSecureTestKit(
            appId = AppId(appIdValue),
            name = "IosCryptoKitInitiator",
            store = store,
            transport = transport,
            authorization = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
            discovery = discovery,
        )
        val tempDir = "${NSTemporaryDirectory()}p2pkit-ios-interop-${NSUUID().UUIDString}"
        assertTrue(
            NSFileManager.defaultManager.createDirectoryAtPath(
                path = tempDir,
                withIntermediateDirectories = true,
                attributes = null,
                error = null,
            ),
        )
        try {
            kit.startDiscovery()
            discovery.awaitSubscriber()
            assertEquals(pythonFp, kit.parsePeerPairingQr(pyIdentity.getValue("pairingQr").jsonPrimitive.content))

            val targetPeer = Peer(
                id = pythonPeerId,
                name = "IndependentPythonResponder",
                platform = Platform.JVM_DESKTOP,
                supportedTransports = setOf(TransportKind.LAN),
            )
            discovery.emit(
                PeerEvent.Found(
                    InternalPeer(
                        publicPeer = targetPeer,
                        transportHints = listOf(TransportHint(TransportKind.LAN, "127.0.0.1", pythonPort)),
                        authenticationHint = PeerAuthenticationHint.UntrustedDiscoveryClaim(pythonFp),
                    ),
                ),
            )

            val discovered = withTimeout(TIMEOUT_MS) {
                kit.peers.first { list -> list.any { it.id == pythonPeerId } }.first { it.id == pythonPeerId }
            }
            val session = withTimeout(TIMEOUT_MS) { kit.connect(discovered, pythonFp) }
            assertEquals(pythonPeerId, session.peer.id)
            assertEquals(pythonFp, session.peerIdentity.fingerprint)

            // 1. Bidirectional text with unsorted metadata keys.
            val textReady = CompletableDeferred<Unit>()
            val textDeferred = async {
                session.incoming.onSubscription { textReady.complete(Unit) }.first()
            }
            textReady.await()
            session.send(
                P2pMessage.Text(
                    value = "ios-cryptokit-hello",
                    metadata = linkedMapOf("z-key" to "last", "a-key" to "first"),
                ),
            )
            val echoedText = assertIs<P2pMessage.Text>(withTimeout(TIMEOUT_MS) { textDeferred.await() })
            assertEquals("echo:ios-cryptokit-hello", echoedText.value)
            assertEquals("python-independent", echoedText.metadata["peer"])
            assertEquals("first", echoedText.metadata["a-key"])
            assertEquals("last", echoedText.metadata["z-key"])

            // 2. Multi-chunk binary payload (80 KiB > 64 KiB chunk size).
            val binPayload = ByteArray(80 * 1024) { ((it * 31) and 0xFF).toByte() }
            val binReady = CompletableDeferred<Unit>()
            val binDeferred = async {
                session.incoming.onSubscription { binReady.complete(Unit) }.first()
            }
            binReady.await()
            session.send(P2pMessage.Binary(binPayload))
            val echoedBin = assertIs<P2pMessage.Binary>(withTimeout(TIMEOUT_MS) { binDeferred.await() })
            assertContentEquals("bin:".encodeToByteArray() + binPayload, echoedBin.bytes)

            // 3. 128 KiB file transfer with SHA-256 verification and FILE_COMMIT.
            val filePath = "$tempDir/ios-interop-128k.bin"
            val fileBytes = ByteArray(128 * 1024) { ((it * 17 + 5) and 0xFF).toByte() }
            writeBytesToPath(filePath, fileBytes)
            val expectedSha256 = sha256(fileBytes).toString()
            val transfer = session.sendFile(filePath)
            val finalState = withTimeout(FILE_TIMEOUT_MS) {
                transfer.state.first { it is FileTransferState.Completed || it is FileTransferState.Failed }
            }
            assertIs<FileTransferState.Completed>(finalState)

            session.close()
            val serverResult = brokerRpc(
                buildJsonObject {
                    put("op", "await_result")
                    put("sessionId", sessionId)
                },
            )
            assertEquals(0, serverResult.getValue("exitCode").jsonPrimitive.int)
            val resObj = serverResult.getValue("result").jsonObject
            assertEquals(2, resObj.getValue("echoed").jsonPrimitive.int)
            val committed = resObj.getValue("committedFiles").jsonArray
            assertEquals(1, committed.size)
            assertEquals(expectedSha256, committed[0].jsonObject.getValue("sha256").jsonPrimitive.content)
            assertEquals(fileBytes.size, committed[0].jsonObject.getValue("sizeBytes").jsonPrimitive.int)
        } finally {
            kit.stop()
            store.clear()
            NSFileManager.defaultManager.removeItemAtPath(tempDir, error = null)
        }
    }

    @Test
    fun independentPythonInitiatorInteropWithIosResponderAndNegativeInboundControls() {
        runBlocking(Dispatchers.Default) {
            val appIdValue = "p2pkit-ios-resp-${NSUUID().UUIDString.take(8)}"
            val pyIdentity = brokerRpc(
                buildJsonObject {
                    put("op", "identity")
                    put("appId", appIdValue)
                    put("staticKeyHex", PYTHON_INITIATOR_KEY_HEX)
                },
            ).getValue("identity").jsonObject
            val pythonPeerId = PeerId(pyIdentity.getValue("peerId").jsonPrimitive.content)
            val pythonFp = assertNotNull(
                PeerFingerprint.parseOrNull(pyIdentity.getValue("fingerprint").jsonPrimitive.content),
            )

            val store = MemorySecureIdentityStorage()
            val transport = PosixLoopbackDataTransport()
            val responderKit = createSecureTestKit(
                appId = AppId(appIdValue),
                name = "IosCryptoKitResponder",
                store = store,
                transport = transport,
                authorization = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
            )
            try {
                val incomingSubscribed = CompletableDeferred<Unit>()
                val incomingDeferred = async {
                    responderKit.incomingSessions.onSubscription { incomingSubscribed.complete(Unit) }.first()
                }
                incomingSubscribed.await()
                responderKit.start()
                val listenPort = withTimeout(TIMEOUT_MS) { transport.boundPortFlow.first { it > 0 } }
                val expectedIosFp = assertNotNull(responderKit.localFingerprint).value

                val dialDeferred = async {
                    brokerRpc(
                        buildJsonObject {
                            put("op", "dial")
                            put("host", "127.0.0.1")
                            put("port", listenPort)
                            put("appId", appIdValue)
                            put("staticKeyHex", PYTHON_INITIATOR_KEY_HEX)
                            put("expectedFingerprint", expectedIosFp)
                            put("scenario", "initiator-roundtrip")
                        },
                    )
                }

                val session = withTimeout(TIMEOUT_MS) { incomingDeferred.await() }
                assertEquals(pythonPeerId, session.peer.id)
                assertEquals(pythonFp, session.peerIdentity.fingerprint)

                val incomingReady = CompletableDeferred<Unit>()
                val incomingMsgDeferred = async {
                    session.incoming.onSubscription { incomingReady.complete(Unit) }.first()
                }
                incomingReady.await()
                session.send(P2pMessage.Text("ready-from-ios-responder"))

                val received = assertIs<P2pMessage.Text>(withTimeout(TIMEOUT_MS) { incomingMsgDeferred.await() })
                assertEquals("hello-from-independent-python", received.value)
                assertEquals("initiator", received.metadata["role"])
                assertEquals("1", received.metadata["a"])

                session.send(P2pMessage.Text("reply-from-ios-responder"))
                val dialResp = withTimeout(TIMEOUT_MS) { dialDeferred.await() }
                assertEquals(0, dialResp.getValue("exitCode").jsonPrimitive.int)
                val texts = dialResp.getValue("result").jsonObject
                    .getValue("receivedTexts").jsonArray
                    .map { it.jsonPrimitive.content }
                assertEquals(listOf("ready-from-ios-responder", "reply-from-ios-responder"), texts)
                session.close()

                // Negative inbound controls against the same strict PinnedOnly iOS responder:
                // 1. Unauthorized static key.
                val unauthResp = brokerRpc(
                    buildJsonObject {
                        put("op", "dial")
                        put("host", "127.0.0.1")
                        put("port", listenPort)
                        put("appId", appIdValue)
                        put("staticKeyHex", PYTHON_RESPONDER_KEY_HEX)
                        put("expectedFingerprint", expectedIosFp)
                        put("scenario", "initiator-roundtrip")
                    },
                )
                assertTrue(unauthResp.getValue("exitCode").jsonPrimitive.int != 0)

                // 2. Plaintext v1 downgrade.
                val v1Resp = brokerRpc(
                    buildJsonObject {
                        put("op", "dial")
                        put("host", "127.0.0.1")
                        put("port", listenPort)
                        put("appId", appIdValue)
                        put("staticKeyHex", PYTHON_INITIATOR_KEY_HEX)
                        put("scenario", "downgrade-v1-preface")
                    },
                )
                assertTrue(v1Resp.getValue("exitCode").jsonPrimitive.int != 0)

                // 3. RFC 7748 low-order Curve25519 Flight 1.
                val lowOrderResp = brokerRpc(
                    buildJsonObject {
                        put("op", "dial")
                        put("host", "127.0.0.1")
                        put("port", listenPort)
                        put("appId", appIdValue)
                        put("staticKeyHex", PYTHON_INITIATOR_KEY_HEX)
                        put("scenario", "low-order-flight1")
                    },
                )
                assertTrue(lowOrderResp.getValue("exitCode").jsonPrimitive.int != 0)
                withTimeout(TIMEOUT_MS) { responderKit.sessions.first { it.isEmpty() } }
                assertTrue(responderKit.sessions.value.isEmpty(), "No unauthorized/hostile session may be admitted")
            } finally {
                responderKit.stop()
                store.clear()
            }
        }
    }

    @Test
    fun iosInitiatorRejectsAllTenNegativeScenarios() = runBlocking<Unit>(Dispatchers.Default) {
        val appIdValue = "p2pkit-ios-neg-${NSUUID().UUIDString.take(8)}"
        val preSessionScenarios = listOf(
            "downgrade-v1-preface",
            "bad-preface-version",
            "bad-preface-reserved",
            "wrong-appid",
            "tampered-flight2",
            "tampered-transport-tag",
            "duplicate-escaped-hello",
            "low-order-flight2",
        )
        for (scenario in preSessionScenarios) {
            val started = brokerRpc(
                buildJsonObject {
                    put("op", "start_server")
                    put("appId", appIdValue)
                    put("staticKeyHex", PYTHON_RESPONDER_KEY_HEX)
                    put("scenario", scenario)
                },
            )
            val sessionId = started.getValue("sessionId").jsonPrimitive.content
            val pythonPort = started.getValue("port").jsonPrimitive.int
            val pyIdentity = started.getValue("identity").jsonObject
            val pythonPeerId = PeerId(pyIdentity.getValue("peerId").jsonPrimitive.content)
            val pythonFp = assertNotNull(
                PeerFingerprint.parseOrNull(pyIdentity.getValue("fingerprint").jsonPrimitive.content),
            )
            val store = MemorySecureIdentityStorage()
            val discovery = FakeDiscoveryTransport()
            val transport = PosixLoopbackDataTransport()
            val kit = createSecureTestKit(
                appId = AppId(appIdValue),
                name = "IosNeg-$scenario",
                store = store,
                transport = transport,
                authorization = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
                discovery = discovery,
            )
            try {
                kit.startDiscovery()
                discovery.awaitSubscriber()
                discovery.emit(
                    PeerEvent.Found(
                        InternalPeer(
                            publicPeer = Peer(
                                id = pythonPeerId,
                                name = "Hostile-$scenario",
                                platform = Platform.JVM_DESKTOP,
                                supportedTransports = setOf(TransportKind.LAN),
                            ),
                            transportHints = listOf(TransportHint(TransportKind.LAN, "127.0.0.1", pythonPort)),
                            authenticationHint = PeerAuthenticationHint.UntrustedDiscoveryClaim(pythonFp),
                        ),
                    ),
                )
                val discovered = withTimeout(TIMEOUT_MS) {
                    kit.peers.first { list -> list.any { it.id == pythonPeerId } }.first { it.id == pythonPeerId }
                }
                val failure = assertFails("Scenario '$scenario' must fail closed during connect") {
                    withTimeout(TIMEOUT_MS) { kit.connect(discovered, pythonFp) }
                }
                assertFalse(
                    failure is TimeoutCancellationException,
                    "Scenario '$scenario' timed out instead of failing closed",
                )
                val result = brokerRpc(
                    buildJsonObject {
                        put("op", "await_result")
                        put("sessionId", sessionId)
                    },
                )
                if (scenario == "duplicate-escaped-hello") {
                    assertEquals(
                        "true",
                        result.getValue("result").jsonObject.getValue("rejected").jsonPrimitive.content,
                    )
                }
            } finally {
                kit.stop()
                store.clear()
            }
        }

        for (scenario in listOf("replayed-transport-record", "wrong-envelope-sender")) {
            val started = brokerRpc(
                buildJsonObject {
                    put("op", "start_server")
                    put("appId", appIdValue)
                    put("staticKeyHex", PYTHON_RESPONDER_KEY_HEX)
                    put("scenario", scenario)
                },
            )
            val sessionId = started.getValue("sessionId").jsonPrimitive.content
            val pythonPort = started.getValue("port").jsonPrimitive.int
            val pyIdentity = started.getValue("identity").jsonObject
            val pythonPeerId = PeerId(pyIdentity.getValue("peerId").jsonPrimitive.content)
            val pythonFp = assertNotNull(
                PeerFingerprint.parseOrNull(pyIdentity.getValue("fingerprint").jsonPrimitive.content),
            )
            val store = MemorySecureIdentityStorage()
            val discovery = FakeDiscoveryTransport()
            val transport = PosixLoopbackDataTransport()
            val kit = createSecureTestKit(
                appId = AppId(appIdValue),
                name = "IosPostNeg-$scenario",
                store = store,
                transport = transport,
                authorization = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
                discovery = discovery,
            )
            try {
                kit.startDiscovery()
                discovery.awaitSubscriber()
                discovery.emit(
                    PeerEvent.Found(
                        InternalPeer(
                            publicPeer = Peer(
                                id = pythonPeerId,
                                name = "Hostile-$scenario",
                                platform = Platform.JVM_DESKTOP,
                                supportedTransports = setOf(TransportKind.LAN),
                            ),
                            transportHints = listOf(TransportHint(TransportKind.LAN, "127.0.0.1", pythonPort)),
                            authenticationHint = PeerAuthenticationHint.UntrustedDiscoveryClaim(pythonFp),
                        ),
                    ),
                )
                val discovered = withTimeout(TIMEOUT_MS) {
                    kit.peers.first { list -> list.any { it.id == pythonPeerId } }.first { it.id == pythonPeerId }
                }
                val session = withTimeout(TIMEOUT_MS) { kit.connect(discovered, pythonFp) }
                val terminal = withTimeout(TIMEOUT_MS) {
                    session.state.first { it == ConnectionState.Failed || it == ConnectionState.Closed }
                }
                assertTrue(terminal == ConnectionState.Failed || terminal == ConnectionState.Closed)
                brokerRpc(
                    buildJsonObject {
                        put("op", "await_result")
                        put("sessionId", sessionId)
                    },
                )
            } finally {
                kit.stop()
                store.clear()
            }
        }
    }

    @Test
    fun iosLivePeriodicRekeyInteropBothDirections() = runBlocking<Unit>(Dispatchers.Default) {
        val appIdValue = "p2pkit-ios-rekey-${NSUUID().UUIDString.take(8)}"
        val driver = SecureV2HandshakeDriver(cryptography, rekeyIntervalRecords = REKEY_INTERVAL)

        // Direction 1: iOS initiator -> Python responder crossing 3+ rekeys.
        val started = brokerRpc(
            buildJsonObject {
                put("op", "start_server")
                put("appId", appIdValue)
                put("staticKeyHex", PYTHON_RESPONDER_KEY_HEX)
                put("scenario", "raw-rekey-roundtrip")
                put("rekeyInterval", REKEY_INTERVAL.toInt())
            },
        )
        val sessionId = started.getValue("sessionId").jsonPrimitive.content
        val pyPort = started.getValue("port").jsonPrimitive.int
        val initStatic = generatedKeyPair()
        val initRaw = PosixLoopbackRawConnection(connectLoopback(pyPort, withSocketTimeouts = false))
        val initPump = SingleCollectorRawPump(initRaw, this)
        val initOutcome = withTimeout(TIMEOUT_MS) {
            driver.establish(initPump, NoiseRole.Initiator, appIdValue, initStatic) { true }
        }
        val incoming = Channel<ByteArray>(Channel.UNLIMITED)
        val reader = launch {
            try {
                initOutcome.connection.read().collect { incoming.send(it) }
            } finally {
                incoming.close()
            }
        }
        try {
            withTimeout(TIMEOUT_MS) {
                for (index in 0 until REKEY_RECORD_COUNT) {
                    val payload = "ios-init-$index".encodeToByteArray()
                    initOutcome.connection.write(payload)
                    assertContentEquals("rekey-echo:ios-init-$index".encodeToByteArray(), incoming.receive())
                }
                initOutcome.connection.write("DONE".encodeToByteArray())
                assertContentEquals("ACK-DONE".encodeToByteArray(), incoming.receive())
            }
        } finally {
            initOutcome.clearMetadata()
            initOutcome.connection.close()
            reader.cancel()
            initStatic.destroy()
        }
        val srvResult = brokerRpc(
            buildJsonObject {
                put("op", "await_result")
                put("sessionId", sessionId)
            },
        )
        assertEquals(0, srvResult.getValue("exitCode").jsonPrimitive.int)
        val srvObj = srvResult.getValue("result").jsonObject
        assertEquals(REKEY_RECORD_COUNT, srvObj.getValue("recordCount").jsonPrimitive.int)
        assertTrue(srvObj.getValue("rekeySendCount").jsonPrimitive.int >= 3)
        assertTrue(srvObj.getValue("rekeyRecvCount").jsonPrimitive.int >= 3)

        // Direction 2: Python initiator -> iOS responder crossing 3+ rekeys.
        val (listenFd, listenPort) = bindLoopbackListener()
        val respStatic = generatedKeyPair()
        try {
            val dialDeferred = async {
                brokerRpc(
                    buildJsonObject {
                        put("op", "dial")
                        put("host", "127.0.0.1")
                        put("port", listenPort)
                        put("appId", appIdValue)
                        put("staticKeyHex", PYTHON_INITIATOR_KEY_HEX)
                        put("scenario", "raw-rekey-roundtrip")
                        put("rekeyInterval", REKEY_INTERVAL.toInt())
                    },
                )
            }
            val acceptedFd = withTimeout(TIMEOUT_MS) { acceptLoopback(listenFd) }
            val respRaw = PosixLoopbackRawConnection(acceptedFd)
            val respPump = SingleCollectorRawPump(respRaw, this)
            val respOutcome = withTimeout(TIMEOUT_MS) {
                driver.establish(respPump, NoiseRole.Responder, appIdValue, respStatic) { true }
            }
            var echoed = 0
            try {
                withTimeout(TIMEOUT_MS) {
                    respOutcome.connection.read().collect { record ->
                        if (record.contentEquals("DONE".encodeToByteArray())) {
                            respOutcome.connection.write("ACK-DONE".encodeToByteArray())
                        } else {
                            respOutcome.connection.write("kt-echo:".encodeToByteArray() + record)
                            echoed += 1
                        }
                    }
                }
            } finally {
                respOutcome.clearMetadata()
                respOutcome.connection.close()
            }
            assertEquals(REKEY_RECORD_COUNT, echoed)
            val dialResult = withTimeout(TIMEOUT_MS) { dialDeferred.await() }
            assertEquals(0, dialResult.getValue("exitCode").jsonPrimitive.int)
            val dialObj = dialResult.getValue("result").jsonObject
            assertEquals(REKEY_RECORD_COUNT, dialObj.getValue("recordCount").jsonPrimitive.int)
            assertTrue(dialObj.getValue("rekeySendCount").jsonPrimitive.int >= 3)
            assertTrue(dialObj.getValue("rekeyRecvCount").jsonPrimitive.int >= 3)
        } finally {
            close(listenFd)
            respStatic.destroy()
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

    private suspend fun brokerRpc(request: JsonObject): JsonObject = withContext(Dispatchers.IO) {
        val fd = connectLoopback(brokerPort, withSocketTimeouts = true)
        try {
            val payload = (request.toString() + "\n").encodeToByteArray()
            sendAll(fd, payload)
            val line = readLineUtf8(fd)
            val parsed = Json.parseToJsonElement(line).jsonObject
            assertEquals("true", parsed["ok"]?.jsonPrimitive?.content, "Broker RPC failed: $line")
            parsed
        } finally {
            close(fd)
        }
    }

    private fun writeBytesToPath(path: String, bytes: ByteArray) {
        val fd = open(path, O_WRONLY or O_CREAT or O_TRUNC, S_IRUSR or S_IWUSR)
        assertTrue(fd >= 0, "Failed to create temp file at $path (errno=$errno)")
        try {
            if (bytes.isNotEmpty()) {
                bytes.usePinned { pinned ->
                    var offset = 0
                    while (offset < bytes.size) {
                        val written = write(fd, pinned.addressOf(offset), (bytes.size - offset).toULong())
                        assertTrue(written > 0L, "Short write to $path (errno=$errno)")
                        offset += written.toInt()
                    }
                }
            }
        } finally {
            close(fd)
        }
    }

    private class OwnedLoopbackFd(private val fd: Int) {
        private val open = AtomicBoolean(true)
        private val refs = AtomicInt(1)

        fun isOpen(): Boolean = open.load()

        fun <T> withFd(block: (Int) -> T): T? {
            while (true) {
                val current = refs.load()
                if (current <= 0 || !open.load()) return null
                if (refs.compareAndSet(current, current + 1)) break
            }
            return try {
                block(fd)
            } finally {
                release()
            }
        }

        fun close() {
            if (open.compareAndSet(true, false)) {
                shutdown(fd, SHUT_RDWR)
                release()
            }
        }

        private fun release() {
            if (refs.fetchAndAdd(-1) == 1) {
                close(fd)
            }
        }
    }

    private sealed interface ListenerState {
        data object Idle : ListenerState
        data class Bound(val handle: OwnedLoopbackFd) : ListenerState
        data object Closed : ListenerState
    }

    private class PosixLoopbackDataTransport : DataTransport {
        override val type: TransportKind = TransportKind.LAN
        override val priority: Int = 100

        private val _boundPortFlow = MutableStateFlow(0)
        val boundPortFlow: StateFlow<Int> = _boundPortFlow.asStateFlow()

        private val closed = AtomicBoolean(false)
        private val listenerState = MutableStateFlow<ListenerState>(ListenerState.Idle)

        override suspend fun start(): Result<Unit> = runCatching {
            check(!closed.load()) { "Transport is closed" }
            if (listenerState.value !is ListenerState.Bound) {
                val (fd, port) = bindLoopbackListener()
                listenerState.value = ListenerState.Bound(OwnedLoopbackFd(fd))
                _boundPortFlow.value = port
            }
        }

        override suspend fun stop() {
            val previous = listenerState.value
            listenerState.value = if (closed.load()) ListenerState.Closed else ListenerState.Idle
            _boundPortFlow.value = 0
            (previous as? ListenerState.Bound)?.handle?.close()
        }

        override fun canConnect(peer: InternalPeer): Boolean =
            peer.transportHints.any { it.type == TransportKind.LAN && (it.port ?: 0) in 1..65_535 }

        override suspend fun connect(peer: InternalPeer): RawConnection = withContext(Dispatchers.IO) {
            val hint = peer.transportHints.first { it.type == TransportKind.LAN }
            val port = requireNotNull(hint.port) { "Missing LAN port hint" }
            PosixLoopbackRawConnection(connectLoopback(port, withSocketTimeouts = false))
        }

        override fun incomingConnections(): Flow<RawConnection> = flow {
            val state = listenerState.first { it !is ListenerState.Idle }
            val active = (state as? ListenerState.Bound)?.handle ?: return@flow
            if (closed.load()) return@flow
            while (currentCoroutineContext().isActive && !closed.load() && active.isOpen()) {
                val accepted = withContext(Dispatchers.IO) {
                    active.withFd { fd ->
                        val ready = pollReadable(fd, timeoutMillis = 50)
                        if (ready < 0) return@withFd -1
                        if (ready == 0) return@withFd -2
                        val clientFd = accept(fd, null, null)
                        if (clientFd < 0) {
                            if (errno == EINTR || errno == EAGAIN) -2 else -1
                        } else {
                            configureClientSocket(clientFd, withSocketTimeouts = false)
                            clientFd
                        }
                    } ?: -1
                }
                if (accepted == -1) break
                if (accepted == -2) continue
                emit(PosixLoopbackRawConnection(accepted))
            }
        }

        override suspend fun close() {
            closed.store(true)
            stop()
        }
    }

    private class PosixLoopbackRawConnection(
        private val fd: Int,
    ) : RawConnection {
        private val _state = MutableStateFlow(ConnectionState.Connected)
        override val state: StateFlow<ConnectionState> = _state.asStateFlow()
        private val closeRequested = AtomicBoolean(false)
        // Refcount: starts at 1 for connection ownership; active read/write borrow a ref so
        // close(fd) runs exactly once after close() AND all in-flight syscalls unwind.
        private val fdRefs = AtomicInt(1)

        private fun acquireFd(): Boolean {
            while (true) {
                val current = fdRefs.load()
                if (current <= 0 || closeRequested.load()) return false
                if (fdRefs.compareAndSet(current, current + 1)) return true
            }
        }

        private fun releaseFd() {
            if (fdRefs.fetchAndAdd(-1) == 1) {
                close(fd)
            }
        }

        override suspend fun write(bytes: ByteArray) {
            withContext(Dispatchers.IO) {
                check(acquireFd()) { "Connection is closed" }
                try {
                    sendAll(fd, bytes)
                } finally {
                    releaseFd()
                }
            }
        }

        override fun read(): Flow<ByteArray> = flow {
            if (!acquireFd()) {
                _state.value = ConnectionState.Closed
                return@flow
            }
            val buffer = ByteArray(16_384)
            try {
                while (!closeRequested.load() && currentCoroutineContext().isActive) {
                    val count = withContext(Dispatchers.IO) {
                        val ready = pollReadable(fd, timeoutMillis = 50)
                        if (ready < 0) return@withContext -1
                        if (ready == 0) return@withContext 0
                        val n = buffer.usePinned { pinned ->
                            recv(fd, pinned.addressOf(0), buffer.size.toULong(), 0)
                        }
                        when {
                            n > 0L -> n.toInt()
                            n == 0L -> -1
                            errno == EINTR || errno == EAGAIN -> 0
                            else -> -1
                        }
                    }
                    if (count < 0) break
                    if (count == 0) continue
                    emit(buffer.copyOf(count))
                }
            } finally {
                _state.value = ConnectionState.Closed
                releaseFd()
            }
        }

        override suspend fun close() {
            if (closeRequested.compareAndSet(false, true)) {
                _state.value = ConnectionState.Closed
                withContext(Dispatchers.IO) {
                    shutdown(fd, SHUT_WR)
                    shutdown(fd, SHUT_RDWR)
                    releaseFd()
                }
            }
        }
    }

    private companion object {
        const val DEFAULT_BROKER_PORT: Int = 47_891
        const val TIMEOUT_MS: Long = 30_000
        const val FILE_TIMEOUT_MS: Long = 60_000
        const val REKEY_INTERVAL: ULong = 4uL
        const val REKEY_RECORD_COUNT: Int = 14
        const val LOOPBACK_IPV4_NET_ORDER: UInt = 0x0100007Fu
        const val PYTHON_RESPONDER_KEY_HEX: String =
            "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
        const val PYTHON_INITIATOR_KEY_HEX: String =
            "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"

        fun htons(port: Int): UShort =
            (((port and 0xFF) shl 8) or ((port ushr 8) and 0xFF)).toUShort()

        fun ntohs(netPort: UShort): Int =
            ((netPort.toInt() and 0xFF) shl 8) or ((netPort.toInt() ushr 8) and 0xFF)

        fun configureClientSocket(fd: Int, withSocketTimeouts: Boolean) {
            memScoped {
                val one = alloc<IntVar>()
                one.value = 1
                setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, one.ptr, sizeOf<IntVar>().toUInt())
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, one.ptr, sizeOf<IntVar>().toUInt())
                if (withSocketTimeouts) {
                    val tv = alloc<timeval>()
                    tv.tv_sec = 35
                    tv.tv_usec = 0
                    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, tv.ptr, sizeOf<timeval>().toUInt())
                    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, tv.ptr, sizeOf<timeval>().toUInt())
                }
            }
        }

        fun connectLoopback(port: Int, withSocketTimeouts: Boolean): Int {
            val fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            check(fd >= 0) { "socket() failed (errno=$errno)" }
            configureClientSocket(fd, withSocketTimeouts = withSocketTimeouts)
            val rc = memScoped {
                val addr = alloc<sockaddr_in>()
                memset(addr.ptr, 0, sizeOf<sockaddr_in>().toULong())
                addr.sin_len = sizeOf<sockaddr_in>().toUByte()
                addr.sin_family = AF_INET.toUByte()
                addr.sin_port = htons(port)
                addr.sin_addr.s_addr = LOOPBACK_IPV4_NET_ORDER
                var connectRc: Int
                while (true) {
                    connectRc = connect(fd, addr.ptr.reinterpret(), sizeOf<sockaddr_in>().toUInt())
                    if (connectRc == 0 || errno != EINTR) break
                }
                connectRc
            }
            if (rc != 0) {
                val err = errno
                close(fd)
                error("connect(127.0.0.1:$port) failed (errno=$err); ensure interop broker is running")
            }
            return fd
        }

        fun bindLoopbackListener(): Pair<Int, Int> {
            val fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            check(fd >= 0) { "socket() failed (errno=$errno)" }
            memScoped {
                val one = alloc<IntVar>()
                one.value = 1
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, one.ptr, sizeOf<IntVar>().toUInt())
                setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, one.ptr, sizeOf<IntVar>().toUInt())
                val addr = alloc<sockaddr_in>()
                memset(addr.ptr, 0, sizeOf<sockaddr_in>().toULong())
                addr.sin_len = sizeOf<sockaddr_in>().toUByte()
                addr.sin_family = AF_INET.toUByte()
                addr.sin_port = 0u
                addr.sin_addr.s_addr = LOOPBACK_IPV4_NET_ORDER
                if (bind(fd, addr.ptr.reinterpret(), sizeOf<sockaddr_in>().toUInt()) != 0) {
                    val err = errno
                    close(fd)
                    error("bind(127.0.0.1:0) failed (errno=$err)")
                }
                if (listen(fd, 8) != 0) {
                    val err = errno
                    close(fd)
                    error("listen() failed (errno=$err)")
                }
                val bound = alloc<sockaddr_in>()
                val len = alloc<UIntVar>()
                len.value = sizeOf<sockaddr_in>().toUInt()
                if (getsockname(fd, bound.ptr.reinterpret(), len.ptr) != 0) {
                    val err = errno
                    close(fd)
                    error("getsockname() failed (errno=$err)")
                }
                return fd to ntohs(bound.sin_port)
            }
        }

        suspend fun acceptLoopback(listenFd: Int): Int = withContext(Dispatchers.IO) {
            while (currentCoroutineContext().isActive) {
                val ready = pollReadable(listenFd, timeoutMillis = 50)
                if (ready < 0) error("poll(accept) failed (errno=$errno)")
                if (ready == 0) continue
                val accepted = accept(listenFd, null, null)
                if (accepted >= 0) {
                    configureClientSocket(accepted, withSocketTimeouts = false)
                    return@withContext accepted
                }
                if (errno != EINTR && errno != EAGAIN) {
                    error("accept() failed (errno=$errno)")
                }
            }
            error("accept() cancelled")
        }

        fun pollReadable(fd: Int, timeoutMillis: Int): Int = memScoped {
            val pfd = alloc<pollfd>()
            pfd.fd = fd
            pfd.events = POLLIN.toShort()
            pfd.revents = 0
            val rc = poll(pfd.ptr, 1u, timeoutMillis)
            if (rc < 0) {
                if (errno == EINTR) 0 else rc
            } else if (rc > 0 && (pfd.revents.toInt() and POLLNVAL) != 0) {
                -1
            } else {
                rc
            }
        }

        fun sendAll(fd: Int, bytes: ByteArray) {
            if (bytes.isEmpty()) return
            bytes.usePinned { pinned ->
                var offset = 0
                while (offset < bytes.size) {
                    val sent = send(fd, pinned.addressOf(offset), (bytes.size - offset).toULong(), 0)
                    if (sent < 0L) {
                        if (errno == EINTR) continue
                        error("send() failed (errno=$errno)")
                    }
                    if (sent == 0L) error("send() returned 0 bytes")
                    offset += sent.toInt()
                }
            }
        }

        fun readLineUtf8(fd: Int): String {
            val out = mutableListOf<Byte>()
            val one = ByteArray(1)
            one.usePinned { pinned ->
                while (true) {
                    val n = recv(fd, pinned.addressOf(0), 1uL, 0)
                    if (n < 0L) {
                        if (errno == EINTR) continue
                        error("recv() failed reading broker line (errno=$errno)")
                    }
                    if (n == 0L) break
                    val b = one[0]
                    if (b == '\n'.code.toByte()) break
                    out += b
                }
            }
            return out.toByteArray().decodeToString()
        }
    }
}
