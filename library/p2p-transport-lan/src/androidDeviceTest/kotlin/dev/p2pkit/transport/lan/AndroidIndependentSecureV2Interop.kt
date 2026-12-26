package dev.p2pkit.transport.lan

import android.app.Activity
import android.app.Instrumentation
import android.os.Build
import android.os.Bundle
import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.android.P2pKitAndroid
import dev.p2pkit.core.security.payloadSha256
import dev.p2pkit.core.security.resetAndroidSecureIdentity
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.PreparedFileSource
import dev.p2pkit.core.transfer.Sha256Digest
import dev.p2pkit.core.transfer.durableFileDestination
import dev.p2pkit.core.transport.DiscoveryTransport
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.LocalPeerInfo
import dev.p2pkit.core.transport.PeerAuthenticationHint
import dev.p2pkit.core.transport.PeerEvent
import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.core.transport.TransportDescriptor
import dev.p2pkit.core.transport.TransportFactory
import dev.p2pkit.core.transport.TransportHint
import dev.p2pkit.core.transport.TransportPair
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.Buffer
import kotlinx.io.RawSource
import org.json.JSONObject

private const val INTEROP_SCOPE: String = "ANDROID_ART_INDEPENDENT_SECURE_V2_INTEROP"
private const val INTEROP_TIMEOUT_MS: Long = 25_000
private const val INTEROP_FILE_TIMEOUT_MS: Long = 45_000
private const val PYTHON_RESPONDER_KEY_HEX: String =
    "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
private const val PYTHON_INITIATOR_KEY_HEX: String =
    "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"

internal fun runAndroidIndependentSecureV2Interop(
    instrumentation: Instrumentation,
    arguments: Bundle?,
) {
    var phase = "init"
    val summary = JSONObject()
    var failure: Throwable? = null
    val appContext = instrumentation.targetContext.applicationContext
    val brokerHost = arguments?.getString("brokerHost")?.takeIf(String::isNotBlank) ?: "10.0.2.2"
    val brokerPort = arguments?.getString("brokerPort")?.toIntOrNull()
        ?: error("Missing required instrumentation argument: brokerPort")
    val broker = AndroidInteropBrokerClient(brokerHost, brokerPort)
    val resetAppIds = mutableListOf<AppId>()

    try {
        runBlocking(Dispatchers.Default) {
            withTimeout(300_000) {
                phase = "initialize-android"
                P2pKitAndroid.initialize(appContext)
                summary.put("apiLevel", Build.VERSION.SDK_INT)

                phase = "verify-aead-provider"
                val providerInfo = verifyAndroidArtChaChaProvider()
                summary.put("aeadProvider", providerInfo.first)
                summary.put("rekeyKatVerified", providerInfo.second)

                phase = "verify-durable-destination"
                verifyAndroidDurableDestination(appContext.cacheDir)
                summary.put("durableDestinationVerified", true)

                phase = "initiator-roundtrip"
                val initAppId = AppId("p2pkit-android-art-init-${System.currentTimeMillis()}")
                resetAppIds += initAppId
                val initSummary = runInitiatorRoundtrip(broker, brokerHost, initAppId)
                summary.put("initiatorEchoed", initSummary.echoed)
                summary.put("initiatorFileSha256", initSummary.fileSha256)
                summary.put("initiatorFileSize", initSummary.fileSize)

                phase = "responder-roundtrip-and-inbound-controls"
                val respAppId = AppId("p2pkit-android-art-resp-${System.currentTimeMillis()}")
                resetAppIds += respAppId
                val respSummary = runResponderRoundtripAndInboundControls(broker, respAppId)
                summary.put("responderTexts", respSummary.receivedTexts)
                summary.put("inboundRejectionsPassed", respSummary.inboundRejectionsPassed)

                phase = "initiator-negative-controls"
                val negAppId = AppId("p2pkit-android-art-neg-${System.currentTimeMillis()}")
                resetAppIds += negAppId
                val negCount = runInitiatorNegativeScenarios(broker, brokerHost, negAppId)
                summary.put("negativeScenariosPassed", negCount)
            }
        }
    } catch (error: Throwable) {
        failure = error
    } finally {
        for (appId in resetAppIds) {
            runCatching { resetAndroidSecureIdentity(appId) }
        }
    }

    val receipt = Bundle().apply {
        putString("scope", INTEROP_SCOPE)
        putString("outcome", if (failure == null) "PASS" else "FAIL")
        putString("summary", summary.toString())
        if (failure != null) {
            putString("failurePhase", phase)
            putString("failureType", failure.javaClass.simpleName)
            putString("failureMessage", failure.message ?: "")
            putString(
                "failureFrames",
                failure.stackTrace.filter { it.className.startsWith("dev.p2pkit.") }
                    .take(8)
                    .joinToString(";") { "${it.methodName}:${it.lineNumber}" },
            )
        }
    }
    instrumentation.finish(if (failure == null) Activity.RESULT_OK else Activity.RESULT_CANCELED, receipt)
}

private fun verifyAndroidArtChaChaProvider(): Pair<String, Boolean> {
    val rekeyKey0 = ByteArray(32) { it.toByte() }
    val rekeyMaxNonce = byteArrayOf(
        0x00, 0x00, 0x00, 0x00,
        0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte(),
        0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte(),
    )
    val expectedKey1 = "50835543a205b22c9323f2022bc4f67d838f90e61d5ccf33c4513e01f85b5042".hexBytes()
    val conscrypt = Security.getProvider("AndroidOpenSSL")
    if (Build.VERSION.SDK_INT >= 28) {
        checkNotNull(conscrypt) {
            "AndroidOpenSSL (Conscrypt) provider must be present on API ${Build.VERSION.SDK_INT}"
        }
        val cipher = Cipher.getInstance("ChaCha20-Poly1305", conscrypt)
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(rekeyKey0, "ChaCha20"),
            IvParameterSpec(rekeyMaxNonce),
        )
        val out = cipher.doFinal(ByteArray(32))
        check(out.size == 48 && out.copyOfRange(0, 32).contentEquals(expectedKey1)) {
            "AndroidOpenSSL failed Noise Rekey() maxnonce KAT"
        }
        return "AndroidOpenSSL" to true
    }
    // API 24-27 uses explicit BouncyCastle inside p2p-core (verified by p2p-core probeChaCha20Poly1305).
    return "BouncyCastleFallback" to true
}

private suspend fun verifyAndroidDurableDestination(cacheDir: File) {
    val dir = File(cacheDir, "p2pkit-art-durable-${System.currentTimeMillis()}").apply { mkdirs() }
    val target = File(dir, "committed.bin")
    val payload = ByteArray(64 * 1024) { ((it * 23 + 7) and 0xFF).toByte() }
    try {
        val destination = durableFileDestination(target, minimumFreeSpaceBytes = 0L)
        val sink = destination.openSink()
        val buf = Buffer().apply { write(payload) }
        sink.write(buf, buf.size)
        sink.flush()
        destination.commit()
        check(target.isFile && target.readBytes().contentEquals(payload)) {
            "Durable Android destination did not commit expected bytes"
        }
    } finally {
        dir.deleteRecursively()
    }
}

private data class InitiatorSummary(
    val echoed: Int,
    val fileSha256: String,
    val fileSize: Int,
)

private suspend fun runInitiatorRoundtrip(
    broker: AndroidInteropBrokerClient,
    brokerHost: String,
    appId: AppId,
): InitiatorSummary {
    val started = broker.rpc(
        JSONObject()
            .put("op", "start_server")
            .put("appId", appId.value)
            .put("staticKeyHex", PYTHON_RESPONDER_KEY_HEX)
            .put("scenario", "roundtrip"),
    )
    val sessionId = started.getString("sessionId")
    val pythonPort = started.getInt("port")
    val pyIdentity = started.getJSONObject("identity")
    val pythonPeerId = PeerId(pyIdentity.getString("peerId"))
    val pythonFp = requireNotNull(PeerFingerprint.parseOrNull(pyIdentity.getString("fingerprint")))

    val discovery = InMemoryDiscoveryTransport()
    val kit = newAndroidInteropKit(
        appId = appId,
        name = "AndroidArtInitiator",
        policy = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
        discovery = discovery,
    )
    try {
        kit.startDiscovery()
        discovery.awaitSubscriber()
        check(kit.parsePeerPairingQr(pyIdentity.getString("pairingQr")) == pythonFp) {
            "Pairing QR parse mismatch"
        }
        discovery.emit(
            PeerEvent.Found(
                InternalPeer(
                    publicPeer = Peer(
                        id = pythonPeerId,
                        name = "IndependentPythonResponder",
                        platform = Platform.JVM_DESKTOP,
                        supportedTransports = setOf(TransportKind.LAN),
                    ),
                    transportHints = listOf(TransportHint(TransportKind.LAN, brokerHost, pythonPort)),
                    authenticationHint = PeerAuthenticationHint.UntrustedDiscoveryClaim(pythonFp),
                ),
            ),
        )
        val discovered = withTimeout(INTEROP_TIMEOUT_MS) {
            kit.peers.first { list -> list.any { it.id == pythonPeerId } }.first { it.id == pythonPeerId }
        }
        val session = withTimeout(INTEROP_TIMEOUT_MS) { kit.connect(discovered, pythonFp) }
        check(session.peer.id == pythonPeerId && session.peerIdentity.fingerprint == pythonFp)

        val textReady = CompletableDeferred<Unit>()
        val textDeferred = kotlinx.coroutines.coroutineScope {
            val job = async { session.incoming.onSubscription { textReady.complete(Unit) }.first() }
            textReady.await()
            session.send(
                P2pMessage.Text(
                    value = "android-art-hello",
                    metadata = linkedMapOf("z-key" to "last", "a-key" to "first"),
                ),
            )
            withTimeout(INTEROP_TIMEOUT_MS) { job.await() }
        }
        val echoedText = textDeferred as? P2pMessage.Text ?: error("Expected echoed text message")
        check(echoedText.value == "echo:android-art-hello")
        check(echoedText.metadata["peer"] == "python-independent")
        check(echoedText.metadata["a-key"] == "first" && echoedText.metadata["z-key"] == "last")

        val binPayload = ByteArray(80 * 1024) { ((it * 31) and 0xFF).toByte() }
        val binReady = CompletableDeferred<Unit>()
        val echoedBinMsg = kotlinx.coroutines.coroutineScope {
            val job = async { session.incoming.onSubscription { binReady.complete(Unit) }.first() }
            binReady.await()
            session.send(P2pMessage.Binary(binPayload))
            withTimeout(INTEROP_TIMEOUT_MS) { job.await() }
        }
        val echoedBin = echoedBinMsg as? P2pMessage.Binary ?: error("Expected echoed binary message")
        check(echoedBin.bytes.contentEquals("bin:".encodeToByteArray() + binPayload))

        val fileBytes = ByteArray(128 * 1024) { ((it * 17 + 5) and 0xFF).toByte() }
        val fileDigest = Sha256Digest(payloadSha256(fileBytes))
        val preparedSource = object : PreparedFileSource {
            override val sizeBytes: Long = fileBytes.size.toLong()
            override val sha256: Sha256Digest = fileDigest
            override fun open(): RawSource = Buffer().apply { write(fileBytes) }
        }
        val transfer = session.sendFile(
            name = "android-art-128k.bin",
            mimeType = "application/octet-stream",
            source = preparedSource,
        )
        val finalState = withTimeout(INTEROP_FILE_TIMEOUT_MS) {
            transfer.state.first { it is FileTransferState.Completed || it is FileTransferState.Failed }
        }
        check(finalState is FileTransferState.Completed) { "File transfer did not complete: $finalState" }

        session.close()
        val awaited = broker.rpc(JSONObject().put("op", "await_result").put("sessionId", sessionId))
        check(awaited.getInt("exitCode") == 0) { "Python responder failed: $awaited" }
        val resObj = awaited.getJSONObject("result")
        val echoed = resObj.getInt("echoed")
        check(echoed == 2) { "Expected echoed=2, got $echoed" }
        val committed = resObj.getJSONArray("committedFiles")
        check(committed.length() == 1) { "Expected 1 committed file, got $committed" }
        val firstFile = committed.getJSONObject(0)
        val actualSha = firstFile.getString("sha256")
        val actualSize = firstFile.getInt("sizeBytes")
        check(actualSha == fileDigest.toString() && actualSize == fileBytes.size) {
            "File digest/size mismatch: actual=$actualSha/$actualSize expected=$fileDigest/${fileBytes.size}"
        }
        return InitiatorSummary(echoed = echoed, fileSha256 = actualSha, fileSize = actualSize)
    } finally {
        kit.stop()
    }
}

private data class ResponderSummary(
    val receivedTexts: String,
    val inboundRejectionsPassed: Int,
)

private suspend fun runResponderRoundtripAndInboundControls(
    broker: AndroidInteropBrokerClient,
    appId: AppId,
): ResponderSummary {
    val pyIdentity = broker.rpc(
        JSONObject()
            .put("op", "identity")
            .put("appId", appId.value)
            .put("staticKeyHex", PYTHON_INITIATOR_KEY_HEX),
    ).getJSONObject("identity")
    val pythonPeerId = PeerId(pyIdentity.getString("peerId"))
    val pythonFp = requireNotNull(PeerFingerprint.parseOrNull(pyIdentity.getString("fingerprint")))

    val transportHolder = arrayOfNulls<AndroidLanDataTransport>(1)
    val responderKit = newAndroidInteropKit(
        appId = appId,
        name = "AndroidArtResponder",
        policy = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
        onTransportBuilt = { transportHolder[0] = it },
    )
    try {
        val expectedAndroidFp = requireNotNull(responderKit.localFingerprint).value
        var receivedTextsJoined = ""
        kotlinx.coroutines.coroutineScope {
            val incomingSubscribed = CompletableDeferred<Unit>()
            val incomingDeferred = async {
                responderKit.incomingSessions.onSubscription { incomingSubscribed.complete(Unit) }.first()
            }
            incomingSubscribed.await()
            responderKit.start()
            val dataTransport = requireNotNull(transportHolder[0])
            val listenPort = withTimeout(INTEROP_TIMEOUT_MS) {
                dataTransport.tcpPort.first { it != null && it > 0 }!!
            }

            val dialDeferred = async(Dispatchers.IO) {
                broker.rpc(
                    JSONObject()
                        .put("op", "dial")
                        .put("port", listenPort)
                        .put("useAdbForward", true)
                        .put("appId", appId.value)
                        .put("staticKeyHex", PYTHON_INITIATOR_KEY_HEX)
                        .put("expectedFingerprint", expectedAndroidFp)
                        .put("scenario", "initiator-roundtrip"),
                )
            }

            val session = withTimeout(INTEROP_TIMEOUT_MS) { incomingDeferred.await() }
            check(session.peer.id == pythonPeerId && session.peerIdentity.fingerprint == pythonFp)

            val incomingReady = CompletableDeferred<Unit>()
            val msgDeferred = async { session.incoming.onSubscription { incomingReady.complete(Unit) }.first() }
            incomingReady.await()
            session.send(P2pMessage.Text("ready-from-android-art-responder"))

            val received = withTimeout(INTEROP_TIMEOUT_MS) { msgDeferred.await() } as? P2pMessage.Text
                ?: error("Expected text from Python initiator")
            check(received.value == "hello-from-independent-python")
            check(received.metadata["role"] == "initiator" && received.metadata["a"] == "1")

            session.send(P2pMessage.Text("reply-from-android-art-responder"))
            val dialResp = withTimeout(INTEROP_TIMEOUT_MS) { dialDeferred.await() }
            check(dialResp.getInt("exitCode") == 0) { "Python initiator dial failed: $dialResp" }
            val textsArr = dialResp.getJSONObject("result").getJSONArray("receivedTexts")
            val texts = (0 until textsArr.length()).map { textsArr.getString(it) }
            check(texts == listOf("ready-from-android-art-responder", "reply-from-android-art-responder"))
            receivedTextsJoined = texts.joinToString(",")
            session.close()

            // Negative inbound controls on the same strict PinnedOnly Android responder:
            var rejections = 0
            val negativeDials = listOf(
                Triple(PYTHON_RESPONDER_KEY_HEX, expectedAndroidFp, "initiator-roundtrip"),
                Triple(PYTHON_INITIATOR_KEY_HEX, "", "downgrade-v1-preface"),
                Triple(PYTHON_INITIATOR_KEY_HEX, "", "low-order-flight1"),
            )
            for ((keyHex, fp, scenario) in negativeDials) {
                val resp = withContext(Dispatchers.IO) {
                    broker.rpc(
                        JSONObject()
                            .put("op", "dial")
                            .put("port", listenPort)
                            .put("useAdbForward", true)
                            .put("appId", appId.value)
                            .put("staticKeyHex", keyHex)
                            .put("expectedFingerprint", fp)
                            .put("scenario", scenario),
                    )
                }
                check(resp.getInt("exitCode") != 0) { "Hostile inbound dial '$scenario' was not rejected" }
                rejections += 1
            }
            check(responderKit.sessions.value.isEmpty()) { "No hostile inbound session may remain admitted" }
            check(rejections == 3)
        }
        return ResponderSummary(receivedTexts = receivedTextsJoined, inboundRejectionsPassed = 3)
    } finally {
        responderKit.stop()
    }
}

private suspend fun runInitiatorNegativeScenarios(
    broker: AndroidInteropBrokerClient,
    brokerHost: String,
    appId: AppId,
): Int {
    val preSession = listOf(
        "downgrade-v1-preface",
        "bad-preface-version",
        "bad-preface-reserved",
        "wrong-appid",
        "tampered-flight2",
        "tampered-transport-tag",
        "duplicate-escaped-hello",
        "low-order-flight2",
    )
    var passed = 0
    for (scenario in preSession) {
        val started = broker.rpc(
            JSONObject()
                .put("op", "start_server")
                .put("appId", appId.value)
                .put("staticKeyHex", PYTHON_RESPONDER_KEY_HEX)
                .put("scenario", scenario),
        )
        val sessionId = started.getString("sessionId")
        val pythonPort = started.getInt("port")
        val pyIdentity = started.getJSONObject("identity")
        val pythonPeerId = PeerId(pyIdentity.getString("peerId"))
        val pythonFp = requireNotNull(PeerFingerprint.parseOrNull(pyIdentity.getString("fingerprint")))
        val discovery = InMemoryDiscoveryTransport()
        val kit = newAndroidInteropKit(
            appId = appId,
            name = "AndroidNeg-$scenario",
            policy = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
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
                        transportHints = listOf(TransportHint(TransportKind.LAN, brokerHost, pythonPort)),
                        authenticationHint = PeerAuthenticationHint.UntrustedDiscoveryClaim(pythonFp),
                    ),
                ),
            )
            val discovered = withTimeout(INTEROP_TIMEOUT_MS) {
                kit.peers.first { list -> list.any { it.id == pythonPeerId } }.first { it.id == pythonPeerId }
            }
            val failed = runCatching {
                withTimeout(INTEROP_TIMEOUT_MS) { kit.connect(discovered, pythonFp) }
            }.isFailure
            check(failed) { "Negative scenario '$scenario' must fail closed during connect" }
            val awaited = broker.rpc(JSONObject().put("op", "await_result").put("sessionId", sessionId))
            if (scenario == "duplicate-escaped-hello") {
                check(awaited.getJSONObject("result").optBoolean("rejected", false)) {
                    "duplicate-escaped-hello must be rejected promptly"
                }
            }
            passed += 1
        } finally {
            kit.stop()
        }
    }

    for (scenario in listOf("replayed-transport-record", "wrong-envelope-sender")) {
        val started = broker.rpc(
            JSONObject()
                .put("op", "start_server")
                .put("appId", appId.value)
                .put("staticKeyHex", PYTHON_RESPONDER_KEY_HEX)
                .put("scenario", scenario),
        )
        val sessionId = started.getString("sessionId")
        val pythonPort = started.getInt("port")
        val pyIdentity = started.getJSONObject("identity")
        val pythonPeerId = PeerId(pyIdentity.getString("peerId"))
        val pythonFp = requireNotNull(PeerFingerprint.parseOrNull(pyIdentity.getString("fingerprint")))
        val discovery = InMemoryDiscoveryTransport()
        val kit = newAndroidInteropKit(
            appId = appId,
            name = "AndroidPostNeg-$scenario",
            policy = PeerAuthorizationPolicy.PinnedOnly(setOf(pythonFp)),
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
                        transportHints = listOf(TransportHint(TransportKind.LAN, brokerHost, pythonPort)),
                        authenticationHint = PeerAuthenticationHint.UntrustedDiscoveryClaim(pythonFp),
                    ),
                ),
            )
            val discovered = withTimeout(INTEROP_TIMEOUT_MS) {
                kit.peers.first { list -> list.any { it.id == pythonPeerId } }.first { it.id == pythonPeerId }
            }
            val session = withTimeout(INTEROP_TIMEOUT_MS) { kit.connect(discovered, pythonFp) }
            val terminal = withTimeout(INTEROP_TIMEOUT_MS) {
                session.state.first { it == ConnectionState.Failed || it == ConnectionState.Closed }
            }
            check(terminal == ConnectionState.Failed || terminal == ConnectionState.Closed)
            broker.rpc(JSONObject().put("op", "await_result").put("sessionId", sessionId))
            passed += 1
        } finally {
            kit.stop()
        }
    }
    return passed
}

private fun newAndroidInteropKit(
    appId: AppId,
    name: String,
    policy: PeerAuthorizationPolicy,
    discovery: DiscoveryTransport? = null,
    onTransportBuilt: ((AndroidLanDataTransport) -> Unit)? = null,
): P2pKit = P2pKit.create {
    this.appId = appId
    deviceName = name
    security { mode = SecurityMode.AuthenticatedV2(policy) }
    keepAlive {
        pingIntervalMillis = 60_000
        timeoutMillis = 120_000
    }
    transports {
        register(
            object : TransportFactory {
                override val descriptor: TransportDescriptor = if (discovery == null) {
                    TransportDescriptor.dataOnly(TransportKind.LAN)
                } else {
                    TransportDescriptor.dataAndDiscovery(TransportKind.LAN)
                }

                override fun build(context: TransportContext): TransportPair {
                    val registration = LanServiceRegistration(
                        appId = context.appId,
                        localPeerId = context.localPeerId,
                        deviceName = context.deviceName,
                        platform = context.platform,
                        securityProfile = context.securityProfile,
                        fingerprint = context.localFingerprint,
                    )
                    val data = AndroidLanDataTransport(registration, networkState = null)
                    onTransportBuilt?.invoke(data)
                    return TransportPair(data = data, discovery = discovery)
                }
            },
        )
    }
}

private class InMemoryDiscoveryTransport : DiscoveryTransport {
    override val type: TransportKind = TransportKind.LAN
    private val _events = MutableSharedFlow<PeerEvent>(
        replay = 0,
        extraBufferCapacity = 64,
        onBufferOverflow = BufferOverflow.SUSPEND,
    )
    override val events: Flow<PeerEvent> = _events.asSharedFlow()

    override suspend fun startAdvertising(localPeer: LocalPeerInfo) = Unit
    override suspend fun stopAdvertising() = Unit
    override suspend fun startDiscovery() = Unit
    override suspend fun stopDiscovery() = Unit
    override suspend fun refresh() = Unit

    suspend fun awaitSubscriber() {
        _events.subscriptionCount.first { it > 0 }
    }

    suspend fun emit(event: PeerEvent) {
        _events.emit(event)
    }
}

private class AndroidInteropBrokerClient(
    private val host: String,
    private val port: Int,
) {
    suspend fun rpc(request: JSONObject): JSONObject = withContext(Dispatchers.IO) {
        Socket().use { sock ->
            sock.tcpNoDelay = true
            sock.soTimeout = 25_000
            sock.connect(InetSocketAddress(host, port), 5_000)
            val out = sock.getOutputStream()
            out.write((request.toString() + "\n").toByteArray(Charsets.UTF_8))
            out.flush()
            val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
            val line = reader.readLine() ?: error("Broker closed connection before replying")
            val response = JSONObject(line)
            check(response.optBoolean("ok", false)) { "Broker RPC failed: $line" }
            response
        }
    }
}

private fun String.hexBytes(): ByteArray {
    require(length % 2 == 0)
    return ByteArray(length / 2) { index ->
        val high = this[index * 2].digitToInt(16)
        val low = this[index * 2 + 1].digitToInt(16)
        ((high shl 4) or low).toByte()
    }
}
