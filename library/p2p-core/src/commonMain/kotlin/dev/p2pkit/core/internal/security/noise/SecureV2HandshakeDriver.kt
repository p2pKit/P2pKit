package dev.p2pkit.core.internal.security.noise

import dev.p2pkit.core.security.PlatformSecurityCryptography

internal class SecureV2HandshakeDriver(
    private val cryptography: PlatformSecurityCryptography,
    private val rekeyIntervalRecords: ULong = NOISE_TRANSPORT_REKEY_INTERVAL_RECORDS,
) {
    suspend fun establish(
        pump: SingleCollectorRawPump,
        role: NoiseRole,
        appId: String,
        localStatic: NoiseKeyPair,
        authorizeRemoteStatic: suspend (ByteArray) -> Boolean,
    ): SecureV2HandshakeOutcome {
        var localPreface: ByteArray? = null
        var remotePreface: ByteArray? = null
        var handshake: NoiseXXHandshake? = null
        var result: NoiseHandshakeResult? = null
        var succeeded = false
        try {
            val encodedLocalPreface = SecureV2Preface(role).encode()
            localPreface = encodedLocalPreface
            val activeHandshake = when (role) {
                NoiseRole.Initiator -> establishInitiator(
                    pump = pump,
                    appId = appId,
                    localStatic = localStatic,
                    encodedLocalPreface = encodedLocalPreface,
                    onRemotePreface = { remotePreface = it },
                    onHandshakeCreated = { handshake = it },
                    authorizeRemoteStatic = authorizeRemoteStatic,
                )
                NoiseRole.Responder -> establishResponder(
                    pump = pump,
                    appId = appId,
                    localStatic = localStatic,
                    encodedLocalPreface = encodedLocalPreface,
                    onRemotePreface = { remotePreface = it },
                    onHandshakeCreated = { handshake = it },
                    authorizeRemoteStatic = authorizeRemoteStatic,
                )
            }

            result = activeHandshake.takeResult()
            val remoteStaticPublicKey = result.copyRemoteStaticPublicKey()
            val handshakeHash = result.copyHandshakeHash()
            val connection = NoiseSecureRawConnection(
                pump = pump,
                sendCipher = result.sendCipher,
                receiveCipher = result.receiveCipher,
            )
            result.clearMetadata()
            succeeded = true
            return SecureV2HandshakeOutcome(
                connection = connection,
                remoteStaticPublicKey = remoteStaticPublicKey,
                handshakeHash = handshakeHash,
            )
        } catch (cause: Throwable) {
            try {
                pump.close()
            } catch (cleanup: Throwable) {
                cause.addSuppressed(cleanup)
            }
            throw cause
        } finally {
            localPreface?.wipe()
            remotePreface?.wipe()
            handshake?.destroy()
            if (!succeeded) result?.destroy()
        }
    }

    private suspend fun establishInitiator(
        pump: SingleCollectorRawPump,
        appId: String,
        localStatic: NoiseKeyPair,
        encodedLocalPreface: ByteArray,
        onRemotePreface: (ByteArray) -> Unit,
        onHandshakeCreated: (NoiseXXHandshake) -> Unit,
        authorizeRemoteStatic: suspend (ByteArray) -> Boolean,
    ): NoiseXXHandshake {
        val expectedResponderPreface = SecureV2Preface(NoiseRole.Responder).encode()
        try {
            val handshake = createHandshake(
                role = NoiseRole.Initiator,
                appId = appId,
                localStatic = localStatic,
                initiatorPreface = encodedLocalPreface,
                responderPreface = expectedResponderPreface,
            ).also(onHandshakeCreated)

            // Pipeline [initiatorPreface (16B) | Msg 1 frame (34B)] in one 50B write (-1 RTT).
            // Msg 1 contains only the ephemeral public key; static key and AppId are never
            // revealed before validating responderPreface and authorizing the responder static key.
            writePrefacedFlight(
                pump = pump,
                preface = encodedLocalPreface,
                flight = SecureV2HandshakeFlight.InitiatorMessageOne,
                message = handshake.writeMessage(ByteArray(0)),
            )

            val encodedRemotePreface = pump.readExactly(SECURE_V2_PREFACE_SIZE_BYTES)
            onRemotePreface(encodedRemotePreface)
            SecureV2Preface.decode(encodedRemotePreface, NoiseRole.Responder)
            if (!encodedRemotePreface.contentEquals(expectedResponderPreface)) {
                throw NoiseProtocolException("Responder preface did not match expected constant")
            }

            readFlight(pump, SecureV2HandshakeFlight.ResponderMessageTwo, handshake)
            authorize(handshake, authorizeRemoteStatic)
            writeFlight(
                pump = pump,
                flight = SecureV2HandshakeFlight.InitiatorMessageThree,
                message = handshake.writeMessage(ByteArray(0)),
            )
            return handshake
        } finally {
            expectedResponderPreface.wipe()
        }
    }

    private suspend fun establishResponder(
        pump: SingleCollectorRawPump,
        appId: String,
        localStatic: NoiseKeyPair,
        encodedLocalPreface: ByteArray,
        onRemotePreface: (ByteArray) -> Unit,
        onHandshakeCreated: (NoiseXXHandshake) -> Unit,
        authorizeRemoteStatic: suspend (ByteArray) -> Boolean,
    ): NoiseXXHandshake {
        // Validate initiator preface before creating Noise state, running X25519, or emitting
        // any bytes so invalid or downgrade peers fail closed with 0 bytes written and 0 Noise ops.
        val encodedRemotePreface = pump.readExactly(SECURE_V2_PREFACE_SIZE_BYTES)
        onRemotePreface(encodedRemotePreface)
        SecureV2Preface.decode(encodedRemotePreface, NoiseRole.Initiator)

        val handshake = createHandshake(
            role = NoiseRole.Responder,
            appId = appId,
            localStatic = localStatic,
            initiatorPreface = encodedRemotePreface,
            responderPreface = encodedLocalPreface,
        ).also(onHandshakeCreated)

        val msg1FrameBytes =
            SECURE_V2_HANDSHAKE_HEADER_SIZE_BYTES +
                SecureV2HandshakeFlight.InitiatorMessageOne.bodySizeBytes
        if (pump.hasBufferedBytes(msg1FrameBytes)) {
            // Pipelined initiator: Msg 1 is already buffered, so coalesce
            // [responderPreface (16B) | Msg 2 frame (98B)] into a single 114B write.
            readFlight(pump, SecureV2HandshakeFlight.InitiatorMessageOne, handshake)
            writePrefacedFlight(
                pump = pump,
                preface = encodedLocalPreface,
                flight = SecureV2HandshakeFlight.ResponderMessageTwo,
                message = handshake.writeMessage(ByteArray(0)),
            )
        } else {
            // Sequential initiator (or fragmented stream): send responderPreface first so
            // peers blocking on responderPreface before sending Msg 1 never deadlock.
            pump.write(encodedLocalPreface)
            readFlight(pump, SecureV2HandshakeFlight.InitiatorMessageOne, handshake)
            writeFlight(
                pump = pump,
                flight = SecureV2HandshakeFlight.ResponderMessageTwo,
                message = handshake.writeMessage(ByteArray(0)),
            )
        }

        readFlight(pump, SecureV2HandshakeFlight.InitiatorMessageThree, handshake)
        authorize(handshake, authorizeRemoteStatic)
        return handshake
    }

    private fun createHandshake(
        role: NoiseRole,
        appId: String,
        localStatic: NoiseKeyPair,
        initiatorPreface: ByteArray,
        responderPreface: ByteArray,
    ): NoiseXXHandshake {
        val prologue = SecureV2Prologue.encode(appId, initiatorPreface, responderPreface)
        return try {
            NoiseXXHandshake(
                role = role,
                localStatic = localStatic,
                ephemeralKeyPair = ::generateNoiseKeyPair,
                sha256 = cryptography::sha256,
                cryptography = cryptography,
                prologue = prologue,
                rekeyIntervalRecords = rekeyIntervalRecords,
            )
        } finally {
            prologue.wipe()
        }
    }

    private suspend fun authorize(
        handshake: NoiseXXHandshake,
        authorizeRemoteStatic: suspend (ByteArray) -> Boolean,
    ) {
        val remoteStatic = handshake.copyRemoteStaticPublicKey()
        try {
            if (!authorizeRemoteStatic(remoteStatic)) {
                throw NoiseAuthenticationException("Remote Noise static key was not authorized")
            }
        } finally {
            remoteStatic.wipe()
        }
    }

    private suspend fun writePrefacedFlight(
        pump: SingleCollectorRawPump,
        preface: ByteArray,
        flight: SecureV2HandshakeFlight,
        message: ByteArray,
    ) {
        var frame: ByteArray? = null
        var combined: ByteArray? = null
        try {
            frame = SecureV2EmptyHandshakeFrame.encode(flight, message)
            combined = ByteArray(preface.size + frame.size).also { out ->
                preface.copyInto(out, destinationOffset = 0)
                frame.copyInto(out, destinationOffset = preface.size)
            }
            pump.write(combined)
        } finally {
            message.wipe()
            frame?.wipe()
            combined?.wipe()
        }
    }

    private suspend fun writeFlight(
        pump: SingleCollectorRawPump,
        flight: SecureV2HandshakeFlight,
        message: ByteArray,
    ) {
        var frame: ByteArray? = null
        try {
            frame = SecureV2EmptyHandshakeFrame.encode(flight, message)
            pump.write(frame)
        } finally {
            message.wipe()
            frame?.wipe()
        }
    }

    private suspend fun readFlight(
        pump: SingleCollectorRawPump,
        flight: SecureV2HandshakeFlight,
        handshake: NoiseXXHandshake,
    ) {
        val header = pump.readExactly(SECURE_V2_HANDSHAKE_HEADER_SIZE_BYTES)
        val length = try {
            readU16BigEndian(header[0], header[1])
        } finally {
            header.wipe()
        }
        if (length != flight.bodySizeBytes) {
            throw NoiseProtocolException(
                "${flight.name} must contain exactly ${flight.bodySizeBytes} bytes; got $length",
            )
        }
        val message = pump.readExactly(length)
        try {
            handshake.readMessage(message).requireEmptyPayload()
        } finally {
            message.wipe()
        }
    }

    private fun generateNoiseKeyPair(): NoiseKeyPair {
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
}

internal class SecureV2HandshakeOutcome(
    val connection: NoiseSecureRawConnection,
    remoteStaticPublicKey: ByteArray,
    handshakeHash: ByteArray,
) {
    private val remoteStaticBytes = remoteStaticPublicKey.copyOf()
    private val handshakeHashBytes = handshakeHash.copyOf()

    init {
        remoteStaticPublicKey.wipe()
        handshakeHash.wipe()
    }

    fun copyRemoteStaticPublicKey(): ByteArray = remoteStaticBytes.copyOf()

    fun copyHandshakeHash(): ByteArray = handshakeHashBytes.copyOf()

    fun clearMetadata() {
        remoteStaticBytes.wipe()
        handshakeHashBytes.wipe()
    }
}

private fun ByteArray.requireEmptyPayload() {
    try {
        if (isNotEmpty()) {
            throw NoiseProtocolException("Secure protocol v2 Noise handshake payload must be empty")
        }
    } finally {
        wipe()
    }
}
