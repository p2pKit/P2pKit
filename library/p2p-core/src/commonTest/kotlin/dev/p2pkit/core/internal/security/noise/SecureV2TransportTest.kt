package dev.p2pkit.core.internal.security.noise

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.internal.security.ReconnectTransportRetirement
import dev.p2pkit.core.internal.security.SecureTerminalFailureSource
import dev.p2pkit.core.security.EncodedIdentityKeyPair
import dev.p2pkit.core.security.PlatformSecurityCryptography
import dev.p2pkit.core.security.platformSecurityCryptography
import dev.p2pkit.core.testfixtures.FakeConnectionPair
import dev.p2pkit.core.testfixtures.FakeRawConnection
import dev.p2pkit.core.testfixtures.WireDelivery
import dev.p2pkit.core.testfixtures.runWireTest
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class SecureV2TransportTest {
    private val cryptography: PlatformSecurityCryptography = platformSecurityCryptography()
    private val driver = SecureV2HandshakeDriver(cryptography)

    @Test
    fun oneRawCollectorCarriesPrefaceHandshakeAndBoundedEncryptedRecords() = runWireTest { delivery ->
        val pair = FakeConnectionPair(delivery)
        val initiatorRaw = CopyingRawConnection(pair.a)
        val responderRaw = CopyingRawConnection(pair.b)
        val initiatorPump = SingleCollectorRawPump(initiatorRaw, this)
        val responderPump = SingleCollectorRawPump(responderRaw, this)
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()

        val initiatorDeferred = async {
            driver.establish(initiatorPump, NoiseRole.Initiator, "secure.test", initiatorStatic) { true }
        }
        val responderDeferred = async {
            driver.establish(responderPump, NoiseRole.Responder, "secure.test", responderStatic) { true }
        }
        val initiator = initiatorDeferred.await()
        val responder = responderDeferred.await()
        try {
            assertEquals(1, initiatorRaw.readCalls)
            assertEquals(1, responderRaw.readCalls)
            assertContentEquals(
                responderStatic.copyPublicKey(),
                initiator.copyRemoteStaticPublicKey(),
            )
            assertContentEquals(
                initiatorStatic.copyPublicKey(),
                responder.copyRemoteStaticPublicKey(),
            )
            assertContentEquals(initiator.copyHandshakeHash(), responder.copyHandshakeHash())

            val plaintext = ByteArray(SECURE_RECORD_MAX_PLAINTEXT_BYTES * 2 + 37) { index ->
                (index * 31).toByte()
            }
            val received = async { responder.connection.read().take(3).toList() }
            initiator.connection.write(plaintext)
            val records = received.await()
            assertEquals(listOf(16_384, 16_384, 37), records.map(ByteArray::size))
            assertContentEquals(plaintext.copyOfRange(0, 16_384), records[0])
            assertContentEquals(plaintext.copyOfRange(16_384, 32_768), records[1])
            assertContentEquals(plaintext.copyOfRange(32_768, plaintext.size), records[2])

            // Two handshake writes ([initiatorPreface|msg1] 50B + msg3 66B) plus one
            // coalesced write carrying all three length-prefixed encrypted records;
            // wire ciphertext never equals plaintext.
            assertEquals(3, pair.a.writtenChunks.size)
            val transportWire = pair.a.writtenChunks.drop(2).fold(ByteArray(0)) { acc, bytes -> acc + bytes }
            val wireDecoder = SecureRecordDecoder()
            val wireRecords = wireDecoder.feed(transportWire)
            wireDecoder.finish()
            assertEquals(
                listOf(
                    16_384 + NOISE_AEAD_TAG_SIZE_BYTES,
                    16_384 + NOISE_AEAD_TAG_SIZE_BYTES,
                    37 + NOISE_AEAD_TAG_SIZE_BYTES,
                ),
                wireRecords.map(ByteArray::size),
            )
            assertEquals(false, pair.a.writtenChunks.drop(2).any { it.contentEquals(plaintext) })
            assertEquals(false, wireRecords[0].contentEquals(plaintext.copyOfRange(0, 16_384)))
            assertEquals(false, wireRecords[1].contentEquals(plaintext.copyOfRange(16_384, 32_768)))
            assertEquals(false, wireRecords[2].contentEquals(plaintext.copyOfRange(32_768, plaintext.size)))
        } finally {
            initiator.clearMetadata()
            responder.clearMetadata()
            initiator.connection.close()
            responder.connection.close()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun queuedTamperedRecordIsClassifiedBeforeSecureStateBecomesTerminal() = runWireTest { delivery ->
        val pair = FakeConnectionPair(delivery)
        val initiatorPump = SingleCollectorRawPump(CopyingRawConnection(pair.a), this)
        val responderPump = SingleCollectorRawPump(CopyingRawConnection(pair.b), this)
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        val initiatorDeferred = async {
            driver.establish(initiatorPump, NoiseRole.Initiator, "secure.test", initiatorStatic) { true }
        }
        val responderDeferred = async {
            driver.establish(responderPump, NoiseRole.Responder, "secure.test", responderStatic) { true }
        }
        val initiator = initiatorDeferred.await()
        val responder = responderDeferred.await()
        try {
            initiator.connection.write("tamper-me".encodeToByteArray())
            val encryptedRecord = pair.a.writtenChunks.last()
            encryptedRecord[encryptedRecord.lastIndex] =
                (encryptedRecord.last().toInt() xor 0x01).toByte()

            // Raw EOF is now queued behind the complete encrypted record.
            // The authenticated connection must not publish raw Closed before
            // its sole reader has verified that queued record.
            pair.a.close()
            testScheduler.runCurrent()
            assertEquals(ConnectionState.Connected, responder.connection.state.value)
            val failureSource = assertIs<SecureTerminalFailureSource>(responder.connection)
            assertEquals(null, failureSource.terminalFailure.value)

            assertFailsWith<NoiseAuthenticationException> {
                responder.connection.read().first()
            }
            assertEquals(ConnectionState.Failed, responder.connection.state.value)
            assertIs<P2pError.AuthenticationFailed>(failureSource.terminalFailure.value)
        } finally {
            initiator.clearMetadata()
            responder.clearMetadata()
            initiator.connection.close()
            responder.connection.close()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun localReconnectRetirementDrainsValidRecordBeforeClassifyingQueuedTamper() = runWireTest { delivery ->
        val pair = FakeConnectionPair(delivery)
        val initiatorPump = SingleCollectorRawPump(CopyingRawConnection(pair.a), this)
        val responderPump = SingleCollectorRawPump(CopyingRawConnection(pair.b), this)
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        val initiatorDeferred = async {
            driver.establish(initiatorPump, NoiseRole.Initiator, "secure.test", initiatorStatic) { true }
        }
        val responderDeferred = async {
            driver.establish(responderPump, NoiseRole.Responder, "secure.test", responderStatic) { true }
        }
        val initiator = initiatorDeferred.await()
        val responder = responderDeferred.await()
        try {
            // One valid prefix is a positive control: retirement must preserve
            // usable cipher state, not simply classify every remaining read as tampered.
            val validPrefix = "valid-before-retirement".encodeToByteArray()
            initiator.connection.write(validPrefix)
            initiator.connection.write("tamper-me".encodeToByteArray())
            val encryptedRecord = pair.a.writtenChunks.last()
            encryptedRecord[encryptedRecord.lastIndex] =
                (encryptedRecord.last().toInt() xor 0x01).toByte()
            testScheduler.runCurrent()
            assertEquals(ConnectionState.Connected, pair.b.state.value)

            // Enter a real secure write before retirement, held inside the raw
            // transport. Capture its result so the expected failure cannot cancel this test.
            pair.b.suspendWrites()
            val attemptsBeforeBlockedWrite = pair.b.writeAttempts
            val blockedWrite = async(start = CoroutineStart.UNDISPATCHED) {
                runCatching { responder.connection.write("blocked-old-write".encodeToByteArray()) }
            }
            assertEquals(attemptsBeforeBlockedWrite + 1, pair.b.writeAttempts)
            assertEquals(false, blockedWrite.isCompleted)

            // Unlike the existing remote-EOF control, the receiver itself
            // retires its raw transport while its secure reader has not started.
            assertIs<ReconnectTransportRetirement>(responder.connection).retireTransportForReconnect()
            assertEquals(ConnectionState.Closed, pair.b.state.value)
            testScheduler.runCurrent()
            val blockedFailure = assertIs<IllegalStateException>(blockedWrite.await().exceptionOrNull())
            assertEquals("connection closed while write was suspended", blockedFailure.message)
            assertEquals(ConnectionState.Connected, responder.connection.state.value)
            val failureSource = assertIs<SecureTerminalFailureSource>(responder.connection)
            assertEquals(null, failureSource.terminalFailure.value)

            // A newly submitted write must be rejected before another raw write,
            // without turning write refusal into destructive receive-side cleanup.
            val attemptsAfterRetirement = pair.b.writeAttempts
            assertFailsWith<IllegalStateException> {
                responder.connection.write("rejected-new-write".encodeToByteArray())
            }
            assertEquals(attemptsAfterRetirement, pair.b.writeAttempts)
            assertEquals(ConnectionState.Connected, responder.connection.state.value)
            assertEquals(null, failureSource.terminalFailure.value)

            val delivered = mutableListOf<ByteArray>()
            assertFailsWith<NoiseAuthenticationException> {
                responder.connection.read().collect { delivered += it }
            }
            assertEquals(1, delivered.size, "only the valid queued record may publish plaintext")
            assertContentEquals(validPrefix, delivered.single())
            assertEquals(ConnectionState.Failed, responder.connection.state.value)
            assertIs<P2pError.AuthenticationFailed>(failureSource.terminalFailure.value)
        } finally {
            // An earlier assertion must not leave the fixture's non-cancellable writer parked.
            pair.b.resumeWrites()
            initiator.clearMetadata()
            responder.clearMetadata()
            initiator.connection.close()
            responder.connection.close()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun truncatedRecordHeaderOrCiphertextFailsWithoutDeliveringPlaintext() =
        runWireTest { delivery ->
            for (truncated in listOf(byteArrayOf(0), byteArrayOf(0, 32, 1, 2, 3))) {
                val pair = FakeConnectionPair(delivery)
                val initiatorPump = SingleCollectorRawPump(CopyingRawConnection(pair.a), this)
                val responderPump = SingleCollectorRawPump(CopyingRawConnection(pair.b), this)
                val initiatorStatic = generatedKeyPair()
                val responderStatic = generatedKeyPair()
                var initiator: SecureV2HandshakeOutcome? = null
                var responder: SecureV2HandshakeOutcome? = null
                try {
                    val first = async {
                        driver.establish(initiatorPump, NoiseRole.Initiator, "secure.test", initiatorStatic) { true }
                    }
                    val second = async {
                        driver.establish(responderPump, NoiseRole.Responder, "secure.test", responderStatic) { true }
                    }
                    initiator = first.await()
                    val secureResponder = second.await().also { responder = it }
                    pair.a.write(truncated)
                    pair.a.close()
                    val delivered = mutableListOf<ByteArray>()
                    assertFailsWith<NoiseTransportEofException> {
                        secureResponder.connection.read().collect { delivered += it }
                    }
                    assertEquals(0, delivered.size, "an incomplete authenticated record must never publish plaintext")
                    assertEquals(ConnectionState.Failed, secureResponder.connection.state.value)
                    assertEquals(ConnectionState.Closed, pair.a.state.value)
                    assertEquals(ConnectionState.Closed, pair.b.state.value)
                } finally {
                    initiator?.clearMetadata()
                    responder?.clearMetadata()
                    initiator?.connection?.close()
                    responder?.connection?.close()
                    initiatorPump.close()
                    responderPump.close()
                    initiatorStatic.destroy()
                    responderStatic.destroy()
                }
            }
        }

    @Test
    fun malformedRecordHeaderPublishesTerminalProtocolFailure() = runTest {
        val pair = FakeConnectionPair()
        val initiatorPump = SingleCollectorRawPump(CopyingRawConnection(pair.a), this)
        val responderPump = SingleCollectorRawPump(CopyingRawConnection(pair.b), this)
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        val initiatorDeferred = async {
            driver.establish(initiatorPump, NoiseRole.Initiator, "secure.test", initiatorStatic) { true }
        }
        val responderDeferred = async {
            driver.establish(responderPump, NoiseRole.Responder, "secure.test", responderStatic) { true }
        }
        val initiator = initiatorDeferred.await()
        val responder = responderDeferred.await()
        try {
            // Ciphertext length zero is structurally invalid even before
            // authentication; inject it below the encrypted writer.
            pair.a.write(byteArrayOf(0, 0))
            val failureSource = assertIs<SecureTerminalFailureSource>(responder.connection)

            assertFailsWith<NoiseProtocolException> {
                responder.connection.read().first()
            }

            assertEquals(ConnectionState.Failed, responder.connection.state.value)
            assertIs<P2pError.ProtocolError>(failureSource.terminalFailure.value)
        } finally {
            initiator.clearMetadata()
            responder.clearMetadata()
            initiator.connection.close()
            responder.connection.close()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun unsupportedPrefaceClosesPumpWithoutNoiseOrPlaintextFallback() = runWireTest { delivery ->
        val pair = FakeConnectionPair(delivery)
        val initiatorRaw = CopyingRawConnection(pair.a)
        val peerRaw = CopyingRawConnection(pair.b)
        val pump = SingleCollectorRawPump(initiatorRaw, this)
        val localStatic = generatedKeyPair()
        val peer = launch {
            peerRaw.read().first()
            peerRaw.write(ByteArray(SECURE_V2_PREFACE_SIZE_BYTES))
        }
        try {
            assertFailsWith<NoiseProtocolException> {
                driver.establish(pump, NoiseRole.Initiator, "secure.test", localStatic) { true }
            }
            peer.join()
            assertEquals(ConnectionState.Closed, pair.a.state.value)
            assertEquals(1, pair.a.writeAttempts)
        } finally {
            localStatic.destroy()
            peerRaw.close()
        }
    }

    @Test
    fun rejectedResponderStaticNeverRevealsInitiatorStaticOrWritesThirdFlight() = runTest {
        val pair = FakeConnectionPair()
        val initiatorPump = SingleCollectorRawPump(CopyingRawConnection(pair.a), this)
        val responderPump = SingleCollectorRawPump(CopyingRawConnection(pair.b), this)
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        var initiatorAuthorizationCalls = 0

        try {
            supervisorScope {
                val initiatorDeferred = async {
                    driver.establish(
                        initiatorPump,
                        NoiseRole.Initiator,
                        "secure.test",
                        initiatorStatic,
                    ) {
                        initiatorAuthorizationCalls += 1
                        false
                    }
                }
                val responderDeferred = async {
                    driver.establish(
                        responderPump,
                        NoiseRole.Responder,
                        "secure.test",
                        responderStatic,
                    ) { true }
                }
                assertFailsWith<NoiseAuthenticationException> { initiatorDeferred.await() }
                assertFailsWith<NoiseTransportEofException> { responderDeferred.await() }
            }
            assertEquals(1, initiatorAuthorizationCalls)
            // Initiator wrote only its pipelined [preface (16B) | msg1 frame (34B)] = 50B.
            // Message 3, which contains its encrypted static key, was never emitted.
            assertEquals(1, pair.a.writeAttempts)
            assertEquals(1, pair.a.writtenChunks.size)
            assertEquals(50, pair.a.writtenChunks.single().size)
        } finally {
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun pipelinedHandshakeCoalescesInitiatorAndResponderFirstFlights() = runTest {
        val pair = FakeConnectionPair(WireDelivery.Exact)
        val initiatorPump = SingleCollectorRawPump(CopyingRawConnection(pair.a), this)
        val responderPump = SingleCollectorRawPump(CopyingRawConnection(pair.b), this)
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        val initiatorDeferred = async {
            driver.establish(initiatorPump, NoiseRole.Initiator, "secure.pipelined", initiatorStatic) { true }
        }
        val responderDeferred = async {
            driver.establish(responderPump, NoiseRole.Responder, "secure.pipelined", responderStatic) { true }
        }
        val initiator = initiatorDeferred.await()
        val responder = responderDeferred.await()
        try {
            // New <-> New completes in 1.5 RTT: Initiator [50B, 66B], Responder [114B].
            assertEquals(listOf(50, 66), pair.a.writtenChunks.map(ByteArray::size))
            assertEquals(listOf(114), pair.b.writtenChunks.map(ByteArray::size))
            assertContentEquals(initiator.copyHandshakeHash(), responder.copyHandshakeHash())
            assertContentEquals(responderStatic.copyPublicKey(), initiator.copyRemoteStaticPublicKey())
            assertContentEquals(initiatorStatic.copyPublicKey(), responder.copyRemoteStaticPublicKey())
        } finally {
            initiator.clearMetadata()
            responder.clearMetadata()
            initiator.connection.close()
            responder.connection.close()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun pipelinedResponderInteroperatesWithSequentialInitiatorWithoutDeadlock() = runTest {
        val pair = FakeConnectionPair(WireDelivery.Exact)
        val sequentialRaw = CopyingRawConnection(pair.a)
        val responderRaw = CopyingRawConnection(pair.b)
        val sequentialPump = SingleCollectorRawPump(sequentialRaw, this)
        val responderPump = SingleCollectorRawPump(responderRaw, this)
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        val appId = "secure.sequential.compat"
        val responderDeferred = async {
            driver.establish(responderPump, NoiseRole.Responder, appId, responderStatic) { true }
        }
        var sequentialHandshake: NoiseXXHandshake? = null
        var sequentialResult: NoiseHandshakeResult? = null
        var sequentialConn: NoiseSecureRawConnection? = null
        try {
            // Emulate a pre-pipelining sequential initiator: send ONLY the 16B preface and block
            // waiting for the 16B responderPreface BEFORE emitting Msg 1.
            val initPreface = SecureV2Preface(NoiseRole.Initiator).encode()
            sequentialPump.write(initPreface)
            val respPreface = sequentialPump.readExactly(SECURE_V2_PREFACE_SIZE_BYTES)
            SecureV2Preface.decode(respPreface, NoiseRole.Responder)

            val prologue = SecureV2Prologue.encode(appId, initPreface, respPreface)
            val handshake = NoiseXXHandshake(
                role = NoiseRole.Initiator,
                localStatic = initiatorStatic,
                ephemeralKeyPair = ::generatedKeyPair,
                sha256 = cryptography::sha256,
                cryptography = cryptography,
                prologue = prologue,
            ).also { sequentialHandshake = it }
            prologue.wipe()

            val msg1 = handshake.writeMessage(ByteArray(0))
            sequentialPump.write(SecureV2EmptyHandshakeFrame.encode(SecureV2HandshakeFlight.InitiatorMessageOne, msg1))
            val msg2Header = sequentialPump.readExactly(SECURE_V2_HANDSHAKE_HEADER_SIZE_BYTES)
            val msg2Len = readU16BigEndian(msg2Header[0], msg2Header[1])
            assertEquals(SecureV2HandshakeFlight.ResponderMessageTwo.bodySizeBytes, msg2Len)
            val msg2 = sequentialPump.readExactly(msg2Len)
            assertEquals(0, handshake.readMessage(msg2).size)
            val msg3 = handshake.writeMessage(ByteArray(0))
            sequentialPump.write(
                SecureV2EmptyHandshakeFrame.encode(SecureV2HandshakeFlight.InitiatorMessageThree, msg3)
            )

            val result = handshake.takeResult().also { sequentialResult = it }
            val responder = responderDeferred.await()
            try {
                // Responder fell back to non-coalesced [16B preface, 98B Msg 2] to avoid deadlock.
                assertEquals(listOf(16, 98), pair.b.writtenChunks.map(ByteArray::size))
                assertContentEquals(result.copyHandshakeHash(), responder.copyHandshakeHash())
                val conn = NoiseSecureRawConnection(
                    pump = sequentialPump,
                    sendCipher = result.sendCipher,
                    receiveCipher = result.receiveCipher,
                ).also { sequentialConn = it }
                result.clearMetadata()

                val received = async { responder.connection.read().first() }
                conn.write("sequential-initiator-ok".encodeToByteArray())
                assertContentEquals("sequential-initiator-ok".encodeToByteArray(), received.await())
            } finally {
                responder.clearMetadata()
                responder.connection.close()
            }
        } finally {
            sequentialHandshake?.destroy()
            if (sequentialConn != null) {
                sequentialConn.close()
            } else {
                sequentialResult?.destroy()
                sequentialPump.close()
            }
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun responderRejectsBadPrefaceWithZeroWritesAndZeroCryptoOperations() = runWireTest { delivery ->
        val pair = FakeConnectionPair(delivery)
        val peerRaw = CopyingRawConnection(pair.a)
        val responderRaw = CopyingRawConnection(pair.b)
        val responderPump = SingleCollectorRawPump(responderRaw, this)
        val responderStatic = generatedKeyPair()
        var cryptoOperations = 0
        val countingCrypto = object : PlatformSecurityCryptography by cryptography {
            override fun generateX25519KeyPair(): EncodedIdentityKeyPair {
                cryptoOperations += 1
                return cryptography.generateX25519KeyPair()
            }

            override fun x25519(privateKey: ByteArray, publicKey: ByteArray): ByteArray {
                cryptoOperations += 1
                return cryptography.x25519(privateKey, publicKey)
            }

            override fun chacha20Poly1305Encrypt(
                key: ByteArray,
                nonce: ByteArray,
                associatedData: ByteArray,
                plaintext: ByteArray,
            ): ByteArray {
                cryptoOperations += 1
                return cryptography.chacha20Poly1305Encrypt(key, nonce, associatedData, plaintext)
            }
        }
        val countingDriver = SecureV2HandshakeDriver(countingCrypto)
        val peer = launch {
            peerRaw.write(ByteArray(SECURE_V2_PREFACE_SIZE_BYTES + 34))
        }
        try {
            assertFailsWith<NoiseProtocolException> {
                countingDriver.establish(responderPump, NoiseRole.Responder, "secure.test", responderStatic) { true }
            }
            peer.join()
            assertEquals(0, pair.b.writeAttempts)
            assertEquals(0, pair.b.writtenChunks.size)
            assertEquals(0, cryptoOperations)
            assertEquals(ConnectionState.Closed, pair.b.state.value)
        } finally {
            responderStatic.destroy()
            peerRaw.close()
        }
    }

    @Test
    fun ambiguousRawWriteFailureClosesConnectionAndRejectsRetry() = runTest {
        val pair = FakeConnectionPair()
        val initiatorPump = SingleCollectorRawPump(CopyingRawConnection(pair.a), this)
        val responderPump = SingleCollectorRawPump(CopyingRawConnection(pair.b), this)
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        val initiatorDeferred = async {
            driver.establish(initiatorPump, NoiseRole.Initiator, "secure.test", initiatorStatic) { true }
        }
        val responderDeferred = async {
            driver.establish(responderPump, NoiseRole.Responder, "secure.test", responderStatic) { true }
        }
        val initiator = initiatorDeferred.await()
        val responder = responderDeferred.await()
        try {
            pair.a.failNextWrite(IllegalStateException("ambiguous raw write"))
            val first = assertFailsWith<IllegalStateException> {
                initiator.connection.write("secret".encodeToByteArray())
            }
            assertEquals("ambiguous raw write", first.message)
            assertFailsWith<IllegalStateException> {
                initiator.connection.write("retry".encodeToByteArray())
            }
            assertEquals(ConnectionState.Closed, pair.a.state.value)
        } finally {
            initiator.clearMetadata()
            responder.clearMetadata()
            initiator.connection.close()
            responder.connection.close()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    @OptIn(ExperimentalAtomicApi::class)
    fun closeDestroysReceiveCipherEvenWhenWriterWedgesOnWriteMutex() = runTest {
        val raw = WedgedWriteRawConnection()
        val pump = SingleCollectorRawPump(raw, this)
        testScheduler.runCurrent()
        val sendCrypto = DestroyCountingNoiseCryptography(cryptography)
        val receiveCrypto = DestroyCountingNoiseCryptography(cryptography)
        val sendCipher = NoiseCipherState(sendCrypto, key = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { (it + 1).toByte() })
        val receiveCipher = NoiseCipherState(
            receiveCrypto,
            key = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { (it + 65).toByte() },
        )
        val secure = NoiseSecureRawConnection(
            pump = pump,
            sendCipher = sendCipher,
            receiveCipher = receiveCipher,
            cipherCleanupTimeoutMillis = 150L,
        )
        val wedgedWrite = launch(start = CoroutineStart.UNDISPATCHED) {
            runCatching { secure.write("stuck-write".encodeToByteArray()) }
        }
        try {
            assertTrue(raw.writeEntered.isCompleted, "wedged writer must hold writeMutex before close()")
            assertFalse(wedgedWrite.isCompleted)
            assertTrue(sendCipher.hasKey())
            assertTrue(receiveCipher.hasKey())

            val failure = assertFailsWith<NoiseProtocolException> { secure.close() }
            assertTrue(
                failure.message?.contains("send cipher") == true,
                "expected send cipher timeout, got ${failure.message}",
            )
            assertEquals(ConnectionState.Closed, raw.state.value)
            assertEquals(ConnectionState.Closed, secure.state.value)
            assertFalse(
                receiveCipher.hasKey(),
                "receiveCipher must be wiped even when writeMutex is held by a wedged writer",
            )
            assertEquals(1, receiveCrypto.destroyCount.load())
            assertFailsWith<NoiseProtocolException> {
                receiveCipher.decryptWithAd(ByteArray(0), ByteArray(NOISE_AEAD_TAG_SIZE_BYTES))
            }

            raw.releaseWrite.complete(Unit)
            wedgedWrite.join()
            assertFalse(sendCipher.hasKey(), "sendCipher must also wipe once the wedged writer unwinds")
            assertEquals(1, sendCrypto.destroyCount.load())
        } finally {
            raw.releaseWrite.complete(Unit)
            wedgedWrite.join()
            sendCipher.destroy()
            receiveCipher.destroy()
            pump.close()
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
}

private class CopyingRawConnection(
    private val delegate: FakeRawConnection,
) : RawConnection {
    var readCalls: Int = 0
        private set

    override val state: StateFlow<ConnectionState> get() = delegate.state

    override suspend fun write(bytes: ByteArray) {
        delegate.write(bytes.copyOf())
    }

    override fun read(): Flow<ByteArray> {
        readCalls += 1
        return delegate.read()
    }

    override suspend fun close() {
        delegate.close()
    }
}

private class WedgedWriteRawConnection : RawConnection {
    private val mutableState = MutableStateFlow(ConnectionState.Connected)
    private val incoming = Channel<ByteArray>(Channel.BUFFERED)
    val writeEntered = CompletableDeferred<Unit>()
    val releaseWrite = CompletableDeferred<Unit>()

    override val state: StateFlow<ConnectionState> = mutableState.asStateFlow()

    override suspend fun write(bytes: ByteArray) {
        writeEntered.complete(Unit)
        withContext(NonCancellable) { releaseWrite.await() }
        throw IllegalStateException("wedged writer released after close")
    }

    override fun read(): Flow<ByteArray> = incoming.receiveAsFlow()

    override suspend fun close() {
        mutableState.value = ConnectionState.Closed
        incoming.close()
    }
}

@OptIn(ExperimentalAtomicApi::class)
private class DestroyCountingNoiseCryptography(
    private val delegate: PlatformSecurityCryptography,
) : NoiseCryptography by delegate {
    val destroyCount = AtomicInt(0)

    override fun newChaCha20Poly1305Cipher(key: ByteArray): NoiseAeadCipher? {
        val inner = delegate.newChaCha20Poly1305Cipher(key) ?: return null
        return object : NoiseAeadCipher by inner {
            override fun destroy() {
                destroyCount.addAndFetch(1)
                inner.destroy()
            }
        }
    }
}
