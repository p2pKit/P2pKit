package dev.p2pkit.core.internal.security.noise

import dev.p2pkit.core.security.PlatformSecurityCryptography
import dev.p2pkit.core.security.platformSecurityCryptography
import dev.p2pkit.core.testfixtures.TrackingSecurityCryptography
import kotlinx.coroutines.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NoiseXXHandshakeTest {
    private val cryptography: PlatformSecurityCryptography = platformSecurityCryptography()

    @Test
    fun cacophonyNoiseXx25519ChaChaPolySha256Vector() {
        val initiatorStatic = keyPair(INITIATOR_STATIC_PRIVATE)
        val responderStatic = keyPair(RESPONDER_STATIC_PRIVATE)
        val initiator = handshake(
            role = NoiseRole.Initiator,
            static = initiatorStatic,
            ephemeralPrivate = INITIATOR_EPHEMERAL_PRIVATE,
            prologue = CACOPHONY_PROLOGUE.hexBytes(),
        )
        val responder = handshake(
            role = NoiseRole.Responder,
            static = responderStatic,
            ephemeralPrivate = RESPONDER_EPHEMERAL_PRIVATE,
            prologue = CACOPHONY_PROLOGUE.hexBytes(),
        )

        try {
            val messageOnePayload = MESSAGE_ONE_PAYLOAD.hexBytes()
            val messageOne = initiator.writeMessage(messageOnePayload)
            assertHexEquals(MESSAGE_ONE_CIPHERTEXT, messageOne)
            assertContentEquals(messageOnePayload, responder.readMessage(messageOne))

            val messageTwoPayload = MESSAGE_TWO_PAYLOAD.hexBytes()
            val messageTwo = responder.writeMessage(messageTwoPayload)
            assertHexEquals(MESSAGE_TWO_CIPHERTEXT, messageTwo)
            assertContentEquals(messageTwoPayload, initiator.readMessage(messageTwo))

            val messageThreePayload = MESSAGE_THREE_PAYLOAD.hexBytes()
            val messageThree = initiator.writeMessage(messageThreePayload)
            assertHexEquals(MESSAGE_THREE_CIPHERTEXT, messageThree)
            assertContentEquals(messageThreePayload, responder.readMessage(messageThree))

            val initiatorResult = initiator.takeResult()
            val responderResult = responder.takeResult()
            try {
                assertHexEquals(CACOPHONY_HANDSHAKE_HASH, initiatorResult.copyHandshakeHash())
                assertHexEquals(CACOPHONY_HANDSHAKE_HASH, responderResult.copyHandshakeHash())
                assertContentEquals(
                    responderStatic.copyPublicKey(),
                    initiatorResult.copyRemoteStaticPublicKey(),
                )
                assertContentEquals(
                    initiatorStatic.copyPublicKey(),
                    responderResult.copyRemoteStaticPublicKey(),
                )

                val responderTransportPlaintext = TRANSPORT_RESPONDER_ONE_PAYLOAD.hexBytes()
                val responderTransportCiphertext = responderResult.sendCipher.encryptWithAd(
                    ByteArray(0),
                    responderTransportPlaintext,
                )
                assertHexEquals(TRANSPORT_RESPONDER_ONE_CIPHERTEXT, responderTransportCiphertext)
                assertContentEquals(
                    responderTransportPlaintext,
                    initiatorResult.receiveCipher.decryptWithAd(ByteArray(0), responderTransportCiphertext),
                )

                val initiatorTransportPlaintext = TRANSPORT_INITIATOR_PAYLOAD.hexBytes()
                val initiatorTransportCiphertext = initiatorResult.sendCipher.encryptWithAd(
                    ByteArray(0),
                    initiatorTransportPlaintext,
                )
                assertHexEquals(TRANSPORT_INITIATOR_CIPHERTEXT, initiatorTransportCiphertext)
                assertContentEquals(
                    initiatorTransportPlaintext,
                    responderResult.receiveCipher.decryptWithAd(ByteArray(0), initiatorTransportCiphertext),
                )

                val responderTransportPlaintextTwo = TRANSPORT_RESPONDER_TWO_PAYLOAD.hexBytes()
                val responderTransportCiphertextTwo = responderResult.sendCipher.encryptWithAd(
                    ByteArray(0),
                    responderTransportPlaintextTwo,
                )
                assertHexEquals(TRANSPORT_RESPONDER_TWO_CIPHERTEXT, responderTransportCiphertextTwo)
                assertContentEquals(
                    responderTransportPlaintextTwo,
                    initiatorResult.receiveCipher.decryptWithAd(ByteArray(0), responderTransportCiphertextTwo),
                )
            } finally {
                initiatorResult.destroy()
                responderResult.destroy()
            }
        } finally {
            initiator.destroy()
            responder.destroy()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun productionEmptyPayloadFlightsHaveExactBodiesAndCompletedStateIsImmutable() {
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        val initiator = generatedHandshake(NoiseRole.Initiator, initiatorStatic)
        val responder = generatedHandshake(NoiseRole.Responder, responderStatic)
        try {
            val messageOne = initiator.writeMessage(ByteArray(0))
            assertEquals(32, messageOne.size)
            assertContentEquals(ByteArray(0), responder.readMessage(messageOne))

            val messageTwo = responder.writeMessage(ByteArray(0))
            assertEquals(96, messageTwo.size)
            assertContentEquals(ByteArray(0), initiator.readMessage(messageTwo))

            val messageThree = initiator.writeMessage(ByteArray(0))
            assertEquals(64, messageThree.size)
            assertContentEquals(ByteArray(0), responder.readMessage(messageThree))

            assertFailsWith<IllegalStateException> { initiator.writeMessage(ByteArray(0)) }
            assertFailsWith<IllegalStateException> { responder.readMessage(messageThree) }

            val initiatorResult = initiator.takeResult()
            val responderResult = responder.takeResult()
            try {
                assertContentEquals(
                    responderStatic.copyPublicKey(),
                    initiatorResult.copyRemoteStaticPublicKey(),
                )
                assertContentEquals(
                    initiatorStatic.copyPublicKey(),
                    responderResult.copyRemoteStaticPublicKey(),
                )
                assertFailsWith<IllegalStateException> { initiator.readMessage(messageTwo) }
                assertFailsWith<IllegalStateException> { responder.writeMessage(ByteArray(0)) }
                assertFailsWith<IllegalStateException> { initiator.takeResult() }
            } finally {
                initiatorResult.destroy()
                responderResult.destroy()
            }
        } finally {
            initiator.destroy()
            responder.destroy()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun authenticationFailureAbortsHandshakeAndRejectsRetry() {
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        val initiator = generatedHandshake(NoiseRole.Initiator, initiatorStatic)
        val responder = generatedHandshake(NoiseRole.Responder, responderStatic)
        try {
            val messageOne = initiator.writeMessage(ByteArray(0))
            responder.readMessage(messageOne)
            val tamperedMessageTwo = responder.writeMessage(ByteArray(0)).also { message ->
                message[message.lastIndex] = (message.last().toInt() xor 1).toByte()
            }
            assertFailsWith<NoiseAuthenticationException> {
                initiator.readMessage(tamperedMessageTwo)
            }
            assertFailsWith<IllegalStateException> {
                initiator.readMessage(tamperedMessageTwo)
            }
        } finally {
            initiator.destroy()
            responder.destroy()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun allZeroDiffieHellmanOutputIsRejectedAfterFixedWorkCheck() {
        val zeroDh = object : NoiseCryptography by cryptography {
            override fun x25519(privateKey: ByteArray, publicKey: ByteArray): ByteArray = ByteArray(32)
        }
        val initiatorStatic = generatedKeyPair()
        val responderStatic = generatedKeyPair()
        val initiator = NoiseXXHandshake(
            role = NoiseRole.Initiator,
            localStatic = initiatorStatic,
            ephemeralKeyPair = ::generatedKeyPair,
            sha256 = cryptography::sha256,
            cryptography = zeroDh,
            prologue = ByteArray(0),
        )
        val responder = NoiseXXHandshake(
            role = NoiseRole.Responder,
            localStatic = responderStatic,
            ephemeralKeyPair = ::generatedKeyPair,
            sha256 = cryptography::sha256,
            cryptography = zeroDh,
            prologue = ByteArray(0),
        )
        try {
            responder.readMessage(initiator.writeMessage(ByteArray(0)))
            val failure = assertFailsWith<NoiseAuthenticationException> {
                responder.writeMessage(ByteArray(0))
            }
            assertEquals(true, failure.message?.contains("all-zero"))
            assertFailsWith<IllegalStateException> { responder.writeMessage(ByteArray(0)) }
        } finally {
            initiator.destroy()
            responder.destroy()
            initiatorStatic.destroy()
            responderStatic.destroy()
        }
    }

    @Test
    fun cipherAuthenticationAndNonceFailuresAreTerminal() {
        val key = ByteArray(32) { it.toByte() }
        val sender = NoiseCipherState(cryptography, key)
        val receiver = NoiseCipherState(cryptography, key)
        val plaintext = "authenticated".encodeToByteArray()
        val ciphertext = sender.encryptWithAd(ByteArray(0), plaintext)
        val tampered = ciphertext.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }

        assertFailsWith<NoiseAuthenticationException> {
            receiver.decryptWithAd(ByteArray(0), tampered)
        }
        assertFailsWith<NoiseProtocolException> {
            receiver.decryptWithAd(ByteArray(0), ciphertext)
        }

        val exhausted = NoiseCipherState(cryptography, key, ULong.MAX_VALUE)
        assertFailsWith<NoiseNonceExhaustedException> {
            exhausted.encryptWithAd(ByteArray(0), plaintext)
        }
        assertFailsWith<NoiseProtocolException> {
            exhausted.encryptWithAd(ByteArray(0), plaintext)
        }

        sender.destroy()
        receiver.destroy()
        exhausted.destroy()
        key.wipe()
        ciphertext.wipe()
        tampered.wipe()
    }

    @Test
    fun providerCancellationIsPreservedAndCipherStillFailsClosed() {
        val cancellation = CancellationException("provider operation cancelled")
        val cancellingCryptography = object : NoiseCryptography by cryptography {
            override fun newChaCha20Poly1305Cipher(key: ByteArray): NoiseAeadCipher? = null

            override fun chacha20Poly1305Encrypt(
                key: ByteArray,
                nonce: ByteArray,
                associatedData: ByteArray,
                plaintext: ByteArray,
            ): ByteArray = throw cancellation
        }
        val cipher = NoiseCipherState(cancellingCryptography, ByteArray(32) { it.toByte() })

        val observed = assertFailsWith<CancellationException> {
            cipher.encryptWithAd(ByteArray(0), "secret".encodeToByteArray())
        }
        assertEquals(cancellation, observed)
        assertFailsWith<NoiseProtocolException> {
            cipher.encryptWithAd(ByteArray(0), "retry".encodeToByteArray())
        }
        cipher.destroy()
    }

    @Test
    fun rfc7748AllFourteenLowOrderCurve25519PointsAreRejectedOnRealProviderAndHandshake() {
        val alicePrivate = RFC7748_ALICE_PRIVATE.hexBytes()
        try {
            assertEquals(14, RFC7748_LOW_ORDER_POINTS_HEX.size)
            for (pointHex in RFC7748_LOW_ORDER_POINTS_HEX) {
                val lowOrderPoint = pointHex.hexBytes()
                try {
                    // 1. Direct provider check: either fails (CryptoKit) or yields all-zero secret (BC),
                    // never a non-zero shared secret.
                    val directSecret = runCatching { cryptography.x25519(alicePrivate, lowOrderPoint) }
                    if (directSecret.isSuccess) {
                        val secret = directSecret.getOrThrow()
                        assertContentEquals(
                            ByteArray(NOISE_DH_KEY_SIZE_BYTES),
                            secret,
                            "Low-order point $pointHex must yield all-zero shared secret or fail",
                        )
                    }

                    // 2. Responder rejects low-order point injected as Flight 1 ephemeral key `e`.
                    val responderStatic = generatedKeyPair()
                    val responder = generatedHandshake(NoiseRole.Responder, responderStatic)
                    try {
                        responder.readMessage(lowOrderPoint)
                        assertFailsWith<NoiseAuthenticationException>(
                            "Responder must reject low-order Flight 1 point $pointHex",
                        ) {
                            responder.writeMessage(ByteArray(0))
                        }
                    } finally {
                        responder.destroy()
                        responderStatic.destroy()
                    }

                    // 3. Initiator rejects low-order point injected as Flight 2 ephemeral key `re`.
                    val initiatorStatic = generatedKeyPair()
                    val initiator = generatedHandshake(NoiseRole.Initiator, initiatorStatic)
                    try {
                        initiator.writeMessage(ByteArray(0))
                        val forgedMsg2 = ByteArray(96)
                        lowOrderPoint.copyInto(forgedMsg2, destinationOffset = 0)
                        assertFailsWith<NoiseAuthenticationException>(
                            "Initiator must reject low-order Flight 2 point $pointHex",
                        ) {
                            initiator.readMessage(forgedMsg2)
                        }
                    } finally {
                        initiator.destroy()
                        initiatorStatic.destroy()
                    }
                } finally {
                    lowOrderPoint.wipe()
                }
            }
        } finally {
            alicePrivate.wipe()
        }
    }

    @Test
    fun rfc7748NonCanonicalValidUCoordinatesMatchCanonicalX25519() {
        val alicePrivate = RFC7748_ALICE_PRIVATE.hexBytes()
        val alicePublic = RFC7748_ALICE_PUBLIC.hexBytes()
        val bobPublic = RFC7748_BOB_PUBLIC.hexBytes()
        val expectedShared = RFC7748_SHARED_SECRET.hexBytes()
        val nonCanonicalBasepoints = listOf(
            // u = 9 + p
            "f6" + "ff".repeat(30) + "7f",
            // u = 9 | 2^255
            "09" + "00".repeat(30) + "80",
            // u = (9 + p) | 2^255
            "f6" + "ff".repeat(30) + "ff",
        )
        val bobPublicHighBit = bobPublic.copyOf().apply {
            this[31] = (this[31].toInt() or 0x80).toByte()
        }
        try {
            for (hex in nonCanonicalBasepoints) {
                val uCoord = hex.hexBytes()
                assertContentEquals(alicePublic, cryptography.x25519(alicePrivate, uCoord))
            }
            assertContentEquals(expectedShared, cryptography.x25519(alicePrivate, bobPublicHighBit))
        } finally {
            alicePrivate.wipe()
            expectedShared.wipe()
        }
    }

    @Test
    fun noiseCipherStatePeriodicRekeyMatchesRfc8439KnownAnswerVectorAndPreservesNonce() {
        val k0 = REKEY_KEY0_HEX.hexBytes()
        val k1 = REKEY_KEY1_HEX.hexBytes()
        val k2 = REKEY_KEY2_HEX.hexBytes()
        val sender = NoiseCipherState(cryptography, k0, rekeyIntervalRecords = 2uL)
        val receiver = NoiseCipherState(cryptography, k0, rekeyIntervalRecords = 2uL)
        val noRekeyAtN2 = NoiseCipherState(cryptography, k0, initialNonce = 2uL, rekeyIntervalRecords = 0uL)
        val resetNonceK1 = NoiseCipherState(cryptography, k1, initialNonce = 0uL, rekeyIntervalRecords = 0uL)
        val preservedNonceK1 = NoiseCipherState(cryptography, k1, initialNonce = 2uL, rekeyIntervalRecords = 0uL)
        val preservedNonceK2 = NoiseCipherState(cryptography, k2, initialNonce = 4uL, rekeyIntervalRecords = 0uL)
        try {
            val ciphertexts = REKEY_EXPECTED_CIPHERTEXTS_HEX.indices.map { index ->
                val plaintext = "rec-$index".encodeToByteArray()
                val ct = sender.encryptWithAd(ByteArray(0), plaintext)
                assertHexEquals(REKEY_EXPECTED_CIPHERTEXTS_HEX[index], ct)
                assertContentEquals(plaintext, receiver.decryptWithAd(ByteArray(0), ct))
                ct
            }
            // Record n=2 MUST NOT decrypt with old key k0 (proves key rotated after n=1).
            assertFailsWith<NoiseAuthenticationException> {
                noRekeyAtN2.decryptWithAd(ByteArray(0), ciphertexts[2])
            }
            // Record n=2 MUST NOT decrypt with k1 at nonce=0 (proves nonce was preserved at 2).
            assertFailsWith<NoiseAuthenticationException> {
                resetNonceK1.decryptWithAd(ByteArray(0), ciphertexts[2])
            }
            // Record n=2 decrypts with exact k1 at nonce=2, and n=4 decrypts with exact k2 at nonce=4.
            assertContentEquals(
                "rec-2".encodeToByteArray(),
                preservedNonceK1.decryptWithAd(ByteArray(0), ciphertexts[2]),
            )
            assertContentEquals(
                "rec-4".encodeToByteArray(),
                preservedNonceK2.decryptWithAd(ByteArray(0), ciphertexts[4]),
            )
        } finally {
            sender.destroy()
            receiver.destroy()
            noRekeyAtN2.destroy()
            resetNonceK1.destroy()
            preservedNonceK1.destroy()
            preservedNonceK2.destroy()
            k0.wipe()
            k1.wipe()
            k2.wipe()
        }
    }

    @Test
    fun noiseCipherStatePeriodicRekeyWorksAcrossAllFourRecordPathsAndCoalescedBatches() {
        val key = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { (0x40 + it).toByte() }
        val sender = NoiseCipherState(cryptography, key, rekeyIntervalRecords = 3uL)
        val receiver = NoiseCipherState(cryptography, key, rekeyIntervalRecords = 3uL)
        try {
            // Mix all 3 encryption paths across 12 records (4 rekey boundaries: 3, 6, 9, 12).
            val batchBuffer = ByteArray(512)
            var batchCursor = 0
            val expectedPayloads = mutableListOf<ByteArray>()
            val framedWire = mutableListOf<ByteArray>()

            for (index in 0 until 12) {
                val pt = "path-$index-payload".encodeToByteArray()
                expectedPayloads += pt
                when (index % 3) {
                    0 -> {
                        val ct = sender.encryptWithAd(ByteArray(0), pt)
                        framedWire += SecureRecordFrame.encode(ct)
                    }
                    1 -> {
                        framedWire += sender.encryptIntoLengthPrefixedFrame(ByteArray(0), pt)
                    }
                    else -> {
                        val start = batchCursor
                        val written = sender.encryptIntoLengthPrefixedFrame(
                            associatedData = ByteArray(0),
                            plaintext = pt,
                            plaintextOffset = 0,
                            plaintextLength = pt.size,
                            output = batchBuffer,
                            outputOffset = start,
                        )
                        batchCursor += written
                        framedWire += batchBuffer.copyOfRange(start, start + written)
                    }
                }
            }

            for (index in 0 until 12) {
                val ct = SecureRecordFrame.decode(framedWire[index])
                val decrypted = receiver.decryptWithAd(ByteArray(0), ct)
                assertContentEquals(expectedPayloads[index], decrypted)
            }
        } finally {
            sender.destroy()
            receiver.destroy()
            key.wipe()
        }
    }

    @Test
    fun noiseCipherStatePeriodicRekeyFailureFailsClosedAndWipesState() {
        val key = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { (0x20 + it).toByte() }
        val sender = NoiseCipherState(cryptography, key, rekeyIntervalRecords = 2uL)
        var createdCiphers = 0
        val failingRekeyCrypto = object : NoiseCryptography by cryptography {
            override fun newChaCha20Poly1305Cipher(key: ByteArray): NoiseAeadCipher? {
                createdCiphers += 1
                if (createdCiphers >= 2) {
                    throw IllegalStateException("injected rekey cipher failure")
                }
                return cryptography.newChaCha20Poly1305Cipher(key)
            }
        }
        val receiver = NoiseCipherState(failingRekeyCrypto, key, rekeyIntervalRecords = 2uL)
        try {
            val ct0 = sender.encryptWithAd(ByteArray(0), "first".encodeToByteArray())
            val ct1 = sender.encryptWithAd(ByteArray(0), "second".encodeToByteArray())
            assertContentEquals("first".encodeToByteArray(), receiver.decryptWithAd(ByteArray(0), ct0))
            val failure = assertFailsWith<NoiseProtocolException> {
                receiver.decryptWithAd(ByteArray(0), ct1)
            }
            assertFalse(failure is NoiseAuthenticationException)
            assertFailsWith<NoiseProtocolException> {
                receiver.decryptWithAd(ByteArray(0), ct0)
            }
        } finally {
            sender.destroy()
            receiver.destroy()
            key.wipe()
        }
    }

    @Test
    fun noiseCipherStatePeriodicRekeyWipesOldKeyMaterial() {
        val tracking = TrackingSecurityCryptography(cryptography)
        val key = ByteArray(NOISE_AEAD_KEY_SIZE_BYTES) { (0x10 + it).toByte() }
        val sender = NoiseCipherState(tracking, key, rekeyIntervalRecords = 2uL)
        try {
            repeat(5) { index ->
                sender.encryptWithAd(ByteArray(0), "rekey-wipe-$index".encodeToByteArray())
            }
            val tracked = tracking.transportKeys()
            assertEquals(3, tracked.size, "Expected k0, k1, and k2 to be observed across 2 rekeys")
            assertTrue(tracked.all { it.wasLiveWhenObserved })
            assertTrue(tracked[0].isCleared(), "k0 must be wiped immediately upon rekey to k1")
            assertTrue(tracked[1].isCleared(), "k1 must be wiped immediately upon rekey to k2")
            assertFalse(tracked[2].isCleared(), "k2 remains live until destroy()")
            sender.destroy()
            assertTrue(tracked[2].isCleared(), "k2 must be wiped on destroy()")
        } finally {
            sender.destroy()
            key.wipe()
        }
    }

    private fun handshake(
        role: NoiseRole,
        static: NoiseKeyPair,
        ephemeralPrivate: String,
        prologue: ByteArray,
    ): NoiseXXHandshake = NoiseXXHandshake(
        role = role,
        localStatic = static,
        ephemeralKeyPair = { keyPair(ephemeralPrivate) },
        sha256 = cryptography::sha256,
        cryptography = cryptography,
        prologue = prologue,
    )

    private fun generatedHandshake(role: NoiseRole, static: NoiseKeyPair): NoiseXXHandshake =
        NoiseXXHandshake(
            role = role,
            localStatic = static,
            ephemeralKeyPair = ::generatedKeyPair,
            sha256 = cryptography::sha256,
            cryptography = cryptography,
            prologue = "test-prologue".encodeToByteArray(),
        )

    private fun keyPair(privateKeyHex: String): NoiseKeyPair {
        val privateKey = privateKeyHex.hexBytes()
        val publicKey = cryptography.deriveX25519PublicKey(privateKey)
        return try {
            NoiseKeyPair(privateKey, publicKey)
        } finally {
            privateKey.wipe()
            publicKey.wipe()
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

    private fun assertHexEquals(expected: String, actual: ByteArray) {
        assertContentEquals(expected.hexBytes(), actual)
    }

    private companion object {
        const val CACOPHONY_PROLOGUE = "4a6f686e2047616c74"
        const val INITIATOR_STATIC_PRIVATE = "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1"
        const val INITIATOR_EPHEMERAL_PRIVATE = "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a"
        const val RESPONDER_STATIC_PRIVATE = "4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893"
        const val RESPONDER_EPHEMERAL_PRIVATE = "bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b"
        const val CACOPHONY_HANDSHAKE_HASH = "c8e5f64e846193be2a834104c2a009868d6c9f3bd3c186299888b488b2f1f58e"

        const val MESSAGE_ONE_PAYLOAD = "4c756477696720766f6e204d69736573"
        const val MESSAGE_ONE_CIPHERTEXT =
            "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573"
        const val MESSAGE_TWO_PAYLOAD = "4d757272617920526f746862617264"
        const val MESSAGE_TWO_CIPHERTEXT =
            "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f14480884381cbad1f276e038c48378ffce2b65285e" +
                "08d6b68aaa3629a5a8639392490e5b9bd5269c2f1e4f488ed8831161f19b7815528f8982ffe09be9b5c412f8a0db" +
                "50f8814c7194e83f23dbd8d162c9326ad"
        const val MESSAGE_THREE_PAYLOAD = "462e20412e20486179656b"
        const val MESSAGE_THREE_CIPHERTEXT =
            "c7195ffacac1307ff99046f219750fc47693e23c3cb08b89c2af808b444850a80ae475b9df0f169ae80a89be0865b57f" +
                "58c9fea0d4ec82a286427402f113e4b6ae769a1d95941d49b25030"

        const val TRANSPORT_RESPONDER_ONE_PAYLOAD = "4361726c204d656e676572"
        const val TRANSPORT_RESPONDER_ONE_CIPHERTEXT =
            "96763ed773f8e47bb3712f0e29b3060ffc956ffc146cee53d5e1df"
        const val TRANSPORT_INITIATOR_PAYLOAD = "4a65616e2d426170746973746520536179"
        const val TRANSPORT_INITIATOR_CIPHERTEXT =
            "3e40f15f6f3a46ae446b253bf8b1d9ffb6ed9b174d272328ff91a7e2e5c79c07f5"
        const val TRANSPORT_RESPONDER_TWO_PAYLOAD = "457567656e2042f6686d20766f6e2042617765726b"
        const val TRANSPORT_RESPONDER_TWO_CIPHERTEXT =
            "eb3f3515110702e047a6c9da4478b6ead94873c11c0f2d710ddb3f09fce024b3a58502ae3f"

        const val RFC7748_ALICE_PRIVATE =
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        const val RFC7748_ALICE_PUBLIC =
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        const val RFC7748_BOB_PUBLIC =
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        const val RFC7748_SHARED_SECRET =
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

        // All 14 distinct 32-byte RFC 7748 Curve25519 low-order inputs (5 canonical, 2 non-canonical
        // u >= p with bit 255 = 0, and all 7 high-bit bit 255 = 1 variants).
        val RFC7748_LOW_ORDER_POINTS_HEX: List<String> = listOf(
            "00".repeat(32),
            "01" + "00".repeat(31),
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ec" + "ff".repeat(30) + "7f",
            "ed" + "ff".repeat(30) + "7f",
            "ee" + "ff".repeat(30) + "7f",
            "00".repeat(31) + "80",
            "01" + "00".repeat(30) + "80",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
            "ec" + "ff".repeat(31),
            "ed" + "ff".repeat(31),
            "ee" + "ff".repeat(31),
        )

        const val REKEY_KEY0_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        const val REKEY_KEY1_HEX = "50835543a205b22c9323f2022bc4f67d838f90e61d5ccf33c4513e01f85b5042"
        const val REKEY_KEY2_HEX = "30fe3726fa0f864af01d15663c77f95e490e30143788af57e90d56fb9aa71609"
        val REKEY_EXPECTED_CIPHERTEXTS_HEX: List<String> = listOf(
            "6add211c9d842fe5b366747746b37745dd2b9e2601",
            "ed32907284919871c54979c020ec17d1129472708f",
            "f6fe8bbad55c50c675d31c7dc89061fd089006daf7",
            "a9ae762090cf29a78cb3a6f9a7f37491d769a641cf",
            "3e01bd8c9b0b4424a6809b2aa20f515283f104f902",
        )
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
