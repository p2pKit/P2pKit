package dev.p2pkit.core

import dev.p2pkit.core.provisioning.ManualPeerRegistrar
import dev.p2pkit.core.provisioning.NetworkProvisioningConfig
import dev.p2pkit.core.provisioning.ProvisioningContext
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SessionProfileTest {
    @Test
    fun reservationRefusalAndResizeConserveCapacity() {
        val budget = PayloadBudget(100)
        val first = assertNotNull(budget.tryReserve(80))
        assertNull(budget.tryReserve(21))
        assertEquals(80L, budget.retainedBytes.value)
        assertTrue(first.shrinkTo(20))
        val second = assertNotNull(budget.tryReserve(80))
        assertEquals(100L, budget.retainedBytes.value)
        first.release()
        first.release()
        assertFalse(first.shrinkTo(0))
        second.release()
        assertEquals(0L, budget.retainedBytes.value)
    }

    @Test
    fun subscriberFlowReflectsAtomicReserveShrinkAndReleaseTransitions() = runTest {
        val budget = PayloadBudget(128)
        val preLease = assertNotNull(budget.tryReserve(40))
        assertEquals(40L, budget.retainedBytes.value)

        val observed = mutableListOf<Long>()
        val collector = launch {
            budget.retainedBytes.take(4).toList(observed)
        }
        yield()
        assertTrue(preLease.shrinkTo(16))
        yield()
        val extra = assertNotNull(budget.tryReserve(32))
        yield()
        extra.release()
        yield()
        collector.join()

        assertEquals(listOf(40L, 16L, 48L, 16L), observed)
        preLease.release()
        assertEquals(0L, budget.retainedBytes.value)
    }

    @Test
    fun concurrentOwnersReleaseExactlyTheirReservations() = runTest {
        val budget = PayloadBudget(128)
        (0 until 128).map {
            async {
                val lease = assertNotNull(budget.tryReserve(1))
                lease.release()
                lease.release()
            }
        }.awaitAll()
        assertEquals(0L, budget.retainedBytes.value)
    }

    @Test
    fun missingIdentityAndAdmissionExceptionsFailClosed() {
        val profile = P2pSessionProfile(
            admission = { error("application admission failed") },
            payloadBudget = PayloadBudget(1024),
            maxTrustedSessions = 1
        )
        assertEquals(PeerAdmission.Rejected, profile.decide(PeerIdentity(PeerId("unsigned"))))
        val identity = PeerIdentity(PeerId("signed"), PeerFingerprint.fromDigest(ByteArray(32)))
        assertEquals(PeerAdmission.Rejected, profile.decide(identity))
    }

    @Test
    fun boundedReconnectSupportsValueEqualityHashCodeAndDiagnosticToString() {
        val first = BoundedReconnect(windowMillis = 15_000, initialDelayMillis = 250, maximumDelayMillis = 1_500)
        val same = BoundedReconnect(windowMillis = 15_000, initialDelayMillis = 250, maximumDelayMillis = 1_500)
        val differentWindow = BoundedReconnect(
            windowMillis = 10_000,
            initialDelayMillis = 250,
            maximumDelayMillis = 1_500
        )
        val differentInitial = BoundedReconnect(
            windowMillis = 15_000,
            initialDelayMillis = 300,
            maximumDelayMillis = 1_500
        )
        val differentMax = BoundedReconnect(windowMillis = 15_000, initialDelayMillis = 250, maximumDelayMillis = 2_000)

        assertEquals(first, first)
        assertEquals(first, same)
        assertEquals(first.hashCode(), same.hashCode())
        assertNotEquals(first, differentWindow)
        assertNotEquals(first, differentInitial)
        assertNotEquals(first, differentMax)
        assertNotEquals<Any?>(first, null)
        assertNotEquals<Any?>(first, "BoundedReconnect")
        assertEquals(
            "BoundedReconnect(windowMillis=15000, initialDelayMillis=250, maximumDelayMillis=1500)",
            first.toString()
        )
    }

    @Test
    fun payloadBudgetPreservesReferenceIdentityAndReportsLiveCountsInToString() {
        val first = PayloadBudget(1024)
        val second = PayloadBudget(1024)
        assertNotEquals(first, second)
        assertEquals("PayloadBudget(capacityBytes=1024, retainedBytes=0)", first.toString())

        val lease = assertNotNull(first.tryReserve(256))
        assertEquals("PayloadBudget(capacityBytes=1024, retainedBytes=256)", first.toString())

        assertTrue(lease.shrinkTo(64))
        assertEquals("PayloadBudget(capacityBytes=1024, retainedBytes=64)", first.toString())

        lease.release()
        assertEquals("PayloadBudget(capacityBytes=1024, retainedBytes=0)", first.toString())
    }

    @Test
    fun sessionProfilePreservesReferenceIdentityAndToStringNeverInvokesAdmission() {
        val budget = PayloadBudget(4096)
        val reconnect = BoundedReconnect(windowMillis = 12_000, initialDelayMillis = 200, maximumDelayMillis = 1_000)
        val admission = PeerAdmissionController { error("toString must never invoke admission") }
        val first = P2pSessionProfile(
            admission = admission,
            payloadBudget = budget,
            maxTrustedSessions = 8,
            maxEnrollmentSessions = 2,
            maxInboundHandshakes = 6,
            maxApplicationBytes = 65_536,
            maxQueuedMessagesPerSession = 12,
            maxQueuedBytesPerSession = 1_048_576,
            reconnect = reconnect
        )
        val second = P2pSessionProfile(
            admission = admission,
            payloadBudget = budget,
            maxTrustedSessions = 8,
            maxEnrollmentSessions = 2,
            maxInboundHandshakes = 6,
            maxApplicationBytes = 65_536,
            maxQueuedMessagesPerSession = 12,
            maxQueuedBytesPerSession = 1_048_576,
            reconnect = reconnect
        )

        assertNotEquals(first, second)
        assertEquals(
            "P2pSessionProfile(" +
                "maxTrustedSessions=8, " +
                "maxEnrollmentSessions=2, " +
                "maxInboundHandshakes=6, " +
                "maxApplicationBytes=65536, " +
                "maxQueuedMessagesPerSession=12, " +
                "maxQueuedBytesPerSession=1048576, " +
                "payloadBudget=PayloadBudget(capacityBytes=4096, retainedBytes=0), " +
                "reconnect=BoundedReconnect(windowMillis=12000, initialDelayMillis=200, maximumDelayMillis=1000))",
            first.toString()
        )
    }

    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun provisioningContextToStringRedactsPrivateFieldsAndNeverInvokesLanTcpPort() {
        val appId = AppId("com.example.diag")
        val config = NetworkProvisioningConfig(
            enableLocalHotspot = true,
            enableWifiJoin = false,
            enableManualIpFallback = true
        )
        val registrar = object : ManualPeerRegistrar {
            override fun registerManualPeer(
                host: String,
                port: Int,
                kind: TransportKind,
                deviceName: String?,
                expectedFingerprint: PeerFingerprint?
            ): Peer = error("unused in test")
        }
        val secretDeviceName = "Alice Personal iPhone"
        val secretPeerId = "secret-peer-id-123"
        val secretFingerprint = "p2f1-${"a".repeat(52)}"
        val secretQr = "p2pkit:v2:secret-pairing-qr"
        val parentJob = Job()
        try {
            val withSecrets = ProvisioningContext(
                appId = appId,
                localPeerId = PeerId(secretPeerId),
                localDeviceName = secretDeviceName,
                config = config,
                logger = P2pLogger.NoOp,
                lanTcpPort = { error("toString must never invoke lanTcpPort") },
                manualPeerRegistrar = registrar,
                localFingerprint = PeerFingerprint(secretFingerprint),
                localPairingQr = secretQr,
                parentJob = parentJob
            )
            val duplicate = ProvisioningContext(
                appId = appId,
                localPeerId = PeerId(secretPeerId),
                localDeviceName = secretDeviceName,
                config = config,
                logger = P2pLogger.NoOp,
                lanTcpPort = { error("toString must never invoke lanTcpPort") },
                manualPeerRegistrar = registrar,
                localFingerprint = PeerFingerprint(secretFingerprint),
                localPairingQr = secretQr,
                parentJob = parentJob
            )
            assertNotEquals(withSecrets, duplicate)

            val rendered = withSecrets.toString()
            assertEquals(
                "ProvisioningContext(" +
                    "appId=$appId, " +
                    "config=$config, " +
                    "hasLocalFingerprint=true, " +
                    "hasLocalPairingQr=true, " +
                    "hasParentJob=true)",
                rendered
            )
            assertFalse(secretDeviceName in rendered)
            assertFalse(secretPeerId in rendered)
            assertFalse(secretFingerprint in rendered)
            assertFalse(secretQr in rendered)

            val withoutOptional = ProvisioningContext(
                appId = appId,
                localPeerId = PeerId(secretPeerId),
                localDeviceName = secretDeviceName,
                config = config,
                logger = P2pLogger.NoOp,
                lanTcpPort = { error("toString must never invoke lanTcpPort") },
                manualPeerRegistrar = registrar,
                localFingerprint = null,
                localPairingQr = null,
                parentJob = null
            )
            assertEquals(
                "ProvisioningContext(" +
                    "appId=$appId, " +
                    "config=$config, " +
                    "hasLocalFingerprint=false, " +
                    "hasLocalPairingQr=false, " +
                    "hasParentJob=false)",
                withoutOptional.toString()
            )
        } finally {
            parentJob.cancel()
        }
    }
}
