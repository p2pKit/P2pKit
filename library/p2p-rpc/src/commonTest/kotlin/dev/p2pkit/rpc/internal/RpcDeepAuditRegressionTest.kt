package dev.p2pkit.rpc.internal

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.SessionConnectionInfo
import dev.p2pkit.core.SessionFailure
import dev.p2pkit.core.SessionFailureKind
import dev.p2pkit.rpc.RpcConnectionState
import dev.p2pkit.rpc.RpcEndpoint
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcLimits
import dev.p2pkit.rpc.RpcNotification
import dev.p2pkit.rpc.RpcPairing
import dev.p2pkit.rpc.RpcProcedure
import dev.p2pkit.rpc.RpcReply
import dev.p2pkit.rpc.RpcRetrySafety
import dev.p2pkit.rpc.RpcTrust
import dev.p2pkit.rpc.RpcTrustPurpose
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.builtins.serializer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class)
class RpcDeepAuditRegressionTest {
    private val hostQr = "p2pkit:v2:p2a1-" + "a".repeat(52) + ":" + testFingerprint().value

    @Test
    fun ownedBytesWipeOnReleaseZeroesSecretMaterialOnFinalRelease() {
        val budget = PayloadBudget(4096)
        val secret = OwnedBytes.copy(byteArrayOf(1, 2, 3, 4, 5, 6), budget, wipeOnRelease = true)
        val retained = secret.retain()
        val backing = secret.bytes
        secret.release()
        // Backing bytes remain intact while another owner retains a reference.
        assertContentEquals(byteArrayOf(1, 2, 3, 4, 5, 6), backing)
        retained.release()
        assertContentEquals(ByteArray(6), backing)
        assertEquals(0L, budget.retainedBytes.value)
    }

    @Test
    fun qrInvitationPreemptsUnauthenticatedNearbyRequestsWhenPendingQueueIsFull() = runTest {
        val store = LocalTestTrustStore()
        val trust = RpcTrust.load(AppId("rpc.test"), RpcTrustPurpose.HostClients, store)
        val clock = RpcClock { testScheduler.currentTime }
        val gate = EnrollmentGate(clock)
        val pairing = RpcPairing(
            scope = backgroundScope,
            trust = trust,
            clock = clock,
            gate = gate,
            incarnation = TEST_INCARNATION,
            hostQr = hostQr,
            endpoint = { RpcEndpoint("10.1.2.3", 5432) },
            allowNearbyPairing = true,
        )
        val links = (1..4).map { RpcTestLink(it, PeerAdmission.EnrollmentOnly) }
        for (link in links) {
            pairing.onRequest(link, WireMessage(WireKind.RequestApproval, TEST_REQUEST, TEST_INCARNATION))
        }
        assertEquals(4, pairing.pending.value.size)

        // Creating an authenticated QR invitation must preempt the oldest nearby request instead of failing Overloaded.
        val invitation = pairing.createInvitation()
        assertEquals(3, pairing.pending.value.size)
        assertTrue(links.first().sent.any { it.kind == WireKind.PairDenied })

        // Presenting the invitation proof binds it to an enrollment link and surfaces it in pending approvals.
        val qrLink = RpcTestLink(5, PeerAdmission.EnrollmentOnly)
        val proofBudget = PayloadBudget(4096)
        val proof = invitation.proof()
        val proofBody = try {
            OwnedBytes.copy(proof, proofBudget, wipeOnRelease = true)
        } finally {
            proof.fill(0)
        }
        val pairRequest = WireMessage(WireKind.PairRequest, TEST_SECOND, TEST_INCARNATION, body = proofBody)
        try {
            pairing.onRequest(qrLink, pairRequest)
        } finally {
            pairRequest.release()
        }
        assertEquals(4, pairing.pending.value.size)
        assertTrue(pairing.pending.value.any { it.id == invitation.id })

        pairing.close()
        invitation.clear()
        qrLink.clearSent()
        links.forEach { it.clearSent() }
        assertEquals(0L, proofBudget.retainedBytes.value)
    }

    @Test
    fun slowNotificationSubscriberDoesNotBlockUnrelatedTopicDelivery() = runTest {
        val slowTopic = RpcNotification("slow", 1, String.serializer())
        val fastTopic = RpcNotification("fast", 1, String.serializer())
        val budget = PayloadBudget(1_048_576)
        var dropped = 0
        val inbox = RpcNotifications(
            scope = backgroundScope,
            descriptors = mapOf(slowTopic.key to slowTopic, fastTopic.key to fastTopic),
            budget = budget,
            onDrop = { dropped++ },
        )
        val slowGate = CompletableDeferred<Unit>()
        val slowReceived = mutableListOf<String>()
        val fastReceived = mutableListOf<String>()
        val slowCollector = backgroundScope.launch {
            inbox.flow(slowTopic).collect {
                slowReceived += it
                slowGate.await()
            }
        }
        val fastCollector = backgroundScope.launch {
            inbox.flow(fastTopic).collect { fastReceived += it }
        }
        runCurrent()

        fun offer(topic: RpcNotification<String>, value: String) {
            val message = WireMessage(
                WireKind.Notify,
                TEST_REQUEST,
                TEST_INCARNATION,
                topic.name,
                topic.version,
                body = RpcBodyCodec.encode(topic.payload, value, topic.limitBytes, budget),
            )
            try {
                inbox.offer(message)
            } finally {
                message.release()
            }
        }

        offer(slowTopic, "blocked-0")
        runCurrent()
        assertEquals(listOf("blocked-0"), slowReceived)

        // While slowTopic's collector is suspended on slowGate, fastTopic must still deliver promptly.
        offer(fastTopic, "fast-1")
        offer(fastTopic, "fast-2")
        runCurrent()
        assertEquals(listOf("fast-1", "fast-2"), fastReceived)
        assertEquals(0, dropped)

        slowGate.complete(Unit)
        inbox.close()
        slowCollector.cancel()
        fastCollector.cancel()
        runCurrent()
        assertEquals(0L, budget.retainedBytes.value)
    }

    @Test
    fun crossPeerCapacityPressureProtectsFreshUnreceiptedIdempotentRecord() = runTest {
        val idempotentProc = RpcProcedure(
            "echo.idem",
            1,
            Int.serializer(),
            Int.serializer(),
            Int.serializer(),
            retrySafety = RpcRetrySafety.Idempotent,
            requestLimitBytes = 64,
            responseLimitBytes = 64,
            errorLimitBytes = 64,
        )
        val limits = RpcLimits(recordsPerClient = 4, totalRecords = 2)
        val budget = PayloadBudget(limits.payloadBytes)
        val descriptor = registeredProcedure(idempotentProc, { true }) { _, value -> RpcReply.Success(value) }
        val peerA = RpcTestLink(1)
        val peerB = RpcTestLink(2)
        val pins = setOf(checkNotNull(peerA.identity.fingerprint), checkNotNull(peerB.identity.fingerprint))
        val host = RpcHostEngine(
            scope = backgroundScope,
            procedures = mapOf(descriptor.key to descriptor),
            limits = limits,
            budget = budget,
            clock = RpcClock { testScheduler.currentTime },
            trusted = { it in pins },
            incarnation = TEST_INCARNATION,
        )
        try {
            host.negotiate(peerA)
            host.negotiate(peerB)
            fun invoke(n: Int) = WireMessage(
                WireKind.Invoke,
                n.toString(16).padStart(32, '0'),
                TEST_INCARNATION,
                "echo.idem",
                1,
                10_000,
                1,
                body = testBody(n.toString(), budget),
            )
            // Peer A fills totalRecords=2 with fresh unreceipted idempotent results.
            host.deliver(peerA, invoke(1))
            host.deliver(peerA, invoke(2))
            runCurrent()
            assertEquals(WireKind.Success, peerA.sent.last().kind)

            // Peer B cannot evict peer A's fresh (<5s) unreceipted idempotent records.
            host.deliver(peerB, invoke(3))
            assertEquals(WireFailure.Overloaded.code, peerB.sent.last().code)

            // After the 5s grace window elapses, peer B can reclaim the stale unreceipted record.
            advanceTimeBy(5_001)
            runCurrent()
            host.deliver(peerB, invoke(4))
            runCurrent()
            assertEquals(WireKind.Success, peerB.sent.last().kind)
        } finally {
            host.close()
            peerA.clearSent()
            peerB.clearSent()
        }
        assertEquals(0L, budget.retainedBytes.value)
    }

    @Test
    fun clientEngineDetachClassifiesTransportAndProtocolFailuresAsFailed() = runTest {
        val budget = PayloadBudget(4096)
        val engine = RpcClientEngine(backgroundScope, budget, RpcClock { testScheduler.currentTime })
        val link = RpcTestLink(1)
        engine.attach(link)
        runCurrent()

        // Unexpected wire frame records Protocol failure on the link before closing.
        assertFailsWith<RpcFailure> {
            engine.onMessage(link, WireMessage(WireKind.Invoke, TEST_REQUEST, TEST_INCARNATION))
        }
        assertEquals(RpcFailureKind.Protocol, link.failure.value)
        engine.detach(link)
        assertEquals(RpcConnectionState.Failed, engine.state.value)

        // Detaching a link whose session reported a failure also transitions to Failed.
        val link2 = RpcTestLink(2)
        engine.attach(link2)
        runCurrent()
        link2.generation.value = SessionConnectionInfo(
            generation = 1,
            lastFailure = SessionFailure(SessionFailureKind.Transport, retryable = false),
        )
        link2.transportState.value = ConnectionState.Failed
        engine.detach(link2)
        assertEquals(RpcConnectionState.Failed, engine.state.value)

        engine.close(permanent = true)
        link.clearSent()
        link2.clearSent()
    }
}
