package dev.p2pkit.core.internal

import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.protocol.HelloPayload
import dev.p2pkit.core.transport.DiscoveryLifetime
import dev.p2pkit.core.transport.DiscoveryTransport
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.LocalPeerInfo
import dev.p2pkit.core.transport.PeerAuthenticationHint
import dev.p2pkit.core.transport.PeerEvent
import dev.p2pkit.core.transport.PeerOrigin
import dev.p2pkit.core.transport.TransportHint
import dev.p2pkit.core.transport.TransportSecurityProfile
import dev.p2pkit.core.transport.withDiscoveryLifetime
import dev.p2pkit.core.testfixtures.RecordingLogger
import dev.p2pkit.core.testfixtures.assertCannotAdd
import dev.p2pkit.core.testfixtures.assertCannotClear
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.buffer
import kotlinx.coroutines.flow.cancellable
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class)
class PeerRegistryTest {

    private fun peer(id: String, name: String = id): InternalPeer = InternalPeer(
        publicPeer = Peer(
            id = PeerId(id),
            name = name,
            platform = Platform.JVM_DESKTOP,
            supportedTransports = setOf(TransportKind.LAN)
        ),
        transportHints = emptyList()
    )

    @Test
    fun directProcessEventBypassesFlow() {
        val supervisor = SupervisorJob()
        try {
            val transport = FakeDiscovery()
            val registry = PeerRegistry(
                discoveryTransports = listOf(transport),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.processEvent(PeerEvent.Found(peer("direct")))
            assertEquals(1, registry.peers.value.size)
            assertEquals(PeerId("direct"), registry.peers.value[0].id)
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun publishedPeerListsAreStableUnmodifiableSnapshots() {
        val supervisor = SupervisorJob()
        try {
            val registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            val initial = registry.peers.value
            val injected = peer("injected").publicPeer
            assertCannotAdd(initial, injected)

            registry.processEvent(PeerEvent.Found(peer("published")))
            val published = registry.peers.value
            assertCannotClear(published)
            assertEquals(listOf(PeerId("published")), registry.peers.value.map { it.id })
            assertTrue(initial.isEmpty(), "publication must not change an earlier snapshot")
            registry.processEvent(PeerEvent.Lost(PeerId("published")))
            assertTrue(registry.peers.value.isEmpty())
            assertEquals(listOf(PeerId("published")), published.map { it.id })
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun delayedOlderPublicationCannotOverwriteNewerRegistryState() {
        val supervisor = SupervisorJob()
        try {
            lateinit var registry: PeerRegistry
            var removalInjected = false
            registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2,
                beforePeerPublicationForTest = { generation ->
                    if (generation == 1L && !removalInjected) {
                        removalInjected = true
                        registry.processEvent(PeerEvent.Lost(PeerId("publication-race")))
                    }
                }
            )

            registry.processEvent(PeerEvent.Found(peer("publication-race")))

            assertTrue(removalInjected)
            assertNull(registry.internalPeer(PeerId("publication-race")))
            assertTrue(
                registry.peers.value.isEmpty(),
                "a delayed generation must not republish a peer removed by a newer generation"
            )
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun delayedPublicationCannotReviveRemovedPeerAfterEqualNonemptySnapshot() = runTest {
        lateinit var registry: PeerRegistry
        var removalInjected = false
        registry = PeerRegistry(
            discoveryTransports = emptyList(),
            scope = backgroundScope,
            clock = { 1_000L },
            beforePeerPublicationForTest = { generation ->
                if (generation == 2L && !removalInjected) {
                    removalInjected = true
                    registry.processEvent(PeerEvent.Lost(PeerId("b")))
                }
            }
        )

        registry.processEvent(PeerEvent.Found(peer("a")))
        registry.processEvent(PeerEvent.Found(peer("b")))

        assertTrue(removalInjected)
        assertEquals(listOf(PeerId("a")), registry.peers.value.map { it.id })
        assertNull(registry.internalPeer(PeerId("b")))
    }

    @Test
    fun delayedFirstPublicationCannotReplaceTerminalEmptySnapshot() = runTest {
        lateinit var registry: PeerRegistry
        var closeInjected = false
        registry = PeerRegistry(
            discoveryTransports = emptyList(),
            scope = backgroundScope,
            clock = { 1_000L },
            beforePeerPublicationForTest = { generation ->
                if (generation == 1L && !closeInjected) {
                    closeInjected = true
                    registry.close()
                }
            }
        )

        registry.processEvent(PeerEvent.Found(peer("delayed")))

        assertTrue(closeInjected)
        assertTrue(registry.peers.value.isEmpty())
        assertNull(registry.internalPeer(PeerId("delayed")))
    }

    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun publicPeerValueStaysSynchronousWithoutCollectorsAndAfterOwnerCancellation() = runTest {
        val owner = SupervisorJob()
        val registry = PeerRegistry(
            discoveryTransports = emptyList(),
            scope = CoroutineScope(StandardTestDispatcher(testScheduler) + owner),
            clock = { 1_000L }
        )
        try {
            // Deliberately do not yield or run the scheduler before reading value.
            registry.processEvent(PeerEvent.Found(peer("synchronous")))
            assertEquals(listOf(PeerId("synchronous")), registry.peers.value.map { it.id })

            owner.cancel()
            registry.processEvent(PeerEvent.Updated(peer("synchronous", "updated")))
            assertEquals("updated", registry.peers.value.single().name)
            val manual = registry.registerManualPeer("192.0.2.173", 9_173)
            assertEquals(listOf(PeerId("synchronous"), manual.id), registry.peers.value.map { it.id })

            registry.close()
            assertTrue(registry.peers.value.isEmpty())
            registry.processEvent(PeerEvent.Found(peer("late")))
            assertTrue(registry.peers.value.isEmpty())
        } finally {
            registry.close()
            owner.cancelAndJoin()
        }
    }

    @Test
    fun publicPeerOperatorsMatchPinnedStateFlowFusion() = runTest {
        val registry = PeerRegistry(emptyList(), backgroundScope, clock = { 1_000L })
        // Flow-typed references bypass deprecated-at-error StateFlow overloads.
        val reference: Flow<List<Peer>> = MutableStateFlow(emptyList())
        val projected: Flow<List<Peer>> = registry.peers
        fun assertFusion(
            name: String,
            noOp: Boolean,
            operation: (Flow<List<Peer>>) -> Flow<List<Peer>>
        ) {
            assertEquals(noOp, operation(reference) === reference, "$name reference")
            assertEquals(noOp, operation(projected) === projected, "$name projection")
        }

        assertFusion("conflate", true) { it.conflate() }
        assertFusion("CONFLATED", true) { it.buffer(Channel.CONFLATED) }
        assertFusion("RENDEZVOUS", true) { it.buffer(Channel.RENDEZVOUS) }
        assertFusion("flowOn", true) { it.flowOn(Dispatchers.Default) }
        assertFusion("cancellable", true) { it.cancellable() }
        assertFusion("distinctUntilChanged", true) { it.distinctUntilChanged() }
        assertFusion("one DROP_OLDEST", true) { it.buffer(1, BufferOverflow.DROP_OLDEST) }
        assertFusion("BUFFERED DROP_OLDEST", true) { it.buffer(Channel.BUFFERED, BufferOverflow.DROP_OLDEST) }
        assertFusion("two DROP_OLDEST", false) { it.buffer(2, BufferOverflow.DROP_OLDEST) }
        assertFusion("one SUSPEND", false) { it.buffer(1, BufferOverflow.SUSPEND) }
        assertFusion("BUFFERED SUSPEND", false) { it.buffer(Channel.BUFFERED, BufferOverflow.SUSPEND) }
        assertFusion("zero DROP_LATEST", false) { it.buffer(0, BufferOverflow.DROP_LATEST) }
        assertFusion("two DROP_LATEST", false) { it.buffer(2, BufferOverflow.DROP_LATEST) }
    }

    @Test
    fun realBuffersReceivePeerSnapshotsAfterHeartbeatConflation() = runTest {
        for (overflow in listOf(BufferOverflow.SUSPEND, BufferOverflow.DROP_LATEST)) {
            var now = 1_000L
            val registry = PeerRegistry(emptyList(), backgroundScope, clock = { now })
            val reference = MutableStateFlow<List<Peer>>(emptyList())
            val projected: Flow<List<Peer>> = registry.peers
            val referenceFlow: Flow<List<Peer>> = reference
            val actualEmissions = mutableListOf<List<Peer>>()
            val referenceEmissions = mutableListOf<List<Peer>>()
            val releaseInitial = CompletableDeferred<Unit>()
            val actualCollector = backgroundScope.launch {
                projected.buffer(2, overflow).collect { peers ->
                    actualEmissions += peers
                    if (actualEmissions.size == 1) releaseInitial.await()
                }
            }
            val referenceCollector = backgroundScope.launch {
                referenceFlow.buffer(2, overflow).collect { peers ->
                    referenceEmissions += peers
                    if (referenceEmissions.size == 1) releaseInitial.await()
                }
            }
            try {
                runCurrent()
                assertEquals(listOf(emptyList<Peer>()), actualEmissions, "$overflow initial projection")
                assertEquals(actualEmissions, referenceEmissions, "$overflow initial reference")
                val a = peer("a")
                val b = peer("b")
                val c = peer("c")
                val d = peer("d")
                registry.processEvent(PeerEvent.Found(a))
                reference.value = listOf(a.publicPeer)
                runCurrent()
                now += 1L
                registry.processEvent(PeerEvent.Updated(a))
                reference.value = listOf(a.publicPeer)
                runCurrent()
                registry.processEvent(PeerEvent.Found(b))
                reference.value = listOf(a.publicPeer, b.publicPeer)
                runCurrent()
                registry.processEvent(PeerEvent.Found(c))
                reference.value = listOf(a.publicPeer, b.publicPeer, c.publicPeer)
                runCurrent()

                releaseInitial.complete(Unit)
                runCurrent()
                val expected = mutableListOf<List<Peer>>(
                    emptyList(),
                    listOf(a.publicPeer),
                    listOf(a.publicPeer, b.publicPeer)
                )
                if (overflow == BufferOverflow.SUSPEND) {
                    expected += listOf(a.publicPeer, b.publicPeer, c.publicPeer)
                }
                assertEquals(expected, referenceEmissions, "$overflow bounded reference")
                assertEquals(expected, actualEmissions, "$overflow must not buffer heartbeat generations")

                registry.processEvent(PeerEvent.Found(d))
                reference.value = listOf(a.publicPeer, b.publicPeer, c.publicPeer, d.publicPeer)
                runCurrent()
                expected += reference.value
                assertEquals(expected, referenceEmissions, "$overflow reference continues")
                assertEquals(expected, actualEmissions, "$overflow projection continues")
            } finally {
                releaseInitial.complete(Unit)
                actualCollector.cancelAndJoin()
                referenceCollector.cancelAndJoin()
            }
        }
    }

    @Test
    fun fusedCancellationStopsBeforeASecondPeerEmission() = runTest {
        val registry = PeerRegistry(emptyList(), backgroundScope, clock = { 1_000L })
        val projected: Flow<List<Peer>> = registry.peers
        val emissions = mutableListOf<List<Peer>>()
        val collector = backgroundScope.launch {
            projected.cancellable().collect { peers ->
                emissions += peers
                currentCoroutineContext().cancel()
                registry.processEvent(PeerEvent.Found(peer("after-cancellation")))
            }
        }
        try {
            runCurrent()
            assertEquals(listOf(emptyList<Peer>()), emissions)
            assertTrue(collector.isCancelled)
            assertTrue(collector.isCompleted)
            assertEquals(listOf(PeerId("after-cancellation")), registry.peers.value.map { it.id })
        } finally {
            collector.cancelAndJoin()
        }
    }

    @Test
    fun unchangedDiscoveryHeartbeatDoesNotReemitPublicPeerList() = runTest {
        var now = 1_000L
        val registry = PeerRegistry(
            discoveryTransports = emptyList(),
            scope = backgroundScope,
            clock = { now },
            monotonicClock = { now },
            staleTimeoutMillis = 60_000,
            evictionPollMillis = Long.MAX_VALUE / 2
        )
        val emissions = mutableListOf<List<Peer>>()
        val collector = backgroundScope.launch {
            registry.peers.collect { peers -> emissions += peers }
        }
        runCurrent()

        registry.processEvent(PeerEvent.Found(peer("heartbeat")))
        runCurrent()
        val published = registry.peers.value
        now += 1_000L
        registry.processEvent(PeerEvent.Updated(peer("heartbeat")))
        runCurrent()

        assertSame(published, registry.peers.value, "equal snapshots reuse the immutable public list")
        assertEquals(listOf(0, 1), emissions.map(List<Peer>::size))
        assertEquals(2_000L, registry.lastSeen(PeerId("heartbeat")))
        collector.cancel()
    }

    @Test
    fun discoveryCannotMintManualOriginOrTrustedApplicationPin() {
        val supervisor = SupervisorJob()
        try {
            val fingerprint = PeerFingerprint.parse("p2f1-${"a".repeat(52)}")
            val registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.processEvent(
                PeerEvent.Found(
                    peer("untrusted-provenance").copy(
                        origin = PeerOrigin.Manual,
                        authenticationHint = PeerAuthenticationHint.TrustedApplicationPin(fingerprint)
                    )
                )
            )

            val retained = assertNotNull(registry.internalPeer(PeerId("untrusted-provenance")))
            assertEquals(PeerOrigin.Discovered, retained.origin)
            assertEquals(
                fingerprint,
                assertIs<PeerAuthenticationHint.UntrustedDiscoveryClaim>(
                    retained.authenticationHint
                ).fingerprint
            )
        } finally {
            supervisor.cancel()
        }
    }

    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun trustedManualPinSurvivesAnUntrustedDiscoveryContributionForTheSamePeer() {
        val supervisor = SupervisorJob()
        try {
            val applicationPin = PeerFingerprint.parse("p2f1-${"a".repeat(52)}")
            val discoveryClaim = PeerFingerprint.parse("p2f1-${"a".repeat(51)}q")
            val peerId = PeerId("pinned-peer")
            val registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2,
                securityProfile = TransportSecurityProfile.AuthenticatedV2,
                peerIdFromFingerprint = { peerId }
            )
            val manual = registry.registerManualPeer(
                host = "192.0.2.101",
                port = 9_101,
                deviceName = "Trusted",
                expectedFingerprint = applicationPin
            )
            val manualHint = TransportHint(TransportKind.LAN, "192.0.2.101", 9_101)
            val discoveryHints = listOf(
                TransportHint(TransportKind.LAN, "192.0.2.102", 9_102),
                TransportHint(TransportKind.BLE)
            )
            val discovered = peer(peerId.value, "Untrusted").copy(
                publicPeer = peer(peerId.value, "Untrusted").publicPeer.copy(
                    platform = Platform.IOS,
                    supportedTransports = setOf(TransportKind.BLE)
                ),
                transportHints = discoveryHints,
                authenticationHint = PeerAuthenticationHint.TrustedApplicationPin(discoveryClaim)
            )

            fun assertManualIdentity(expectedName: String) {
                val retained = assertNotNull(registry.internalPeer(peerId))
                assertEquals(
                    manual.copy(
                        name = expectedName,
                        supportedTransports = setOf(TransportKind.LAN, TransportKind.BLE)
                    ),
                    registry.peers.value.single()
                )
                assertEquals(Platform.UNKNOWN, retained.publicPeer.platform)
                assertEquals(PeerOrigin.Manual, retained.origin)
                assertEquals(listOf(manualHint) + discoveryHints, retained.transportHints)
                assertEquals(
                    applicationPin,
                    assertIs<PeerAuthenticationHint.TrustedApplicationPin>(
                        retained.authenticationHint
                    ).fingerprint
                )
            }

            registry.processEvent(PeerEvent.Found(discovered))
            assertManualIdentity("Trusted")
            registry.processEvent(
                PeerEvent.Updated(discovered.copy(publicPeer = discovered.publicPeer.copy(name = "Changed claim")))
            )
            assertManualIdentity("Trusted")

            val renamed = registry.registerManualPeer(
                host = "192.0.2.101",
                port = 9_101,
                deviceName = "Renamed by application",
                expectedFingerprint = applicationPin
            )
            assertEquals("Renamed by application", renamed.name)
            assertManualIdentity("Renamed by application")

            registry.processEvent(PeerEvent.Lost(peerId))
            assertEquals(manual.copy(name = "Renamed by application"), registry.peers.value.single())
            val retained = assertNotNull(registry.internalPeer(peerId))
            assertEquals(PeerOrigin.Manual, retained.origin)
            assertEquals(listOf(manualHint), retained.transportHints)
            assertEquals(
                applicationPin,
                assertIs<PeerAuthenticationHint.TrustedApplicationPin>(retained.authenticationHint).fingerprint
            )
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun malformedDiscoveryEventsAreRejectedWithBoundedValueSafeDiagnostics() {
        val supervisor = SupervisorJob()
        try {
            val logger = RecordingLogger()
            val sensitiveMarker = "must-not-appear-in-log"
            val registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2,
                logger = logger
            )
            val malformed = peer("malformed").copy(
                transportHints = listOf(
                    TransportHint(
                        type = TransportKind.LAN,
                        host = "$sensitiveMarker example",
                        port = 9_000
                    )
                )
            )
            val invalidPeers = listOf(
                malformed,
                peer("x".repeat(HelloPayload.MAX_FIELD_LEN + 1)),
                peer("invalid-name").copy(
                    publicPeer = peer("invalid-name").publicPeer.copy(name = "bad\u0000name")
                ),
                peer("too-many-hints").copy(
                    transportHints = List(33) { TransportHint(TransportKind.LAN) }
                ),
                peer("invalid-port").copy(
                    transportHints = listOf(TransportHint(TransportKind.LAN, port = 0))
                ),
                peer("too-much-metadata").copy(
                    transportHints = listOf(
                        TransportHint(
                            TransportKind.LAN,
                            metadata = (0..16).associate { "key-$it" to "value" }
                        )
                    )
                ),
                peer("blank-metadata-key").copy(
                    transportHints = listOf(
                        TransportHint(TransportKind.LAN, metadata = mapOf("" to "value"))
                    )
                ),
                peer("invalid-metadata-value").copy(
                    transportHints = listOf(
                        TransportHint(TransportKind.LAN, metadata = mapOf("key" to "bad\u0000value"))
                    )
                )
            )

            invalidPeers.forEach { registry.processEvent(PeerEvent.Found(it)) }
            registry.processEvent(PeerEvent.Found(malformed))
            registry.processEvent(PeerEvent.Lost(PeerId("$sensitiveMarker\u0000")))

            assertTrue(registry.peers.value.isEmpty())
            assertEquals(listOf("Rejected an invalid discovery event"), logger.warnings)
            assertTrue(logger.entries.none { sensitiveMarker in it.message })
            assertTrue(logger.entries.none { it.throwable != null })
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun discoveryRejectionWarningsAreCountedPerReasonUsingMonotonicWindows() = runTest {
        var epochNow = 1_000L
        var monotonicNow = 50L
        val logger = RecordingLogger()
        val registry = PeerRegistry(
            discoveryTransports = emptyList(),
            scope = backgroundScope,
            clock = { epochNow },
            monotonicClock = { monotonicNow },
            logger = logger,
            maxDiscoveredPeers = 1
        )
        val sensitiveMarker = "private-discovery-marker"
        val invalid = PeerEvent.Lost(PeerId("$sensitiveMarker\u0000"))
        val overflow = PeerEvent.Found(
            peer(sensitiveMarker).copy(
                transportHints = listOf(TransportHint(TransportKind.LAN, "$sensitiveMarker.local", 9_000))
            )
        )
        val invalidMessage = "Rejected an invalid discovery event"
        val capacityMessage = "Rejected a discovery event because peer capacity is exhausted"
        registry.processEvent(PeerEvent.Found(peer("retained")))
        registry.processEvent(invalid)
        registry.processEvent(overflow)

        // Ten thousand rejections, split between both reasons, stay within
        // their first windows without changing admission or exposing values.
        repeat(5_000) {
            registry.processEvent(invalid)
            registry.processEvent(overflow)
        }
        epochNow += 86_400_000L
        monotonicNow += 59_999L
        registry.processEvent(invalid)
        registry.processEvent(overflow)
        assertEquals(listOf(invalidMessage, capacityMessage), logger.warnings)

        epochNow -= 2 * 86_400_000L
        monotonicNow += 1L
        registry.processEvent(invalid)
        registry.processEvent(overflow)
        assertEquals(
            listOf(
                invalidMessage,
                capacityMessage,
                "$invalidMessage; 5002 further rejected events since the previous warning",
                "$capacityMessage; 5002 further rejected events since the previous warning"
            ),
            logger.warnings
        )
        assertEquals(listOf(PeerId("retained")), registry.peers.value.map(Peer::id))

        // An idle gap does not claim all counted events occurred in the last
        // sixty seconds; only a new event triggers the next summary.
        monotonicNow += 180_000L
        registry.processEvent(invalid)
        registry.processEvent(overflow)
        assertEquals(
            listOf(
                "$invalidMessage; 1 further rejected event since the previous warning",
                "$capacityMessage; 1 further rejected event since the previous warning"
            ),
            logger.warnings.takeLast(2)
        )
        assertEquals(6, logger.warnings.size)
        assertTrue(logger.entries.none { sensitiveMarker in it.message || it.throwable != null })

        registry.close()
        monotonicNow += 60_000L
        registry.processEvent(invalid)
        registry.processEvent(overflow)
        assertEquals(6, logger.warnings.size, "events begun after close must not produce diagnostics")
        assertTrue(registry.peers.value.isEmpty())
    }

    @OptIn(ExperimentalAtomicApi::class)
    @Test
    fun concurrentRejectionSummariesDoNotWaitForOrDependOnTheHostLogger() = runBlocking {
        val supervisor = SupervisorJob()
        val workers = CoroutineScope(Dispatchers.Default + supervisor)
        val enteredLogger = CompletableDeferred<Unit>()
        val releaseLogger = CompletableDeferred<Unit>()
        val recording = RecordingLogger()
        val invalidMessage = "Rejected an invalid discovery event"
        val logger = object : P2pLogger by recording {
            override fun warn(message: String, throwable: Throwable?) {
                recording.warn(message, throwable)
                if (message == invalidMessage) {
                    enteredLogger.complete(Unit)
                    runBlocking { releaseLogger.await() }
                }
                throw CancellationException("synthetic host logger failure")
            }
        }.failureIsolated()
        val now = AtomicLong(0L)
        val registry = PeerRegistry(
            discoveryTransports = emptyList(),
            scope = workers,
            clock = { 1_000L },
            monotonicClock = { now.load() },
            logger = logger
        )
        val invalid = PeerEvent.Lost(PeerId("invalid\u0000"))
        val first = workers.async { registry.processEvent(invalid) }
        try {
            withTimeout(5_000) { enteredLogger.await() }
            now.store(60_000L)
            val releaseContenders = CompletableDeferred<Unit>()
            val contenders = List(64) {
                workers.async {
                    releaseContenders.await()
                    registry.processEvent(invalid)
                }
            }
            releaseContenders.complete(Unit)
            withTimeout(5_000) { contenders.awaitAll() }
            assertEquals(
                2,
                recording.warnings.size,
                "only one summary may win the due window, even while the first logger call is blocked"
            )

            now.store(120_000L)
            registry.processEvent(invalid)
            val warnings = recording.warnings
            assertEquals(3, warnings.size)
            val counts = warnings.drop(1).map { warning ->
                assertTrue(warning.startsWith("$invalidMessage; "))
                assertTrue(warning.endsWith(" since the previous warning"))
                warning.substringAfter("; ").substringBefore(" further").toLong()
            }
            assertTrue(counts.all { it > 0L })
            assertEquals(65L, counts.sum(), "every concurrent event and the later trigger is counted exactly once")
            assertTrue(registry.peers.value.isEmpty())
            releaseLogger.complete(Unit)
            withTimeout(5_000) { first.await() }
        } finally {
            releaseLogger.complete(Unit)
            supervisor.cancelAndJoin()
        }
    }

    @Test
    fun noOpDiscoveryRejectionsDoNotReadTheDiagnosticClock() = runTest {
        var monotonicReads = 0
        val registry = PeerRegistry(
            discoveryTransports = emptyList(),
            scope = backgroundScope,
            clock = { 1_000L },
            monotonicClock = {
                monotonicReads += 1
                1_000L
            },
            maxDiscoveredPeers = 1
        )
        repeat(3) { registry.processEvent(PeerEvent.Lost(PeerId("invalid\u0000"))) }
        assertEquals(0, monotonicReads)

        registry.processEvent(PeerEvent.Found(peer("retained")))
        registry.processEvent(PeerEvent.Found(peer("overflow")))
        assertEquals(2, monotonicReads, "valid upserts retain only their existing observation-clock read")
        assertEquals(listOf(PeerId("retained")), registry.peers.value.map(Peer::id))
    }

    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun discoveryCapacityBoundsDistinctPeersWhileAllowingUpdatesAndReclamation() {
        val supervisor = SupervisorJob()
        try {
            var now = 1_000L
            val logger = RecordingLogger()
            val registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { now },
                monotonicClock = { now },
                staleTimeoutMillis = 10L,
                evictionPollMillis = Long.MAX_VALUE / 2,
                logger = logger,
                maxDiscoveredPeers = 2
            )
            val manual = registry.registerManualPeer("192.0.2.100", 9_100)
            registry.processEvent(PeerEvent.Found(peer("capacity-one")))
            registry.processEvent(PeerEvent.Found(peer("capacity-two")))
            registry.processEvent(PeerEvent.Found(peer("capacity-three")))

            assertEquals(
                setOf(manual.id, PeerId("capacity-one"), PeerId("capacity-two")),
                registry.peers.value.map(Peer::id).toSet()
            )
            now += 1L
            registry.processEvent(PeerEvent.Updated(peer("capacity-one", "updated-at-capacity")))
            assertEquals(
                "updated-at-capacity",
                registry.peers.value.single { it.id == PeerId("capacity-one") }.name
            )

            registry.processEvent(PeerEvent.Lost(PeerId("capacity-two")))
            registry.processEvent(PeerEvent.Found(peer("capacity-three")))
            assertTrue(registry.peers.value.any { it.id == PeerId("capacity-three") })

            registry.processEvent(PeerEvent.Found(peer("capacity-four")))
            now += 11L
            registry.evictStalePeers()
            registry.processEvent(PeerEvent.Found(peer("capacity-four")))
            assertEquals(
                setOf(manual.id, PeerId("capacity-four")),
                registry.peers.value.map(Peer::id).toSet()
            )
            assertEquals(
                listOf("Rejected a discovery event because peer capacity is exhausted"),
                logger.warnings
            )
        } finally {
            supervisor.cancel()
        }
    }

    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun pinnedManualRegistrationBypassesAnAlreadyFullDiscoveryBudgetWithoutBypassingPinRequirements() {
        val supervisor = SupervisorJob()
        try {
            val fingerprint = PeerFingerprint.parse("p2f1-${"a".repeat(52)}")
            val trustedPeerId = PeerId("trusted-manual-peer")
            val registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                securityProfile = TransportSecurityProfile.AuthenticatedV2,
                peerIdFromFingerprint = {
                    assertEquals(fingerprint, it)
                    trustedPeerId
                },
                maxDiscoveredPeers = 2
            )
            registry.processEvent(PeerEvent.Found(peer("first-untrusted")))
            registry.processEvent(PeerEvent.Found(peer("second-untrusted")))
            registry.processEvent(PeerEvent.Found(peer("overflow")))
            assertNull(registry.internalPeer(PeerId("overflow")))

            assertFailsWith<P2pError.SecurityConfigurationInvalid> {
                registry.registerManualPeer("192.0.2.100", 9_100)
            }
            assertEquals(2, registry.peers.value.size)
            val manual = registry.registerManualPeer(
                host = "192.0.2.100",
                port = 9_100,
                expectedFingerprint = fingerprint
            )
            val registered = assertNotNull(registry.internalPeer(manual.id))
            assertEquals(trustedPeerId, manual.id)
            assertEquals(PeerOrigin.Manual, registered.origin)
            assertEquals(
                fingerprint,
                assertIs<PeerAuthenticationHint.TrustedApplicationPin>(registered.authenticationHint).fingerprint
            )
            assertEquals(3, registry.peers.value.size)
            assertEquals(manual, registry.registerManualPeer("192.0.2.100", 9_100, expectedFingerprint = fingerprint))
            registry.processEvent(PeerEvent.Found(peer("still-overflow")))
            assertNull(registry.internalPeer(PeerId("still-overflow")))
            assertEquals(3, registry.peers.value.size)
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun discoveryCapacityCountsOnePeerAcrossSourcesUntilItsFinalContributionIsLost() = runBlocking {
        val supervisor = SupervisorJob()
        try {
            val lan = FakeDiscovery(TransportKind.LAN)
            val ble = FakeDiscovery(TransportKind.BLE)
            val registry = PeerRegistry(
                discoveryTransports = listOf(lan, ble),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2,
                maxDiscoveredPeers = 1
            )
            registry.start()
            lan.emit(PeerEvent.Found(peer("shared-capacity")))
            ble.emit(
                PeerEvent.Found(
                    peer("shared-capacity").copy(
                        publicPeer = peer("shared-capacity").publicPeer.copy(
                            supportedTransports = setOf(TransportKind.BLE)
                        )
                    )
                )
            )

            lan.emit(PeerEvent.Lost(PeerId("shared-capacity")))
            lan.emit(PeerEvent.Found(peer("still-blocked")))
            assertEquals(
                listOf(PeerId("shared-capacity")),
                registry.peers.value.map(Peer::id)
            )

            ble.emit(PeerEvent.Lost(PeerId("shared-capacity")))
            lan.emit(PeerEvent.Found(peer("now-admitted")))
            assertEquals(
                listOf(PeerId("now-admitted")),
                registry.peers.value.map(Peer::id)
            )
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun concurrentDiscoveryFloodCannotOversubscribeCapacity() = runBlocking {
        val supervisor = SupervisorJob()
        try {
            val logger = RecordingLogger()
            val registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Default + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2,
                logger = logger,
                maxDiscoveredPeers = 8
            )
            val release = CompletableDeferred<Unit>()
            val writers = List(128) { index ->
                async(Dispatchers.Default) {
                    release.await()
                    registry.processEvent(PeerEvent.Found(peer("concurrent-$index")))
                }
            }
            release.complete(Unit)
            writers.awaitAll()

            assertEquals(8, registry.peers.value.size)
            assertEquals(8, registry.peers.value.map(Peer::id).toSet().size)
            assertEquals(
                listOf("Rejected a discovery event because peer capacity is exhausted"),
                logger.warnings
            )
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun foundEventAddsPeer() = runBlocking {
        val supervisor = SupervisorJob()
        try {
            val transport = FakeDiscovery()
            val registry = PeerRegistry(
                discoveryTransports = listOf(transport),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.start()
            transport.emit(PeerEvent.Found(peer("p1")))

            assertEquals(1, registry.peers.value.size)
            assertEquals(PeerId("p1"), registry.peers.value[0].id)
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun discoveryCollectorsRecoverAfterFailureAndUnexpectedCompletion() = runTest {
        val logger = RecordingLogger()
        val failed = RecoveringDiscovery(
            type = TransportKind.LAN,
            recoveredEvent = PeerEvent.Found(peer("after-failure")),
            firstFailure = IllegalStateException("transient discovery failure")
        )
        val completed = RecoveringDiscovery(
            type = TransportKind.BLE,
            recoveredEvent = PeerEvent.Found(
                peer("after-completion").copy(
                    publicPeer = peer("after-completion").publicPeer.copy(
                        supportedTransports = setOf(TransportKind.BLE)
                    )
                )
            ),
            firstFailure = null
        )
        val callbackCancelled = RecoveringDiscovery(
            type = TransportKind.LAN,
            recoveredEvent = PeerEvent.Found(peer("after-callback-cancellation")),
            firstFailure = CancellationException("transport callback cancellation")
        )
        val registry = PeerRegistry(
            discoveryTransports = listOf(failed, completed, callbackCancelled),
            scope = backgroundScope,
            clock = { testScheduler.currentTime },
            monotonicClock = { testScheduler.currentTime },
            staleTimeoutMillis = 60_000,
            evictionPollMillis = 60_000,
            logger = logger
        )

        registry.start()
        runCurrent()
        assertTrue(registry.peers.value.isEmpty())

        advanceTimeBy(100)
        runCurrent()

        assertEquals(2, failed.collections)
        assertEquals(2, completed.collections)
        assertEquals(2, callbackCancelled.collections)
        assertEquals(
            setOf(
                PeerId("after-failure"),
                PeerId("after-completion"),
                PeerId("after-callback-cancellation")
            ),
            registry.peers.value.map { it.id }.toSet()
        )
        assertTrue(logger.warnings.any { "LAN failed" in it && "retrying" in it })
        assertTrue(logger.warnings.any { "BLE completed unexpectedly" in it && "retrying" in it })
        assertTrue(
            logger.entries.any {
                it.level == RecordingLogger.Level.WARN &&
                    it.throwable is CancellationException &&
                    "retrying" in it.message
            },
            "callback-thrown CancellationException must be diagnosed and recollected"
        )
    }

    @Test
    fun malformedEventsCannotResetDiscoveryRecollectionBackoff() = runTest {
        val transport = InvalidCompletingDiscovery(
            invalidEvent = PeerEvent.Found(
                peer("invalid-backoff").copy(
                    publicPeer = peer("invalid-backoff").publicPeer.copy(name = "bad\u0000name")
                )
            ),
            recoveredEvent = PeerEvent.Found(peer("valid-after-backoff"))
        )
        val registry = PeerRegistry(
            discoveryTransports = listOf(transport),
            scope = backgroundScope,
            clock = { testScheduler.currentTime },
            monotonicClock = { testScheduler.currentTime },
            staleTimeoutMillis = 60_000,
            evictionPollMillis = 60_000
        )

        registry.start()
        runCurrent()
        assertEquals(1, transport.collections)

        advanceTimeBy(100L)
        runCurrent()
        assertEquals(2, transport.collections)
        advanceTimeBy(199L)
        runCurrent()
        assertEquals(
            2,
            transport.collections,
            "a second invalid-only collection must use the 200 ms backoff"
        )

        advanceTimeBy(1L)
        runCurrent()
        assertEquals(3, transport.collections)
        assertEquals(
            listOf(PeerId("valid-after-backoff")),
            registry.peers.value.map(Peer::id)
        )
    }

    @Test
    fun failedDiscoveryStreamWithdrawsOnlyItsSourceBeforeSnapshotReplay() = runTest {
        val interrupted = BoundaryTerminatingDiscovery(
            initialEvent = PeerEvent.Found(peer("old-source-peer")),
            recoveredEvent = PeerEvent.Found(peer("replayed-current-peer")),
            firstFailure = IllegalStateException("injected discovery stream failure")
        )
        val unaffected = FakeDiscovery(TransportKind.BLE)
        val registry = PeerRegistry(
            discoveryTransports = listOf(interrupted, unaffected),
            scope = backgroundScope,
            clock = { testScheduler.currentTime },
            monotonicClock = { testScheduler.currentTime },
            staleTimeoutMillis = 60_000,
            evictionPollMillis = 60_000
        )

        registry.start()
        runCurrent()
        unaffected.emit(
            PeerEvent.Found(
                peer("unaffected-peer").copy(
                    publicPeer = peer("unaffected-peer").publicPeer.copy(
                        supportedTransports = setOf(TransportKind.BLE)
                    )
                )
            )
        )
        runCurrent()
        assertEquals(
            setOf(PeerId("old-source-peer"), PeerId("unaffected-peer")),
            registry.peers.value.map { it.id }.toSet()
        )

        interrupted.finishCurrentCollection.complete(Unit)
        runCurrent()

        // Failure is not evidence that the old transport-managed peer is
        // still live. Only the failed source is withdrawn; the independent
        // BLE contribution remains throughout the retry backoff.
        assertEquals(
            listOf(PeerId("unaffected-peer")),
            registry.peers.value.map { it.id }
        )

        advanceTimeBy(100)
        runCurrent()
        assertEquals(2, interrupted.collections)
        assertEquals(
            setOf(PeerId("replayed-current-peer"), PeerId("unaffected-peer")),
            registry.peers.value.map { it.id }.toSet()
        )
    }

    @Test
    fun completedDiscoveryStreamWithdrawsItsOldSourceBeforeSnapshotReplay() = runTest {
        val completed = BoundaryTerminatingDiscovery(
            initialEvent = PeerEvent.Found(peer("old-source-peer")),
            recoveredEvent = PeerEvent.Found(peer("replayed-current-peer")),
            firstFailure = null
        )
        val registry = PeerRegistry(
            discoveryTransports = listOf(completed),
            scope = backgroundScope,
            clock = { testScheduler.currentTime },
            monotonicClock = { testScheduler.currentTime },
            staleTimeoutMillis = 60_000,
            evictionPollMillis = 60_000
        )

        registry.start()
        runCurrent()
        assertEquals(
            listOf(PeerId("old-source-peer")),
            registry.peers.value.map { it.id }
        )

        completed.finishCurrentCollection.complete(Unit)
        runCurrent()
        assertTrue(registry.peers.value.isEmpty())

        advanceTimeBy(100)
        runCurrent()
        assertEquals(2, completed.collections)
        assertEquals(
            listOf(PeerId("replayed-current-peer")),
            registry.peers.value.map { it.id }
        )
    }

    @Test
    fun updatedEventReplacesPeerWithSameId() = runBlocking {
        val supervisor = SupervisorJob()
        try {
            val transport = FakeDiscovery()
            val registry = PeerRegistry(
                discoveryTransports = listOf(transport),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.start()
            transport.emit(PeerEvent.Found(peer("p1", "First")))
            transport.emit(PeerEvent.Updated(peer("p1", "Renamed")))

            val peers = registry.peers.value
            assertEquals(1, peers.size)
            assertEquals("Renamed", peers[0].name)
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun lostEventRemovesPeer() = runBlocking {
        val supervisor = SupervisorJob()
        try {
            val transport = FakeDiscovery()
            val registry = PeerRegistry(
                discoveryTransports = listOf(transport),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.start()
            transport.emit(PeerEvent.Found(peer("p1")))
            transport.emit(PeerEvent.Found(peer("p2")))
            assertEquals(2, registry.peers.value.size)

            transport.emit(PeerEvent.Lost(PeerId("p1")))

            assertEquals(1, registry.peers.value.size)
            assertEquals(PeerId("p2"), registry.peers.value[0].id)
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun peerContributionsAreMergedAndLostPerTransportInstance() = runBlocking {
        val supervisor = SupervisorJob()
        try {
            val lan = FakeDiscovery(TransportKind.LAN)
            val ble = FakeDiscovery(TransportKind.BLE)
            val registry = PeerRegistry(
                discoveryTransports = listOf(lan, ble),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.start()

            lan.emit(
                PeerEvent.Found(
                    peer("shared").copy(
                        transportHints = listOf(
                            TransportHint(TransportKind.LAN, host = "192.0.2.10", port = 9_001)
                        )
                    )
                )
            )
            ble.emit(
                PeerEvent.Found(
                    peer("shared").copy(
                        publicPeer = peer("shared").publicPeer.copy(
                            supportedTransports = setOf(TransportKind.BLE)
                        ),
                        transportHints = listOf(TransportHint(TransportKind.BLE))
                    )
                )
            )

            assertEquals(
                setOf(TransportKind.LAN, TransportKind.BLE),
                registry.peers.value.single().supportedTransports
            )
            assertEquals(
                setOf(TransportKind.LAN, TransportKind.BLE),
                registry.internalPeer(PeerId("shared"))!!.transportHints.map { it.type }.toSet()
            )

            lan.emit(PeerEvent.Lost(PeerId("shared")))
            assertEquals(setOf(TransportKind.BLE), registry.peers.value.single().supportedTransports)
            assertEquals(
                listOf(TransportKind.BLE),
                registry.internalPeer(PeerId("shared"))!!.transportHints.map { it.type }
            )

            ble.emit(PeerEvent.Lost(PeerId("shared")))
            assertTrue(registry.peers.value.isEmpty())
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun registrySnapshotsMutableDiscoveryCollections() = runBlocking {
        val supervisor = SupervisorJob()
        try {
            val transport = FakeDiscovery()
            val kinds = mutableSetOf(TransportKind.LAN)
            val metadata = mutableMapOf("route" to "primary", "scope" to "local")
            val hints = mutableListOf(
                TransportHint(TransportKind.LAN, "192.0.2.20", 9_000, metadata)
            )
            val registry = PeerRegistry(
                discoveryTransports = listOf(transport),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.start()
            transport.emit(
                PeerEvent.Found(
                    InternalPeer(
                        Peer(PeerId("snapshot"), "Snapshot", Platform.JVM_DESKTOP, kinds),
                        hints
                    )
                )
            )

            kinds += TransportKind.BLE
            metadata.clear()
            hints.clear()

            assertEquals(setOf(TransportKind.LAN), registry.peers.value.single().supportedTransports)
            val retainedHint = registry.internalPeer(PeerId("snapshot"))!!.transportHints.single()
            assertEquals(mapOf("route" to "primary", "scope" to "local"), retainedHint.metadata)
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun evictStalePeersRemovesPeerOlderThanTimeout() {
        val supervisor = SupervisorJob()
        try {
            val transport = FakeDiscovery()
            var now = 1_000L
            val registry = PeerRegistry(
                discoveryTransports = listOf(transport),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { now },
                staleTimeoutMillis = 5_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            // Add a peer directly, then advance the clock and force eviction.
            registry.processEvent(PeerEvent.Found(peer("p1")))
            assertEquals(1, registry.peers.value.size)

            now += 6_000
            registry.evictStalePeers()

            assertTrue(registry.peers.value.isEmpty(), "Expected peer to be evicted")
            assertNull(registry.lastSeen(PeerId("p1")))
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun evictStalePeersKeepsRecentPeer() {
        val supervisor = SupervisorJob()
        try {
            val transport = FakeDiscovery()
            var now = 1_000L
            val registry = PeerRegistry(
                discoveryTransports = listOf(transport),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { now },
                staleTimeoutMillis = 5_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.processEvent(PeerEvent.Found(peer("p1")))

            now += 3_000  // less than staleTimeoutMillis
            registry.evictStalePeers()

            assertEquals(1, registry.peers.value.size)
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun lastSeenReflectsLatestEvent() = runBlocking {
        val supervisor = SupervisorJob()
        try {
            val transport = FakeDiscovery()
            var now = 1_000L
            val registry = PeerRegistry(
                discoveryTransports = listOf(transport),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { now },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.start()
            transport.emit(PeerEvent.Found(peer("p1")))
            val first = registry.lastSeen(PeerId("p1"))
            assertNotNull(first)

            now += 1_000
            transport.emit(PeerEvent.Updated(peer("p1")))

            val second = registry.lastSeen(PeerId("p1"))
            assertNotNull(second)
            assertTrue(second > first, "Updated event should refresh lastSeen")
        } finally {
            supervisor.cancel()
        }
    }

    // ---- Manual-peer staleness exemption (2026-07 review P1-10, A04 §3 r1) ----

    /**
     * Manual peers carry no discovery heartbeats, so they must be exempt from
     * staleness eviction: a discovered peer registered at the same time is
     * evicted after the stale timeout while the manual entry survives.
     */
    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun manualPeerSurvivesStalenessEvictionWhileDiscoveredPeerIsEvicted() {
        val supervisor = SupervisorJob()
        try {
            var now = 1_000L
            val registry = PeerRegistry(
                discoveryTransports = listOf(FakeDiscovery()),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { now },
                staleTimeoutMillis = 5_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            val manual = registry.registerManualPeer(
                host = "192.168.1.50",
                port = 9_000,
                kind = TransportKind.LAN,
                deviceName = "Desk"
            )
            registry.processEvent(PeerEvent.Found(peer("discovered")))
            assertEquals(2, registry.peers.value.size)

            now += 6_000 // beyond staleTimeoutMillis for both entries
            registry.evictStalePeers()

            assertEquals(
                listOf(manual.id),
                registry.peers.value.map { it.id },
                "Only the manual peer must survive eviction after the clock advance"
            )
            assertNotNull(registry.lastSeen(manual.id), "Manual peer must stay tracked")
            assertNull(registry.lastSeen(PeerId("discovered")), "Discovered peer must be evicted")
        } finally {
            supervisor.cancel()
        }
    }

    /**
     * The exemption must hold across repeated eviction passes and arbitrarily
     * large clock advances, not just the first pass after registration.
     */
    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun manualPeerSurvivesRepeatedEvictionPassesAfterLargeClockAdvance() {
        val supervisor = SupervisorJob()
        try {
            var now = 1_000L
            val registry = PeerRegistry(
                discoveryTransports = listOf(FakeDiscovery()),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { now },
                staleTimeoutMillis = 5_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            val manual = registry.registerManualPeer(host = "10.1.2.3", port = 4_242)

            repeat(3) {
                now += 60_000 // 12x the stale timeout, each pass
                registry.evictStalePeers()
            }

            assertEquals(1, registry.peers.value.size)
            assertEquals(manual.id, registry.peers.value.single().id)
        } finally {
            supervisor.cancel()
        }
    }

    // ---- registerManualPeer endpoint dedupe (2026-07 review P1-11, IDN-5, A04 §3 r2)
    // ---- + dedupe-hit name refresh (AUDIT-2026-07 (IDN-7), decision #6b) ----

    /**
     * Repeat registration of the same (host, port, kind) endpoint reuses the
     * existing synthetic peer (same id, exactly one tracked entry), and a
     * repeat that supplies a different non-blank deviceName refreshes the
     * stored display name instead of silently dropping it
     * (AUDIT-2026-07 (IDN-7), decision #6b).
     */
    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun registerManualPeerSameEndpointReturnsSamePeerAndKeepsOneEntry() {
        val supervisor = SupervisorJob()
        try {
            val registry = PeerRegistry(
                discoveryTransports = listOf(FakeDiscovery()),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            val first = registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.LAN, "First name")
            val second = registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.LAN, "Different name")

            assertEquals(first.id, second.id, "Same endpoint must reuse the existing synthetic id")
            assertEquals("Different name", second.name, "Dedupe-hit must refresh the display name")
            assertEquals(1, registry.peers.value.size, "Repeat registration must not grow the registry")
            assertEquals(
                "Different name",
                registry.peers.value.single().name,
                "The published peer list must show the refreshed name"
            )
            assertEquals(
                first.id,
                registry.peers.value.single().id,
                "The refreshed entry must keep the original synthetic id"
            )
        } finally {
            supervisor.cancel()
        }
    }

    /**
     * A dedupe-hit with a null or blank deviceName keeps the existing display
     * name (only a non-blank new name refreshes it), and a repeat of the same
     * name causes no registry churn (AUDIT-2026-07 (IDN-7), decision #6b).
     */
    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun registerManualPeerDedupeWithNullOrBlankNameKeepsExistingName() {
        val supervisor = SupervisorJob()
        try {
            val registry = PeerRegistry(
                discoveryTransports = listOf(FakeDiscovery()),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            val first = registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.LAN, "First name")

            val nullRepeat = registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.LAN, null)
            assertEquals(first.id, nullRepeat.id)
            assertEquals("First name", nullRepeat.name, "Null deviceName must keep the existing name")

            val blankRepeat = registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.LAN, "   ")
            assertEquals(first.id, blankRepeat.id)
            assertEquals("First name", blankRepeat.name, "Blank deviceName must keep the existing name")

            val sameName = registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.LAN, "First name")
            assertEquals(first, sameName, "Same-name repeat returns the same public Peer value")

            assertEquals(1, registry.peers.value.size, "No repeat variant may grow the registry")
        } finally {
            supervisor.cancel()
        }
    }

    /** A new endpoint (different host or different port) mints a new synthetic id. */
    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun registerManualPeerNewEndpointMintsNewId() {
        val supervisor = SupervisorJob()
        try {
            val registry = PeerRegistry(
                discoveryTransports = listOf(FakeDiscovery()),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            val base = registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.LAN)
            val otherPort = registry.registerManualPeer("10.0.0.7", 7_001, TransportKind.LAN)
            val otherHost = registry.registerManualPeer("10.0.0.8", 7_000, TransportKind.LAN)

            assertNotEquals(base.id, otherPort.id, "Different port is a new endpoint")
            assertNotEquals(base.id, otherHost.id, "Different host is a new endpoint")
            assertNotEquals(otherPort.id, otherHost.id)
            assertEquals(3, registry.peers.value.size)
        } finally {
            supervisor.cancel()
        }
    }

    /** The transport kind is part of the dedupe key: same host:port over a different kind is a new entry. */
    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun registerManualPeerSameHostPortDifferentKindMintsNewId() {
        val supervisor = SupervisorJob()
        try {
            val registry = PeerRegistry(
                discoveryTransports = listOf(FakeDiscovery()),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            val lan = registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.LAN)
            val ble = registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.BLE)

            assertNotEquals(lan.id, ble.id, "Same host:port under a different kind is a distinct endpoint")
            assertEquals(2, registry.peers.value.size)
            // And the repeat within each kind still dedupes.
            assertEquals(lan.id, registry.registerManualPeer("10.0.0.7", 7_000, TransportKind.LAN).id)
            assertEquals(2, registry.peers.value.size)
        } finally {
            supervisor.cancel()
        }
    }

    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun manualHostsAreCanonicalizedAndUnsafeUriFormsRejected() {
        val supervisor = SupervisorJob()
        try {
            val registry = PeerRegistry(
                discoveryTransports = listOf(FakeDiscovery()),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            val first = registry.registerManualPeer("  EXAMPLE.COM  ", 9_000)
            val duplicate = registry.registerManualPeer("example.com", 9_000)
            assertEquals(first.id, duplicate.id)
            assertEquals(
                "example.com",
                registry.internalPeer(first.id)!!.transportHints.single().host
            )

            val ipv6 = registry.registerManualPeer("[FE80::1%EN0]", 9_001)
            assertEquals(
                "fe80::1%en0",
                registry.internalPeer(ipv6.id)!!.transportHints.single().host
            )

            listOf("", "   ", "https://host", "user@host", "host/path", "host name", "host\u0000name")
                .forEach { unsafe ->
                    assertFailsWith<IllegalArgumentException> {
                        registry.registerManualPeer(unsafe, 9_002)
                    }
                }
            listOf(-1, 0, 65_536).forEach { invalidPort ->
                assertFailsWith<IllegalArgumentException> {
                    registry.registerManualPeer("example.com", invalidPort)
                }
            }
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun staleEvictionUsesMonotonicTimeWhileLastSeenRemainsEpochTime() {
        val supervisor = SupervisorJob()
        try {
            var epochNow = 1_000L
            var monotonicNow = 50L
            val registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { epochNow },
                monotonicClock = { monotonicNow },
                staleTimeoutMillis = 5_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.processEvent(PeerEvent.Found(peer("clock-safe")))
            assertEquals(1_000L, registry.lastSeen(PeerId("clock-safe")))

            // A wall-clock correction is not evidence that the peer stopped
            // emitting discovery observations.
            epochNow += 24L * 60L * 60L * 1_000L
            registry.evictStalePeers()
            assertEquals(1, registry.peers.value.size)

            monotonicNow += 5_001L
            registry.evictStalePeers()
            assertTrue(registry.peers.value.isEmpty())
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun transportManagedDiscoverySurvivesPastStaleEvictionHorizonOnVirtualClock() = runTest {
        val lan = FakeDiscovery(TransportKind.LAN)
        val registry = PeerRegistry(
            discoveryTransports = listOf(lan),
            scope = backgroundScope,
            clock = { testScheduler.currentTime },
            monotonicClock = { testScheduler.currentTime },
            staleTimeoutMillis = PeerRegistry.DEFAULT_STALE_TIMEOUT_MS,
            evictionPollMillis = PeerRegistry.DEFAULT_EVICTION_POLL_MS
        )
        registry.start()
        runCurrent()
        val managedPeer = peer("bob-lan", "Bob").copy(
            transportHints = listOf(
                TransportHint(TransportKind.LAN, "192.0.2.20", 42_000)
                    .withDiscoveryLifetime(DiscoveryLifetime.TransportManaged)
            )
        )
        val stalePeer = peer("ephemeral", "Ephemeral")
        lan.emit(PeerEvent.Found(managedPeer))
        lan.emit(PeerEvent.Found(stalePeer))
        runCurrent()
        assertEquals(setOf(PeerId("bob-lan"), PeerId("ephemeral")), registry.peers.value.map(Peer::id).toSet())

        // Advance past both 20 s and 35 s virtual marks in milliseconds of wall time.
        advanceTimeBy(20_000L)
        runCurrent()
        assertEquals(listOf(PeerId("bob-lan")), registry.peers.value.map(Peer::id))

        advanceTimeBy(15_000L)
        runCurrent()
        assertEquals(listOf(PeerId("bob-lan")), registry.peers.value.map(Peer::id))

        lan.emit(PeerEvent.Lost(PeerId("bob-lan")))
        runCurrent()
        assertTrue(registry.peers.value.isEmpty())
    }

    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun manualRegistrationRetriesAtomicallyWhenSameEndpointWinsItsSnapshot() {
        val supervisor = SupervisorJob()
        try {
            lateinit var registry: PeerRegistry
            var reentered = false
            var nested: Peer? = null
            registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2,
                beforeManualPeerCompareAndSetForTest = {
                    if (!reentered) {
                        reentered = true
                        nested = registry.registerManualPeer("192.0.2.44", 9_044)
                    }
                }
            )

            val outer = registry.registerManualPeer("192.0.2.44", 9_044)

            assertEquals(nested?.id, outer.id)
            assertEquals(1, registry.peers.value.size)
            assertEquals(outer.id, registry.peers.value.single().id)
        } finally {
            supervisor.cancel()
        }
    }

    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun closeClearsAllPeersAndRejectsLateEventsAndManualRegistrations() {
        val supervisor = SupervisorJob()
        try {
            val registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2
            )
            registry.processEvent(PeerEvent.Found(peer("discovered")))
            registry.registerManualPeer("192.0.2.45", 9_045)
            assertEquals(2, registry.peers.value.size)

            registry.close()

            assertTrue(registry.peers.value.isEmpty())
            assertNull(registry.lastSeen(PeerId("discovered")))
            registry.processEvent(PeerEvent.Found(peer("late")))
            assertTrue(registry.peers.value.isEmpty())
            assertFailsWith<IllegalStateException> {
                registry.registerManualPeer("192.0.2.46", 9_046)
            }
        } finally {
            supervisor.cancel()
        }
    }

    @OptIn(ExperimentalP2pApi::class)
    @Test
    fun closeWinsAgainstManualRegistrationAlreadyAtItsCompareAndSetBoundary() {
        val supervisor = SupervisorJob()
        try {
            lateinit var registry: PeerRegistry
            var closeInjected = false
            registry = PeerRegistry(
                discoveryTransports = emptyList(),
                scope = CoroutineScope(Dispatchers.Unconfined + supervisor),
                clock = { 1_000L },
                staleTimeoutMillis = 60_000,
                evictionPollMillis = Long.MAX_VALUE / 2,
                beforeManualPeerCompareAndSetForTest = {
                    if (!closeInjected) {
                        closeInjected = true
                        registry.close()
                    }
                }
            )

            assertFailsWith<IllegalStateException> {
                registry.registerManualPeer("192.0.2.47", 9_047)
            }
            assertTrue(registry.peers.value.isEmpty())
        } finally {
            supervisor.cancel()
        }
    }

    private class FakeDiscovery(
        override val type: TransportKind = TransportKind.LAN
    ) : DiscoveryTransport {
        private val flow = MutableSharedFlow<PeerEvent>(extraBufferCapacity = 16)
        override val events: Flow<PeerEvent> = flow

        suspend fun emit(event: PeerEvent) {
            flow.emit(event)
        }

        override suspend fun startAdvertising(localPeer: LocalPeerInfo) = Unit
        override suspend fun stopAdvertising() = Unit
        override suspend fun startDiscovery() = Unit
        override suspend fun stopDiscovery() = Unit
    }

    private class RecoveringDiscovery(
        override val type: TransportKind,
        private val recoveredEvent: PeerEvent,
        private val firstFailure: Throwable?
    ) : DiscoveryTransport {
        var collections: Int = 0
            private set

        override val events: Flow<PeerEvent>
            get() = flow {
                collections += 1
                if (collections == 1) {
                    firstFailure?.let { throw it }
                    return@flow
                }
                emit(recoveredEvent)
                awaitCancellation()
            }

        override suspend fun startAdvertising(localPeer: LocalPeerInfo) = Unit
        override suspend fun stopAdvertising() = Unit
        override suspend fun startDiscovery() = Unit
        override suspend fun stopDiscovery() = Unit
    }

    private class BoundaryTerminatingDiscovery(
        private val initialEvent: PeerEvent,
        private val recoveredEvent: PeerEvent,
        private val firstFailure: Throwable?
    ) : DiscoveryTransport {
        override val type: TransportKind = TransportKind.LAN
        val finishCurrentCollection = CompletableDeferred<Unit>()
        var collections: Int = 0
            private set

        override val events: Flow<PeerEvent>
            get() = flow {
                collections += 1
                if (collections == 1) {
                    emit(initialEvent)
                    finishCurrentCollection.await()
                    firstFailure?.let { throw it }
                    return@flow
                }
                emit(recoveredEvent)
                awaitCancellation()
            }

        override suspend fun startAdvertising(localPeer: LocalPeerInfo) = Unit
        override suspend fun stopAdvertising() = Unit
        override suspend fun startDiscovery() = Unit
        override suspend fun stopDiscovery() = Unit
    }

    private class InvalidCompletingDiscovery(
        private val invalidEvent: PeerEvent,
        private val recoveredEvent: PeerEvent
    ) : DiscoveryTransport {
        override val type: TransportKind = TransportKind.LAN
        var collections: Int = 0
            private set

        override val events: Flow<PeerEvent>
            get() = flow {
                collections += 1
                if (collections <= 2) {
                    emit(invalidEvent)
                    return@flow
                }
                emit(recoveredEvent)
                awaitCancellation()
            }

        override suspend fun startAdvertising(localPeer: LocalPeerInfo) = Unit
        override suspend fun stopAdvertising() = Unit
        override suspend fun startDiscovery() = Unit
        override suspend fun stopDiscovery() = Unit
    }
}
