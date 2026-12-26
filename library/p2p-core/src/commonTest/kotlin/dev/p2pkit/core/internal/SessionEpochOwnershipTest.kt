package dev.p2pkit.core.internal

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.KeepAliveConfig
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.SessionConnectionInfo
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.protocol.DefaultP2pProtocol
import dev.p2pkit.core.protocol.P2pProtocol
import dev.p2pkit.core.protocol.ProtocolEvent
import dev.p2pkit.core.protocol.ProtocolSessionState
import dev.p2pkit.core.testfixtures.FakeConnectionPair
import dev.p2pkit.core.transfer.FileTransferConfig
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class, ExperimentalAtomicApi::class)
class SessionEpochOwnershipTest {

    @Test
    fun terminalCloseCancelsAndJoinsSessionOwnedProtocolReader() = runTest {
        val harness = harness()
        val readerStopped = CompletableDeferred<Unit>()
        val reader = harness.scope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                awaitCancellation()
            } finally {
                readerStopped.complete(Unit)
            }
        }
        val session = harness.newSession(initialReaderJob = reader)
        session.start()

        try {
            session.close()
            assertTrue(reader.isCompleted)
            assertTrue(readerStopped.isCompleted)
            assertEquals(ConnectionState.Closed, session.state.value)
        } finally {
            harness.supervisor.cancel()
        }
    }

    @Test
    fun rearmTransfersReaderOwnershipAndTerminalCloseSettlesReplacement() = runTest {
        val harness = harness()
        val oldReader = harness.scope.parkedReader()
        val session = harness.newSession(initialReaderJob = oldReader)
        session.start()
        val replacementPair = FakeConnectionPair()
        val replacementEvents = Channel<ProtocolEvent>(Channel.UNLIMITED)
        val replacementReader = harness.scope.parkedReader()

        try {
            assertTrue(
                session.rearmWith(
                    replacementPair.a,
                    replacementEvents,
                    newReaderJob = replacementReader
                )
            )
            assertTrue(oldReader.isCompleted, "the previous reader must be joined before adoption")
            assertTrue(replacementReader.isActive)
            assertEquals(ConnectionState.Closed, harness.pair.a.state.value)

            session.close()
            assertTrue(replacementReader.isCompleted)
            assertEquals(ConnectionState.Closed, replacementPair.a.state.value)
        } finally {
            harness.supervisor.cancel()
        }
    }

    @Test
    fun rearmCleanupNeverHoldsConnectionLockAgainstConcurrentClose() = runTest {
        lateinit var countedConnection: CloseCountingRawConnection
        val harness = harness(blockPong = true) { connection ->
            CloseCountingRawConnection(connection).also { countedConnection = it }
        }
        val session = harness.newSession()
        session.start()
        var rearmJob: Job? = null
        var closeJob: Job? = null
        try {
            harness.events.send(ProtocolEvent.Ping)
            runCurrent()
            harness.blockingProtocol!!.pongEntered.await()

            val replacement = FakeConnectionPair()
            val rearm = async {
                session.rearmWith(
                    replacement.a,
                    Channel(Channel.UNLIMITED)
                )
            }
            rearmJob = rearm
            runCurrent()
            // Establish retirement before close, without assuming independent
            // cleanup has run merely because the test dispatcher was pumped.
            withContext(Dispatchers.Default) {
                withTimeout(5_000) { countedConnection.closeEntered.await() }
            }

            val close = async(start = CoroutineStart.UNDISPATCHED) { session.close() }
            closeJob = close
            runCurrent()
            assertEquals(
                ConnectionState.Closed,
                session.state.value,
                "close must publish Closed without waiting behind the retired epoch's PONG"
            )

            harness.blockingProtocol.pongRelease.complete(Unit)
            runCurrent()
            withContext(Dispatchers.Default) {
                withTimeout(5_000) {
                    rearm.join()
                    close.join()
                }
            }
            assertFalse(rearm.await(), "a replacement must not commit after close wins")
            close.await()
            assertEquals(ConnectionState.Closed, session.state.value)
            assertEquals(ConnectionState.Closed, replacement.a.state.value)
            assertEquals(
                1,
                countedConnection.closeCalls.load(),
                "reconnect cleanup and terminal cleanup must share one raw close owner"
            )
        } finally {
            harness.blockingProtocol?.pongRelease?.complete(Unit)
            harness.supervisor.cancel()
            withContext(NonCancellable + Dispatchers.Default) {
                withTimeout(5_000) {
                    rearmJob?.join()
                    closeJob?.join()
                }
            }
        }
    }

    @Test
    fun remoteCloseCannotStealAnInProgressLocalCloseTransaction() = runTest {
        val harness = harness()
        val session = harness.newSession()
        session.start()
        harness.pair.a.suspendWrites()

        try {
            val localClose = async { session.close() }
            runCurrent()
            assertEquals(ConnectionState.Closing, session.state.value)

            harness.events.send(ProtocolEvent.Close)
            runCurrent()
            assertEquals(
                ConnectionState.Closing,
                session.state.value,
                "a remote terminal event must not take ownership from local close()"
            )

            harness.pair.a.resumeWrites()
            runCurrent()
            localClose.await()
            assertEquals(ConnectionState.Closed, session.state.value)
        } finally {
            harness.pair.a.resumeWrites()
            harness.supervisor.cancel()
        }
    }

    @Test
    fun rearmRejectsReusingTheCurrentRawConnection() = runTest {
        val harness = harness()
        val session = harness.newSession()
        session.start()

        try {
            val failure = assertFailsWith<dev.p2pkit.core.P2pError.ConnectionFailed> {
                session.rearmWith(
                    harness.pair.a,
                    Channel(Channel.UNLIMITED)
                )
            }
            assertIs<CleanupAggregateException>(failure.cause)
            assertEquals(ConnectionState.Failed, session.state.value)
            assertEquals(ConnectionState.Closed, harness.pair.a.state.value)
        } finally {
            harness.supervisor.cancel()
        }
    }

    @Test
    fun rearmCancellationDuringDispatcherReopenPreservesCapturedEpochAndAvoidsDoubleClose() = runTest {
        val harness = harness()
        val initialConnection = CloseCountingRawConnection(harness.pair.a)
        val initialProtocolState = ProtocolSessionState.legacy("initial-local")
        val replacementPair = FakeConnectionPair()
        val replacementConnection = CloseCountingRawConnection(replacementPair.a)
        val replacementProtocolState = ProtocolSessionState.legacy("replacement-local")
        val replacementReader = harness.scope.parkedReader()
        val sessionJob = SupervisorJob(parent = harness.supervisor)
        val managerScope = CoroutineScope(StandardTestDispatcher(testScheduler) + sessionJob)
        val state = MutableStateFlow(ConnectionState.Reconnecting)
        val connectionInfo = MutableStateFlow(SessionConnectionInfo(1))
        val sendMutex = Mutex()
        val peer = Peer(
            PeerId("epoch-reopen-cancel-peer"),
            "Epoch peer",
            Platform.JVM_DESKTOP,
            setOf(TransportKind.LAN)
        )
        val dispatcher = FileTransferDispatcher(
            sessionId = "epoch-reopen-cancel",
            remotePeer = peer,
            protocol = harness.protocol,
            getConnection = { initialConnection },
            sendMutex = sendMutex,
            config = FileTransferConfig(offerTimeoutMillis = 60_000L, chunkSizeBytes = 64),
            scope = managerScope,
            random = Random(657),
            logger = P2pLogger.NoOp,
            independentOperationDispatcher = Dispatchers.Unconfined,
            independentCleanupDispatcher = Dispatchers.Unconfined,
            outgoingReadDispatcher = null,
            protocolOperationDispatcher = Dispatchers.Unconfined,
            operationDeadlineDispatcher = Dispatchers.Unconfined
        )
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var lockHolder: Job? = null
        val manager = SessionEpochManager(
            session = harness.newSession(),
            sessionId = "epoch-reopen-cancel",
            sessionJob = sessionJob,
            scope = managerScope,
            initialConnection = initialConnection,
            initialEvents = harness.events,
            initialReaderJob = null,
            initialProtocolState = initialProtocolState,
            state = state,
            connectionInfo = connectionInfo,
            protocol = harness.protocol,
            sendMutex = sendMutex,
            applicationMessages = ApplicationMessageQueue(maxMessages = 64, maxBytes = 64L * 1024),
            applicationEmissionMutex = Mutex(),
            getApplicationDeliveryJob = { null },
            drainQueuedApplicationMessages = {},
            getFileTransferDispatcherIfInitialized = { dispatcher },
            keepAlive = SessionKeepAlive(
                sessionId = "epoch-reopen-cancel",
                scope = managerScope,
                state = state,
                protocol = harness.protocol,
                sendMutex = sendMutex,
                keepAlive = KeepAliveConfig(60_000, 120_000),
                monotonicClock = { testScheduler.currentTime },
                logger = P2pLogger.NoOp,
                onConnectionLost = { _, _ -> },
                onSecureTerminalFailure = { _, _ -> }
            ),
            routeEvents = { channel, _ ->
                for (@Suppress("UNUSED_VARIABLE") event in channel) {
                    // Drain until epoch cancellation.
                }
            },
            cleanupClock = ::monotonicTimeMillis,
            cleanupOperationDispatcher = Dispatchers.Default,
            cleanupDeadlineDispatcher = Dispatchers.Default,
            applicationDeliveryCloseTimeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
            sessionProfile = null,
            admittedAs = PeerAdmission.Trusted,
            logger = P2pLogger.NoOp,
            beforeRearmRawCloseForTest = {
                lockHolder = harness.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    dispatcher.lock.withLock {
                        lockHeld.complete(Unit)
                        releaseLock.await()
                    }
                }
                lockHeld.await()
            }
        )
        manager.startEpoch()

        try {
            val rearmJob = harness.scope.launch {
                manager.rearmWith(
                    newConnection = replacementConnection,
                    newEvents = Channel(Channel.UNLIMITED),
                    newProtocolState = replacementProtocolState,
                    newReaderJob = replacementReader
                )
            }

            // Wait until rearmWith holds sendMutex and connectionLock and is parked in dispatcher.reopen().
            awaitRearmParkedInReopen(sendMutex, manager)
            assertSame(initialConnection, manager.currentConnection())
            assertSame(initialProtocolState, manager.currentProtocolState())

            rearmJob.cancel()
            awaitJobOnTestScheduler(rearmJob)
            assertTrue(rearmJob.isCancelled)
            assertSame(initialConnection, manager.currentConnection())
            assertSame(initialProtocolState, manager.currentProtocolState())
            assertTrue(dispatcher.closed, "dispatcher must stay closed when reopen() is cancelled")
            assertEquals(1, replacementConnection.closeCalls.load())
            assertTrue(replacementReader.isCompleted)
            assertEquals(1, initialConnection.closeCalls.load())

            releaseLock.complete(Unit)
            runCurrent()
            lockHolder?.join()

            // Closing after cancelled reopen must NOT double-close the discarded replacement connection.
            val closeJob = harness.scope.launch { manager.close() }
            awaitJobOnTestScheduler(closeJob)
            assertEquals(ConnectionState.Closed, state.value)
            assertEquals(
                1,
                replacementConnection.closeCalls.load(),
                "discarded replacement connection must never be double-closed"
            )
            assertEquals(
                1,
                initialConnection.closeCalls.load(),
                "initial connection must never be double-closed"
            )
        } finally {
            releaseLock.complete(Unit)
            runCurrent()
            lockHolder?.join()
            harness.supervisor.cancel()
        }
    }

    @Test
    fun rearmCanInstallReplacementAndReopenDispatcherAfterCancelledReopen() = runTest {
        val harness = harness()
        val initialConnection = CloseCountingRawConnection(harness.pair.a)
        val secondConnection = CloseCountingRawConnection(FakeConnectionPair().a)
        val thirdConnection = CloseCountingRawConnection(FakeConnectionPair().a)
        val initialProtocolState = ProtocolSessionState.legacy("initial-local")
        val secondProtocolState = ProtocolSessionState.legacy("second-local")
        val thirdProtocolState = ProtocolSessionState.legacy("third-local")
        val sessionJob = SupervisorJob(parent = harness.supervisor)
        val managerScope = CoroutineScope(StandardTestDispatcher(testScheduler) + sessionJob)
        val state = MutableStateFlow(ConnectionState.Reconnecting)
        val connectionInfo = MutableStateFlow(SessionConnectionInfo(1))
        val sendMutex = Mutex()
        val peer = Peer(
            PeerId("epoch-reopen-retry-peer"),
            "Epoch peer",
            Platform.JVM_DESKTOP,
            setOf(TransportKind.LAN)
        )
        val dispatcher = FileTransferDispatcher(
            sessionId = "epoch-reopen-retry",
            remotePeer = peer,
            protocol = harness.protocol,
            getConnection = { initialConnection },
            sendMutex = sendMutex,
            config = FileTransferConfig(offerTimeoutMillis = 60_000L, chunkSizeBytes = 64),
            scope = managerScope,
            random = Random(658),
            logger = P2pLogger.NoOp,
            independentOperationDispatcher = Dispatchers.Unconfined,
            independentCleanupDispatcher = Dispatchers.Unconfined,
            outgoingReadDispatcher = null,
            protocolOperationDispatcher = Dispatchers.Unconfined,
            operationDeadlineDispatcher = Dispatchers.Unconfined
        )
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var blockFirstAttempt = true
        var lockHolder: Job? = null
        val manager = SessionEpochManager(
            session = harness.newSession(),
            sessionId = "epoch-reopen-retry",
            sessionJob = sessionJob,
            scope = managerScope,
            initialConnection = initialConnection,
            initialEvents = harness.events,
            initialReaderJob = null,
            initialProtocolState = initialProtocolState,
            state = state,
            connectionInfo = connectionInfo,
            protocol = harness.protocol,
            sendMutex = sendMutex,
            applicationMessages = ApplicationMessageQueue(maxMessages = 64, maxBytes = 64L * 1024),
            applicationEmissionMutex = Mutex(),
            getApplicationDeliveryJob = { null },
            drainQueuedApplicationMessages = {},
            getFileTransferDispatcherIfInitialized = { dispatcher },
            keepAlive = SessionKeepAlive(
                sessionId = "epoch-reopen-retry",
                scope = managerScope,
                state = state,
                protocol = harness.protocol,
                sendMutex = sendMutex,
                keepAlive = KeepAliveConfig(60_000, 120_000),
                monotonicClock = { testScheduler.currentTime },
                logger = P2pLogger.NoOp,
                onConnectionLost = { _, _ -> },
                onSecureTerminalFailure = { _, _ -> }
            ),
            routeEvents = { channel, _ ->
                for (@Suppress("UNUSED_VARIABLE") event in channel) {
                    // Drain until epoch cancellation.
                }
            },
            cleanupClock = ::monotonicTimeMillis,
            cleanupOperationDispatcher = Dispatchers.Default,
            cleanupDeadlineDispatcher = Dispatchers.Default,
            applicationDeliveryCloseTimeoutMillis = SESSION_RESOURCE_CLOSE_TIMEOUT_MS,
            sessionProfile = null,
            admittedAs = PeerAdmission.Trusted,
            logger = P2pLogger.NoOp,
            beforeRearmRawCloseForTest = {
                if (blockFirstAttempt) {
                    blockFirstAttempt = false
                    lockHolder = harness.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                        dispatcher.lock.withLock {
                            lockHeld.complete(Unit)
                            releaseLock.await()
                        }
                    }
                    lockHeld.await()
                }
            }
        )
        manager.startEpoch()

        try {
            val firstRearm = harness.scope.launch {
                manager.rearmWith(
                    newConnection = secondConnection,
                    newEvents = Channel(Channel.UNLIMITED),
                    newProtocolState = secondProtocolState,
                    newReaderJob = harness.scope.parkedReader()
                )
            }
            awaitRearmParkedInReopen(sendMutex, manager)

            firstRearm.cancel()
            awaitJobOnTestScheduler(firstRearm)
            assertTrue(firstRearm.isCancelled)
            assertEquals(1, secondConnection.closeCalls.load())
            assertTrue(dispatcher.closed)

            releaseLock.complete(Unit)
            runCurrent()
            lockHolder?.join()

            val thirdReader = harness.scope.parkedReader()
            val secondRearm = harness.scope.async {
                manager.rearmWith(
                    newConnection = thirdConnection,
                    newEvents = Channel(Channel.UNLIMITED),
                    newProtocolState = thirdProtocolState,
                    newReaderJob = thirdReader
                )
            }
            awaitJobOnTestScheduler(secondRearm)
            assertTrue(secondRearm.await())
            assertSame(thirdConnection, manager.currentConnection())
            assertSame(thirdProtocolState, manager.currentProtocolState())
            assertFalse(dispatcher.closed, "dispatcher must reopen when replacement commits")
            assertEquals(ConnectionState.Connected, state.value)
            assertEquals(2L, connectionInfo.value.generation)
            assertEquals(1, secondConnection.closeCalls.load())
            assertEquals(0, thirdConnection.closeCalls.load())

            val closeJob = harness.scope.launch { manager.close() }
            awaitJobOnTestScheduler(closeJob)
            assertEquals(ConnectionState.Closed, state.value)
            assertEquals(1, secondConnection.closeCalls.load())
            assertEquals(1, thirdConnection.closeCalls.load())
            assertTrue(thirdReader.isCompleted)
        } finally {
            releaseLock.complete(Unit)
            runCurrent()
            lockHolder?.join()
            harness.supervisor.cancel()
        }
    }

    private suspend fun TestScope.awaitRearmParkedInReopen(
        sendMutex: Mutex,
        manager: SessionEpochManager
    ) {
        var attempts = 0
        while (attempts < 400) {
            runCurrent()
            if (sendMutex.isLocked) {
                val probe = launch {
                    runCatching { manager.requireConnectedForFileTransfer() }
                }
                runCurrent()
                if (!probe.isCompleted) {
                    probe.cancel()
                    runCurrent()
                    probe.join()
                    return
                }
            }
            withContext(Dispatchers.Default) { delay(5) }
            attempts++
        }
        assertTrue(false, "rearmWith must suspend in dispatcher.reopen() before mutating epoch state")
    }

    private suspend fun TestScope.awaitJobOnTestScheduler(job: Job) {
        repeat(400) {
            runCurrent()
            if (job.isCompleted) return
            withContext(Dispatchers.Default) { delay(5) }
        }
        assertTrue(job.isCompleted, "timed out waiting for job on test scheduler")
    }

    private fun TestScope.harness(
        blockPong: Boolean = false,
        wrapConnection: (RawConnection) -> RawConnection = { it }
    ): Harness {
        val pair = FakeConnectionPair()
        val supervisor = SupervisorJob()
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler) + supervisor)
        val events = Channel<ProtocolEvent>(Channel.UNLIMITED)
        val delegate = DefaultP2pProtocol(clock = { testScheduler.currentTime })
        val blocking = if (blockPong) BlockingPongProtocol(delegate) else null
        return Harness(
            pair,
            wrapConnection(pair.a),
            scope,
            supervisor,
            events,
            blocking,
            blocking ?: delegate
        )
    }

    private fun CoroutineScope.parkedReader(): Job = launch(start = CoroutineStart.UNDISPATCHED) {
        awaitCancellation()
    }

    private data class Harness(
        val pair: FakeConnectionPair,
        val initialConnection: RawConnection,
        val scope: CoroutineScope,
        val supervisor: Job,
        val events: Channel<ProtocolEvent>,
        val blockingProtocol: BlockingPongProtocol?,
        val protocol: P2pProtocol
    ) {
        fun newSession(initialReaderJob: Job? = null): P2pSessionImpl = P2pSessionImpl(
            id = "epoch-ownership-session",
            peer = Peer(
                PeerId("epoch-ownership-peer"),
                "Epoch peer",
                Platform.JVM_DESKTOP,
                setOf(TransportKind.LAN)
            ),
            initialConnection = initialConnection,
            initialEvents = events,
            initialReaderJob = initialReaderJob,
            protocol = protocol,
            parentScope = scope,
            keepAlive = KeepAliveConfig(60_000, 120_000),
            clock = { 0L },
            logger = P2pLogger.NoOp
        )
    }
}

@OptIn(ExperimentalAtomicApi::class)
private class CloseCountingRawConnection(
    private val delegate: RawConnection
) : RawConnection by delegate {
    val closeCalls = AtomicInt(0)
    val closeEntered = CompletableDeferred<Unit>()

    override suspend fun close() {
        closeCalls.addAndFetch(1)
        closeEntered.complete(Unit)
        delegate.close()
    }
}

private class BlockingPongProtocol(
    delegate: P2pProtocol
) : P2pProtocol by delegate {
    val pongEntered = CompletableDeferred<Unit>()
    val pongRelease = CompletableDeferred<Unit>()

    override suspend fun sendPong(connection: dev.p2pkit.core.transport.RawConnection) {
        pongEntered.complete(Unit)
        withContext(NonCancellable) { pongRelease.await() }
    }
}
