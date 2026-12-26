package dev.p2pkit.core.internal

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.KeepAliveConfig
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.protocol.DefaultP2pProtocol
import dev.p2pkit.core.protocol.ProtocolEvent
import dev.p2pkit.core.testfixtures.FakeConnectionPair
import dev.p2pkit.core.transport.RawConnection
import kotlin.concurrent.Volatile
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Pins the AUDIT-2026-06 close-promptness contract: `session.close()` must
 * return within a bounded time even when the peer has stopped draining and
 * the best-effort CLOSE frame write is wedged in the transport. The old
 * implementation wrapped the CLOSE send in `withTimeoutOrNull`, which cannot
 * interrupt a blocking (cancellation-ignoring) write — close() parked
 * forever. The fixed implementation bounds only the WAIT for the send job and
 * lets `transitionToTerminal`'s `connection.close()` unblock the wedged
 * writer.
 */
class CloseSemanticsTest {

    @Test
    fun closeAttemptsFrameBeforeParentDispatcherSchedulesChildren() = runBlocking {
        val dispatcher = QueuedDispatcher()
        val connection = RecordingCloseFrameConnection()
        val supervisor = SupervisorJob()
        val session = P2pSessionImpl(
            id = "close-dispatch-admission",
            peer = Peer(
                id = PeerId("test-close-dispatch-admission"),
                name = "Test",
                platform = Platform.JVM_DESKTOP,
                supportedTransports = setOf(TransportKind.LAN)
            ),
            initialConnection = connection,
            initialEvents = Channel(Channel.UNLIMITED),
            protocol = DefaultP2pProtocol(clock = { systemTimeMillis() }),
            parentScope = CoroutineScope(dispatcher + supervisor),
            keepAlive = KeepAliveConfig(60_000, 120_000),
            clock = { systemTimeMillis() },
            logger = P2pLogger.NoOp
        )

        // Safety release for the pre-fix behavior: its normally-started
        // CLOSE child remains queued until after the internal two-second
        // join window. The corrected undispatched child never needs this.
        val releaseQueuedWork = launch {
            delay(2_100)
            dispatcher.runQueued()
        }
        try {
            withTimeout(6_000) { session.close() }
            assertEquals(1, connection.writeAttempts)
            assertEquals(ConnectionState.Closed, session.state.value)
            assertEquals(ConnectionState.Closed, connection.state.value)
        } finally {
            releaseQueuedWork.cancel()
            dispatcher.runQueued()
            supervisor.cancel()
        }
    }

    @Test
    fun closeReturnsPromptlyAndClosesConnectionWhenCloseFrameWriteWedges() {
        runBlocking {
            val connection = WedgedWriteConnection()
            val protocol = DefaultP2pProtocol(clock = { systemTimeMillis() })
            val supervisor = SupervisorJob()
            val scope = CoroutineScope(Dispatchers.Default + supervisor)

            // Hand-fed events channel; nothing arrives, so the only writer in
            // the test window is close()'s CLOSE frame.
            val events = Channel<ProtocolEvent>(Channel.UNLIMITED)

            val session = P2pSessionImpl(
                id = "close-wedged-write",
                peer = Peer(
                    id = PeerId("test-close-wedged"),
                    name = "Test",
                    platform = Platform.JVM_DESKTOP,
                    supportedTransports = setOf(TransportKind.LAN)
                ),
                initialConnection = connection,
                initialEvents = events,
                protocol = protocol,
                parentScope = scope,
                // Long intervals: no spontaneous keep-alive PING competes for
                // the send mutex during the test window.
                keepAlive = KeepAliveConfig(pingIntervalMillis = 60_000, timeoutMillis = 120_000),
                clock = { systemTimeMillis() },
                logger = P2pLogger.NoOp
            )
            session.start()

            try {
                // close() must complete even though the CLOSE frame write
                // parks forever: the bounded wait (CLOSE_FRAME_TIMEOUT_MS,
                // 2 s) gives up and teardown closes the raw connection, which
                // is the one lever that unblocks the wedged writer. 10 s is
                // the generous outer bound — pre-fix, close() never returned
                // and this test hung here.
                withTimeout(10_000) { session.close() }

                // The invariant, not just "it returned": close() completed
                // AND the session/connection are terminal.
                assertEquals(
                    ConnectionState.Closed, session.state.value,
                    "session must end terminal Closed after close()"
                )
                assertEquals(
                    ConnectionState.Closed, connection.state.value,
                    "teardown must close the raw connection (that is what unblocks the wedged write)"
                )
                assertTrue(
                    connection.writeAttempts >= 1,
                    "the best-effort CLOSE frame send must have been attempted (and wedged)"
                )

                // close() stays idempotent after the wedged first call.
                withTimeout(2_000) { session.close() }
                assertEquals(ConnectionState.Closed, session.state.value)
            } finally {
                supervisor.cancel()
            }
        }
    }

    @Test
    fun rawTerminalStateClassifiesLossWhenEventPipelineStaysOpen() {
        // AUDIT-2026-07 (SES-1) / P1-01 regression leg: observeRawState fires
        // on remote close. The events channel is hand-fed and NEVER completes
        // — modeling the send-side-only failure shape where the raw state
        // flips terminal while the read side lags (the case the raw-state
        // observer exists for). After the bounded classification-deferral
        // window, the observer alone must classify the loss: no reconnect
        // handler is wired, so the session must reach terminal Failed via
        // transitionToTerminal — it must NOT stay Connected and must NOT
        // latch the clean-Closed outcome (no CLOSE frame was received).
        runBlocking {
            val pair = FakeConnectionPair()
            val protocol = DefaultP2pProtocol(clock = { systemTimeMillis() })
            val supervisor = SupervisorJob()
            val scope = CoroutineScope(Dispatchers.Default + supervisor)
            val events = Channel<ProtocolEvent>(Channel.UNLIMITED)

            val session = P2pSessionImpl(
                id = "raw-terminal-classification",
                peer = Peer(
                    id = PeerId("test-raw-terminal"),
                    name = "Test",
                    platform = Platform.JVM_DESKTOP,
                    supportedTransports = setOf(TransportKind.LAN)
                ),
                initialConnection = pair.a,
                initialEvents = events,
                protocol = protocol,
                parentScope = scope,
                // Long intervals: the keep-alive loop must not be the one to
                // classify the loss inside the test window.
                keepAlive = KeepAliveConfig(pingIntervalMillis = 60_000, timeoutMillis = 120_000),
                clock = { systemTimeMillis() },
                logger = P2pLogger.NoOp
            )
            session.start()

            try {
                assertEquals(ConnectionState.Connected, session.state.value)

                // Flip this side's raw state to Closed (production signature:
                // reads end, writes fail) while the protocol-event pipeline
                // stays open — only observeRawState can see this.
                pair.hangUp(pair.a)

                val terminal = withTimeout(5_000) {
                    session.state.first {
                        it == ConnectionState.Failed || it == ConnectionState.Closed
                    }
                }
                assertEquals(
                    ConnectionState.Failed, terminal,
                    "the raw-state observer must classify a terminal raw connection as a " +
                        "connection loss (Failed without a handler) — not a clean close"
                )
            } finally {
                supervisor.cancel()
            }
        }
    }

    @Test
    fun closeReportsAndReturnsWhenRawConnectionCloseIgnoresCancellation() = runBlocking {
        val connection = WedgedCloseConnection()
        val supervisor = SupervisorJob()
        val session = P2pSessionImpl(
            id = "raw-close-wedged",
            peer = Peer(
                id = PeerId("test-raw-close-wedged"),
                name = "Test",
                platform = Platform.JVM_DESKTOP,
                supportedTransports = setOf(TransportKind.LAN)
            ),
            initialConnection = connection,
            initialEvents = Channel(Channel.UNLIMITED),
            protocol = DefaultP2pProtocol(clock = { systemTimeMillis() }),
            parentScope = CoroutineScope(Dispatchers.Default + supervisor),
            keepAlive = KeepAliveConfig(60_000, 120_000),
            clock = { systemTimeMillis() },
            logger = P2pLogger.NoOp
        )
        session.start()
        try {
            val failure = assertFailsWith<P2pError.ConnectionFailed> {
                withTimeout(10_000) { session.close() }
            }
            assertEquals(ConnectionState.Closed, session.state.value)
            val aggregate = assertIs<CleanupAggregateException>(failure.cause)
            assertTrue(aggregate.issues.any { it.resource.contains("raw connection") })
        } finally {
            connection.releaseClose()
            supervisor.cancel()
        }
    }

    @Test
    fun localCloseIntentWinsConcurrentRawTerminalClassification() = runBlocking {
        val connection = RawClosesDuringWriteConnection()
        val supervisor = SupervisorJob()
        val session = P2pSessionImpl(
            id = "local-close-raw-terminal-race",
            peer = Peer(
                id = PeerId("test-local-close-race"),
                name = "Test",
                platform = Platform.JVM_DESKTOP,
                supportedTransports = setOf(TransportKind.LAN)
            ),
            initialConnection = connection,
            initialEvents = Channel(Channel.UNLIMITED),
            protocol = DefaultP2pProtocol(clock = { systemTimeMillis() }),
            parentScope = CoroutineScope(Dispatchers.Default + supervisor),
            keepAlive = KeepAliveConfig(60_000, 120_000),
            clock = { systemTimeMillis() },
            logger = P2pLogger.NoOp
        )
        session.start()
        try {
            withTimeout(10_000) { session.close() }
            assertEquals(
                ConnectionState.Closed,
                session.state.value,
                "a raw terminal callback caused by local CLOSE must not win as Failed"
            )
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun cancelledCloseOwnerStillFinishesAndConcurrentCallerJoinsIt() = runBlocking {
        val connection = GatedCloseFrameConnection()
        val supervisor = SupervisorJob()
        val session = P2pSessionImpl(
            id = "cancelled-local-close-owner",
            peer = Peer(
                id = PeerId("test-cancelled-local-close"),
                name = "Test",
                platform = Platform.JVM_DESKTOP,
                supportedTransports = setOf(TransportKind.LAN)
            ),
            initialConnection = connection,
            initialEvents = Channel(Channel.UNLIMITED),
            protocol = DefaultP2pProtocol(clock = { systemTimeMillis() }),
            parentScope = CoroutineScope(Dispatchers.Default + supervisor),
            keepAlive = KeepAliveConfig(60_000, 120_000),
            clock = { systemTimeMillis() },
            logger = P2pLogger.NoOp
        )
        session.start()
        try {
            val owner = launch { session.close() }
            connection.writeEntered.await()
            assertEquals(ConnectionState.Closing, session.state.value)

            val follower = async { session.close() }
            yield()
            assertTrue(!follower.isCompleted, "a concurrent close must join the owner")

            owner.cancel()
            connection.releaseWrite.complete(Unit)
            withTimeout(5_000) {
                owner.join()
                follower.await()
            }

            assertTrue(owner.isCancelled, "the initiating caller's cancellation must propagate")
            assertEquals(ConnectionState.Closed, session.state.value)
            assertEquals(1, connection.closeCalls, "one local close transaction owns raw cleanup")
        } finally {
            connection.releaseWrite.complete(Unit)
            supervisor.cancel()
        }
    }

    @Test
    fun observeRawStateWaitsForCompletedReaderEventsBeforeFailing() = runBlocking {
        // #634 regression: when the reader has already enqueued ProtocolEvent.Close and
        // completed, a busy dispatcher delaying routeEvents past the 250ms raw-terminal
        // grace window must NOT allow observeRawState to fail the session.
        val connection = MutableStateRawConnection()
        val events = Channel<ProtocolEvent>(Channel.UNLIMITED)
        val completedReader = Job().apply { complete() }
        val dispatcher = QueuedDispatcher()
        val supervisor = SupervisorJob()
        val session = P2pSessionImpl(
            id = "delayed-route-events-with-buffered-close",
            peer = Peer(
                id = PeerId("test-delayed-route-close"),
                name = "Test",
                platform = Platform.JVM_DESKTOP,
                supportedTransports = setOf(TransportKind.LAN)
            ),
            initialConnection = connection,
            initialEvents = events,
            initialReaderJob = completedReader,
            protocol = DefaultP2pProtocol(clock = { systemTimeMillis() }),
            parentScope = CoroutineScope(Dispatchers.Default + supervisor),
            keepAlive = KeepAliveConfig(60_000, 120_000),
            clock = { systemTimeMillis() },
            logger = P2pLogger.NoOp
        )

        // Pre-fill Close and close the channel BEFORE starting so the reader is done,
        // while a slow first PING write delays routeEvents past 250ms.
        val pongGate = CompletableDeferred<Unit>()
        connection.onWrite = { pongGate.await() }
        events.trySend(ProtocolEvent.Ping)
        events.trySend(ProtocolEvent.Close)
        events.close()

        session.start()
        try {
            connection.setState(ConnectionState.Closed)
            // Hold routeEvents inside PING->PONG for 400ms (> 250ms RAW_TERMINAL_CLASSIFICATION_GRACE_MS).
            delay(400)
            assertEquals(
                ConnectionState.Connected,
                session.state.value,
                "observeRawState must defer while completed reader's buffered Close is draining"
            )
            pongGate.complete(Unit)
            val terminal = withTimeout(5_000) {
                session.state.first { it == ConnectionState.Closed || it == ConnectionState.Failed }
            }
            assertEquals(ConnectionState.Closed, terminal)
        } finally {
            pongGate.complete(Unit)
            dispatcher.runQueued()
            supervisor.cancel()
        }
    }

    @Test
    fun failedPongReplyStillHonorsQueuedCloseWithoutReconnectHandler() = runBlocking {
        // #643 regression: if a peer sends PING followed by CLOSE and closes its socket,
        // failing to write PONG must still drain the queued Close and reach Closed.
        val connection = MutableStateRawConnection().apply {
            onWrite = { throw IllegalStateException("broken pipe during PONG") }
        }
        val events = Channel<ProtocolEvent>(Channel.UNLIMITED)
        val completedReader = Job().apply { complete() }
        val supervisor = SupervisorJob()
        val session = P2pSessionImpl(
            id = "failed-pong-with-queued-close",
            peer = Peer(
                id = PeerId("test-failed-pong-close"),
                name = "Test",
                platform = Platform.JVM_DESKTOP,
                supportedTransports = setOf(TransportKind.LAN)
            ),
            initialConnection = connection,
            initialEvents = events,
            initialReaderJob = completedReader,
            protocol = DefaultP2pProtocol(clock = { systemTimeMillis() }),
            parentScope = CoroutineScope(Dispatchers.Default + supervisor),
            keepAlive = KeepAliveConfig(60_000, 120_000),
            clock = { systemTimeMillis() },
            logger = P2pLogger.NoOp
        )
        events.trySend(ProtocolEvent.Ping)
        events.trySend(ProtocolEvent.Close)
        events.close()
        session.start()
        try {
            val terminal = withTimeout(5_000) {
                session.state.first { it == ConnectionState.Closed || it == ConnectionState.Failed }
            }
            assertEquals(
                ConnectionState.Closed,
                terminal,
                "queued CLOSE must win over failed PONG even when reconnectHandler is null"
            )
        } finally {
            supervisor.cancel()
        }
    }

    @Test
    fun remoteCloseFollowedImmediatelyByReadExceptionYieldsClosed() = runBlocking {
        // #634 pipeline regression: raw transport emits a valid CLOSE frame and immediately
        // throws a reset exception on the next read while flipping raw state to Failed.
        val protocol = DefaultP2pProtocol(clock = { systemTimeMillis() })
        val capture = CapturingRawConnection()
        protocol.sendClose(capture)
        val closeWireBytes = capture.written.single()

        val connection = CloseThenThrowRawConnection(closeWireBytes)
        val supervisor = SupervisorJob()
        val scope = CoroutineScope(Dispatchers.Default + supervisor)
        val events = Channel<ProtocolEvent>(capacity = 256, onUndeliveredElement = ProtocolEvent::release)
        val readerJob = scope.launch {
            try {
                protocol.events(connection).collect { events.send(it) }
                events.close()
            } catch (failure: Throwable) {
                events.close(failure)
            }
        }
        val session = P2pSessionImpl(
            id = "close-then-read-exception",
            peer = Peer(
                id = PeerId("test-close-then-reset"),
                name = "Test",
                platform = Platform.JVM_DESKTOP,
                supportedTransports = setOf(TransportKind.LAN)
            ),
            initialConnection = connection,
            initialEvents = events,
            initialReaderJob = readerJob,
            protocol = protocol,
            parentScope = scope,
            keepAlive = KeepAliveConfig(60_000, 120_000),
            clock = { systemTimeMillis() },
            logger = P2pLogger.NoOp
        )
        session.start()
        try {
            val terminal = withTimeout(5_000) {
                session.state.first { it == ConnectionState.Closed || it == ConnectionState.Failed }
            }
            assertEquals(
                ConnectionState.Closed,
                terminal,
                "CLOSE received before immediate reset exception must classify as Closed"
            )
        } finally {
            supervisor.cancel()
        }
    }
}

private class MutableStateRawConnection : RawConnection {
    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()
    var onWrite: suspend (ByteArray) -> Unit = {}

    fun setState(newState: ConnectionState) {
        _state.value = newState
    }

    override suspend fun write(bytes: ByteArray) {
        onWrite(bytes)
    }

    override fun read(): Flow<ByteArray> = emptyFlow()

    override suspend fun close() {
        _state.value = ConnectionState.Closed
    }
}

private class CapturingRawConnection : RawConnection {
    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()
    val written: MutableList<ByteArray> = mutableListOf()

    override suspend fun write(bytes: ByteArray) {
        written += bytes.copyOf()
    }

    override fun read(): Flow<ByteArray> = emptyFlow()

    override suspend fun close() {
        _state.value = ConnectionState.Closed
    }
}

private class CloseThenThrowRawConnection(
    private val closeFrameBytes: ByteArray
) : RawConnection {
    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()

    override suspend fun write(bytes: ByteArray) = Unit

    override fun read(): Flow<ByteArray> = flow {
        emit(closeFrameBytes)
        _state.value = ConnectionState.Failed
        throw IllegalStateException("An existing connection was forcibly closed by the remote host")
    }

    override suspend fun close() {
        _state.value = ConnectionState.Closed
    }
}

/** Queues child dispatches until the test explicitly admits them. */
private class QueuedDispatcher : CoroutineDispatcher() {
    private val queued: MutableList<Runnable> = mutableListOf()

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        queued += block
    }

    fun runQueued() {
        while (queued.isNotEmpty()) {
            queued.removeAt(0).run()
        }
    }
}

private class RecordingCloseFrameConnection : RawConnection {
    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()

    var writeAttempts: Int = 0
        private set

    override suspend fun write(bytes: ByteArray) {
        writeAttempts += 1
    }

    override fun read(): Flow<ByteArray> = emptyFlow()

    override suspend fun close() {
        _state.value = ConnectionState.Closed
    }
}

/**
 * [RawConnection] whose [write] parks forever — NON-cancellably — until
 * [close] releases it. Models blocking socket I/O against a wedged peer: a
 * `java.net.Socket` write parked in a full TCP send window ignores both
 * thread interruption and coroutine cancellation, and the only lever that
 * unblocks it is closing the socket, which makes the write throw.
 */
private class WedgedWriteConnection : RawConnection {

    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()

    private val closedGate = CompletableDeferred<Unit>()

    /** How many writes reached the wedge. Single writer (sendMutex) in this test. */
    @Volatile
    var writeAttempts: Int = 0
        private set

    override suspend fun write(bytes: ByteArray) {
        writeAttempts++
        // NonCancellable so a caller-side withTimeout / cancel cannot unblock
        // it — exactly like the real blocking write. Only close() releases it.
        withContext(NonCancellable) { closedGate.await() }
        throw IllegalStateException("connection closed while write was wedged")
    }

    override fun read(): Flow<ByteArray> = emptyFlow()

    override suspend fun close() {
        _state.value = ConnectionState.Closed
        closedGate.complete(Unit)
    }
}

private class WedgedCloseConnection : RawConnection {
    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()
    private val closeGate = CompletableDeferred<Unit>()

    override suspend fun write(bytes: ByteArray) = Unit
    override fun read(): Flow<ByteArray> = emptyFlow()

    override suspend fun close() {
        withContext(NonCancellable) { closeGate.await() }
        _state.value = ConnectionState.Closed
    }

    fun releaseClose() {
        closeGate.complete(Unit)
    }
}

/** Raw state terminates during the CLOSE write, then the write wedges. */
private class RawClosesDuringWriteConnection : RawConnection {
    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()
    private val closeGate = CompletableDeferred<Unit>()

    override suspend fun write(bytes: ByteArray) {
        _state.value = ConnectionState.Closed
        withContext(NonCancellable) { closeGate.await() }
        throw IllegalStateException("raw connection closed during CLOSE frame")
    }

    override fun read(): Flow<ByteArray> = emptyFlow()

    override suspend fun close() {
        _state.value = ConnectionState.Closed
        closeGate.complete(Unit)
    }
}

/** Cancellable CLOSE write gate used to prove close-owner handoff semantics. */
private class GatedCloseFrameConnection : RawConnection {
    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()
    val writeEntered = CompletableDeferred<Unit>()
    val releaseWrite = CompletableDeferred<Unit>()

    @Volatile
    var closeCalls: Int = 0
        private set

    override suspend fun write(bytes: ByteArray) {
        writeEntered.complete(Unit)
        releaseWrite.await()
    }

    override fun read(): Flow<ByteArray> = emptyFlow()

    override suspend fun close() {
        closeCalls++
        _state.value = ConnectionState.Closed
        releaseWrite.complete(Unit)
    }
}
