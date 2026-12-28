package dev.p2pkit.transport.lan

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.transport.OutboundRoute
import dev.p2pkit.core.transport.OutboundRouteConnection
import dev.p2pkit.core.transport.RawConnection
import java.io.IOException
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Shared JVM/Android `RawConnection` implementation over `java.net.Socket`.
 *
 * Connected production channels/native sockets suspend on a shared readiness backend. Short
 * nonblocking syscalls run on bounded workers, never on the readiness thread or UI dispatcher.
 * Blocking compatibility remains only for internal legacy Socket test seams.
 */
internal open class SocketRawConnection(
    private val socket: Socket,
    private val writeTimeoutMillis: Long,
    connectionScopeForTest: CoroutineScope?,
    private val setupDispatcher: CoroutineDispatcher,
    private val readDispatcher: CoroutineDispatcher,
    private val writeDispatcher: CoroutineDispatcher,
    private val pathAllowed: (() -> Boolean)?,
    override val outboundRoute: OutboundRoute?,
    watchPath: ((() -> Unit) -> SocketPathWatch)?,
    private val logConn: (String) -> Unit,
    private val logFrame: (direction: String, label: String, byteCount: Int) -> Unit,
    private val beforeSocketRead: (suspend () -> Unit)? = null,
    private val afterSocketClosed: (() -> Unit)? = null,
    private val nanoTime: () -> Long = System::nanoTime,
    private val logSlowPath: ((String) -> Unit)? = null,
) : OutboundRouteConnection {

    private val _state = MutableStateFlow(ConnectionState.Connected)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()

    private val writeLock = Mutex()
    private val watchdogLock = Any()
    private val writeState = AtomicInteger(WRITE_DONE)
    private var writeGeneration: Long = 0L
    private var writeDeadlineNanos: Long = 0L
    private var writeWatchdog: Job? = null
    // Production sockets use readiness. Injected legacy/fake Socket implementations retain their
    // blocking regression path; no readiness backend may wrap an unowned descriptor by reflection.
    private val asynchronous = (socket as? ReadinessSocket)?.asynchronousIo()
        ?: socket.channel?.let(NioSocketIo::open)
    private val closeFinished = CountDownLatch(1)
    @Volatile private var closeFailure: Throwable? = null
    @Volatile private var pathWatch: SocketPathWatch? = null
    private val lastSlowPathLogNanos = AtomicLong(Long.MIN_VALUE)

    /**
     * CAS gate so the socket fd is released exactly once no matter which path
     * gets there first (user [close], read-loop EOF/error, write watchdog).
     * Every `socket.close()` in this class MUST go through [closeSocketOnce].
     */
    private val socketClosed = AtomicBoolean(false)

    /**
     * Connection-owned scope for the write watchdog (AUDIT-2026-06).
     * Deliberately NOT a child of the write's own `withContext` scope — an
     * enclosing cancellation of the caller must not kill the watchdog while
     * the un-interruptible `out.write()` is still parked (the watchdog's
     * `socket.close()` is the only thing that can unblock it). And
     * deliberately on `Dispatchers.Default`, not the shared IO pool, so a
     * saturated IO pool cannot starve the very timeout that recovers it.
     * Cancelled in [close].
     */
    private val connScope = connectionScopeForTest ?: CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** Stable label for the diagnostic trail; remoteSocketAddress goes null after close. */
    private val label: String =
        runCatching { "${socket.localSocketAddress}<->${socket.remoteSocketAddress}" }.getOrNull()
            ?: "socket"

    init {
        logConn("opened $label")
        if (watchPath != null) {
            try {
                val watch = watchPath { closeSocketOnce(); _state.value = ConnectionState.Closed }
                pathWatch = watch
                if (socketClosed.get()) watch.close() // Close can race the constructor's registration handoff.
            } catch (failure: Throwable) {
                closeSocketOnce()
                closeFailure?.let { if (it !== failure) failure.addSuppressed(it) }
                throw failure
            }
        } else if (pathAllowed != null) connScope.launch {
            // Internal single-socket/test seam. Production restricted transports share a cohort monitor.
            while (currentCoroutineContext().isActive && !socketClosed.get()) {
                delay(250)
                try { withContext(setupDispatcher) { requireAllowedPath() } }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { break } // requireAllowedPath sealed the socket and published Closed.
            }
        }
    }

    /** The single place the fd is released; idempotent and safe from any thread. */
    private fun closeSocketOnce() {
        if (socketClosed.compareAndSet(false, true)) {
            try {
                try { pathWatch?.close() } catch (failure: Throwable) { retainCloseFailure(failure) }
                try { asynchronous?.close() } catch (failure: Throwable) { retainCloseFailure(failure) }
                try { socket.close() } catch (failure: Throwable) { retainCloseFailure(failure) }
            } finally {
                connScope.cancel()
                closeFinished.countDown()
            }
        }
    }

    private fun retainCloseFailure(failure: Throwable) {
        val original = closeFailure
        if (original == null) closeFailure = failure else if (original !== failure) original.addSuppressed(failure)
    }

    override suspend fun write(bytes: ByteArray) {
        writeLock.withLock {
            requireAllowedPath()
            // V0.6-WRITE-TIMEOUT (AUDIT-2026-06): java.net.Socket has no
            // write deadline and its OutputStream ignores thread
            // interruption, so a peer that stops draining wedges this write
            // forever. A lazy per-connection deadline monitor on [connScope]
            // closes the socket once [writeTimeoutMillis] passes without
            // spawning or cancelling a coroutine on every fast frame write.
            synchronized(watchdogLock) {
                writeGeneration += 1L
                writeDeadlineNanos = nanoTime() + writeTimeoutMillis * 1_000_000L
                writeState.set(WRITE_INFLIGHT)
                if (writeWatchdog == null) {
                    writeWatchdog = connScope.launch { monitorWriteDeadlines() }
                }
            }
            try {
                try {
                    withContext(if (asynchronous == null) writeDispatcher else SocketIoWorkers.write) {
                        logFrame("write", label, bytes.size)
                        val writeStartNanos = if (logSlowPath != null) nanoTime() else 0L
                        if (asynchronous != null) asynchronous.write(bytes) else {
                            val out = socket.getOutputStream()
                            out.write(bytes)
                            out.flush()
                        }
                        if (logSlowPath != null) {
                            val elapsedMillis = (nanoTime() - writeStartNanos) / NANOS_PER_MILLISECOND
                            if (elapsedMillis >= SLOW_PATH_THRESHOLD_MILLIS) {
                                maybeLogSlowPath("slow socket-write elapsed=${elapsedMillis}ms bytes=${bytes.size}")
                            }
                        }
                    }
                } catch (cancelled: CancellationException) {
                    // A cancelled partial stream write is not a completed frame. Retire its exact socket.
                    closeSocketOnce()
                    awaitSocketClosed()
                    _state.value = ConnectionState.Closed
                    throw cancelled
                } catch (e: IOException) {
                    if (!writeState.compareAndSet(WRITE_INFLIGHT, WRITE_DONE)) {
                        // The watchdog won: wait for socket.close() to finish before surfacing the timeout
                        // so callers observing the exception always see a closed socket/channel.
                        closeSocketOnce()
                        awaitSocketClosed()
                        _state.value = ConnectionState.Closed
                        throw IOException(
                            "socket write timed out after ${writeTimeoutMillis}ms (peer not reading)",
                            e
                        )
                    }
                    logConn("$label write error: ${e.message}")
                    closeSocketOnce()
                    awaitSocketClosed()
                    _state.value = ConnectionState.Closed
                    throw e
                }
                if (!writeState.compareAndSet(WRITE_INFLIGHT, WRITE_DONE)) {
                    // The write call returned, but the watchdog had already
                    // fired and closed the socket under us — the bytes may
                    // never reach the peer. This must surface as a failure.
                    closeSocketOnce()
                    awaitSocketClosed()
                    _state.value = ConnectionState.Closed
                    throw IOException(
                        "socket write timed out after ${writeTimeoutMillis}ms (peer not reading)"
                    )
                }
            } finally {
                synchronized(watchdogLock) {
                    writeDeadlineNanos = 0L
                    writeState.compareAndSet(WRITE_INFLIGHT, WRITE_DONE)
                }
            }
        }
    }

    private suspend fun monitorWriteDeadlines() {
        val selfJob = currentCoroutineContext()[Job]
        try {
            while (currentCoroutineContext().isActive && !socketClosed.get()) {
                var deadline = 0L
                var generation = 0L
                val hasWork = synchronized(watchdogLock) {
                    deadline = writeDeadlineNanos
                    generation = writeGeneration
                    if (deadline == 0L || writeState.get() != WRITE_INFLIGHT) {
                        if (writeWatchdog === selfJob) writeWatchdog = null
                        false
                    } else {
                        true
                    }
                }
                if (!hasWork) return
                val remainingMillis = ((deadline - nanoTime() + 999_999L) / 1_000_000L).coerceAtLeast(1L)
                delay(remainingMillis)
                val timedOut = synchronized(watchdogLock) {
                    writeDeadlineNanos != 0L &&
                        writeGeneration == generation &&
                        nanoTime() - deadline >= 0L &&
                        writeState.compareAndSet(WRITE_INFLIGHT, WRITE_TIMED_OUT)
                }
                if (timedOut) {
                    logConn(
                        "$label WRITE TIMEOUT after ${writeTimeoutMillis}ms (peer not draining) — closing socket"
                    )
                    closeSocketOnce()
                    _state.value = ConnectionState.Closed
                    return
                }
            }
        } finally {
            synchronized(watchdogLock) {
                if (writeWatchdog === selfJob) {
                    writeWatchdog = null
                }
            }
        }
    }

    @OptIn(DelicateCoroutinesApi::class)
    override fun read(): Flow<ByteArray> = flow {
        // AUDIT-2026-07 (CON-1): the terminal cleanup below is in a `finally`
        // so it runs on EVERY exit from this flow — including a
        // CancellationException when the collector is cancelled, which
        // previously left the blocking read and fd alive until a remote close
        // or GC. The CE itself still propagates (never swallowed); every
        // production reader-cancellation site tears the connection down
        // anyway, so releasing here is the correct semantic.
        try {
            val input = if (asynchronous == null) socket.getInputStream() else null
            val buffer = ByteArray(BUFFER_SIZE)
            while (currentCoroutineContext().isActive) {
                beforeSocketRead?.invoke()
                requireAllowedPath()
                val n = try {
                    if (asynchronous != null) withContext(SocketIoWorkers.read) { asynchronous.read(buffer) }
                    else suspendCancellableCoroutine<Int> { continuation ->
                        if (socketClosed.get()) {
                            continuation.resume(-1)
                            return@suspendCancellableCoroutine
                        }
                        val readJob = connScope.launch(
                            context = readDispatcher,
                            start = CoroutineStart.ATOMIC
                        ) {
                            try {
                                val read = checkNotNull(input).read(buffer)
                                if (continuation.isActive) {
                                    continuation.resume(read)
                                } else if (read > 0) {
                                    logConn("$label discarded ${read}B read after cancellation")
                                }
                            } catch (error: Throwable) {
                                if (continuation.isActive) {
                                    continuation.resumeWithException(error)
                                } else if (error is CancellationException || error !is Exception) {
                                    // Cancellation and fatal failures keep their original disposition.
                                    throw error
                                } else {
                                    // The cancelled collector already owns socket teardown. Attribute
                                    // ordinary late failures without escaping into a root launch handler.
                                    // Exception messages may contain private data; record only the type.
                                    val type = error::class.simpleName ?: "Exception"
                                    logConn("$label post-cancellation read failure: $type")
                                }
                            }
                        }
                        continuation.invokeOnCancellation {
                            // SocketInputStream.read() is not interruptible by
                            // coroutine cancellation. Closing the descriptor is
                            // the only portable way to unblock the IO worker.
                            closeSocketOnce()
                            _state.value = ConnectionState.Closed
                            readJob.cancel()
                        }
                    }
                } catch (e: IOException) {
                    // Socket closed locally or remotely; complete the flow normally.
                    logConn("$label read error (socket dropped): ${e.message}")
                    break
                }
                if (n < 0) {
                    logConn("$label EOF (remote half-closed)")
                    break
                }
                if (n > 0) {
                    requireAllowedPath()
                    logFrame("read", label, n)
                    emit(buffer.copyOfRange(0, n))
                }
            }
        } finally {
            // AUDIT-2026-06 fd-leak fix: a remote-initiated disconnect (EOF or
            // read error) must release our fd, not just flip the state. Before
            // this, the loop set Closed without closing the socket and close()
            // early-returned on Closed — leaking the fd until GC.
            closeSocketOnce()
            awaitSocketClosed()
            _state.value = ConnectionState.Closed
            logConn("$label read loop ended -> Closed")
        }
    }

    override suspend fun close() {
        // No early-return on _state == Closed: the read loop flips state to
        // Closed on a remote disconnect, and close() must still be able to
        // release local resources afterwards (AUDIT-2026-06 fd-leak fix).
        // Idempotency comes from the closeSocketOnce CAS instead.
        _state.value = ConnectionState.Closed
        logConn("$label close()")
        // AUDIT-2026-07 (CON-1): release inline with no suspension point so
        // close() cannot be preempted by an already-cancelled caller scope.
        closeSocketOnce()
        connScope.cancel()
        awaitSocketClosed()
        closeFailure?.let { throw it }
        afterSocketClosed?.invoke()
    }

    private fun awaitSocketClosed() {
        var interrupted = false
        while (true) {
            try { closeFinished.await(); break } catch (_: InterruptedException) { interrupted = true }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    private fun requireAllowedPath() {
        val watch = pathWatch
        val predicate = pathAllowed
        if (watch == null && predicate == null) return
        val startNanos = if (logSlowPath != null) nanoTime() else 0L
        val watchAllowed = watch == null || runCatching(watch::isAllowed).getOrDefault(false)
        val predicateAllowed = !watchAllowed || predicate == null || runCatching(predicate).getOrDefault(false)
        if (logSlowPath != null) {
            val elapsedMillis = (nanoTime() - startNanos) / NANOS_PER_MILLISECOND
            if (elapsedMillis >= SLOW_PATH_THRESHOLD_MILLIS) {
                maybeLogSlowPath("slow path-check elapsed=${elapsedMillis}ms")
            }
        }
        if (!watchAllowed || !predicateAllowed) {
            closeSocketOnce()
            _state.value = ConnectionState.Closed
            throw IOException("Organization LAN path is unavailable or prohibited")
        }
    }

    private fun maybeLogSlowPath(message: String) {
        val sink = logSlowPath ?: return
        val now = nanoTime()
        val previous = lastSlowPathLogNanos.get()
        if (previous == Long.MIN_VALUE || (now - previous) >= SLOW_LOG_THROTTLE_NANOS) {
            if (lastSlowPathLogNanos.compareAndSet(previous, now)) {
                runCatching { sink.invoke(message) }
            }
        }
    }

    private companion object {
        // Fits an entire coalesced 5-record 64 KiB FILE_DATA frame (~65.7 KiB) in one read syscall.
        const val BUFFER_SIZE = 72 * 1024
        const val NANOS_PER_MILLISECOND = 1_000_000L
        const val SLOW_PATH_THRESHOLD_MILLIS = 100L
        const val SLOW_LOG_THROTTLE_NANOS = 5_000L * NANOS_PER_MILLISECOND

        /** [write] outcome markers raced between the writer and its watchdog. */
        const val WRITE_INFLIGHT = 0
        const val WRITE_DONE = 1
        const val WRITE_TIMED_OUT = 2
    }
}
