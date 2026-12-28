package dev.p2pkit.transport.lan

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

internal fun interface SocketPathWatch {
    fun close()

    /**
     * O(1) lock-free check against this watchdog registration. Defaults to `true` for
     * lightweight test doubles that supply an explicit `pathAllowed` predicate.
     */
    fun isAllowed(): Boolean = true
}

/**
 * One background topology monitor per transport, not per connection. Each 250 ms cohort pass reads
 * ONE fresh OS snapshot and verifies every registered socket predicate in memory, updating each
 * member's atomic liveness state so hot-path socket I/O checks run in O(1) without per-frame OS
 * interface enumeration while still failing closed if the path becomes invalid or the watchdog stalls.
 *
 * Removal fences callbacks under [gate]; a closed registration cannot affect a replacement socket.
 * The last removal cancels the job. A new epoch cannot start until the old snapshot worker exits,
 * including rapid close/reopen churn. There are no descriptors, threads or payload queues here.
 */
internal class SocketPathWatchdog<S>(
    private val scope: CoroutineScope,
    private val nanoTime: () -> Long = System::nanoTime,
    private val maxStalenessNanos: Long = DEFAULT_MAX_STALENESS_NANOS,
    private val onSlowSnapshot: ((elapsedMillis: Long) -> Unit)? = null,
    private val readSnapshot: () -> S,
) {
    private val gate = Any()
    private val members = linkedSetOf<Member>()
    private var job: Job? = null
    private var failure: Throwable? = null
    @Volatile private var watchdogFailed: Boolean = false
    private val lastSlowLogNanos = AtomicLong(Long.MIN_VALUE)

    fun register(allowed: (S) -> Boolean, rejected: () -> Unit): SocketPathWatch = synchronized(gate) {
        failure?.let { throw IOException("Socket path watchdog failed", it) }
        check(scope.isActive) { "Socket path watchdog scope is retired" }
        Member(allowed, rejected, nanoTime()).also { members += it; startIfNeeded() }
    }

    private inner class Member(
        val allowed: (S) -> Boolean,
        val rejected: () -> Unit,
        admittedAtNanos: Long,
    ) : SocketPathWatch {
        val valid = AtomicBoolean(true)
        @Volatile var lastVerifiedNanos: Long = admittedAtNanos

        override fun isAllowed(): Boolean {
            if (!valid.get() || watchdogFailed) return false
            return (nanoTime() - lastVerifiedNanos) <= maxStalenessNanos
        }

        override fun close() {
            valid.set(false)
            synchronized(gate) {
                members -= this
                if (members.isEmpty()) job?.cancel()
            }
        }
    }

    /** Called under gate. Publish ownership before even an Unconfined/test scope can execute. */
    private fun startIfNeeded() {
        if (job != null || members.isEmpty() || failure != null) return
        val worker = scope.launch(start = CoroutineStart.LAZY) {
            try {
                while (isActive) {
                    delay(250)
                    val batch = synchronized(gate) { members.toList() }
                    if (batch.isEmpty()) break
                    val startNanos = nanoTime()
                    val snapshot = readSnapshot()
                    val endNanos = nanoTime()
                    val elapsedMillis = (endNanos - startNanos) / NANOS_PER_MILLISECOND
                    if (onSlowSnapshot != null && elapsedMillis >= SLOW_SNAPSHOT_THRESHOLD_MILLIS) {
                        val previous = lastSlowLogNanos.get()
                        if (previous == Long.MIN_VALUE || (endNanos - previous) >= SLOW_LOG_THROTTLE_NANOS) {
                            if (lastSlowLogNanos.compareAndSet(previous, endNanos)) {
                                runCatching { onSlowSnapshot.invoke(elapsedMillis) }
                            }
                        }
                    }
                    batch.forEach { member ->
                        synchronized(gate) {
                            if (member in members) {
                                val allowed = try { member.allowed(snapshot) } catch (_: Exception) { false }
                                if (allowed) {
                                    // Stamp snapshot start time so a wedged OS scan older than
                                    // maxStalenessNanos cannot re-authorize stale topology state.
                                    member.lastVerifiedNanos = startNanos
                                } else {
                                    member.valid.set(false)
                                    members -= member
                                    member.rejected()
                                }
                            }
                        }
                    }
                    if (synchronized(gate) { members.isEmpty() }) break
                }
            } catch (cancelled: CancellationException) {
                if (isActive) synchronized(gate) { fail(cancelled) } else throw cancelled
            } catch (error: Throwable) {
                synchronized(gate) { fail(error) }
                if (error !is Exception) throw error
            }
        }
        job = worker
        worker.invokeOnCompletion {
            synchronized(gate) {
                if (job === worker) {
                    job = null
                    if (!scope.isActive && members.isNotEmpty()) fail(IOException("Socket path watchdog retired"))
                    else startIfNeeded()
                }
            }
        }
        worker.start()
    }

    private fun fail(error: Throwable) {
        watchdogFailed = true
        failure = error
        val remaining = members.toList()
        members.clear()
        remaining.forEach { member ->
            member.valid.set(false)
            try { member.rejected() } catch (cleanup: Throwable) { if (cleanup !== error) error.addSuppressed(cleanup) }
        }
    }

    internal companion object {
        private const val NANOS_PER_MILLISECOND: Long = 1_000_000L
        const val DEFAULT_MAX_STALENESS_NANOS: Long = 3_000L * NANOS_PER_MILLISECOND
        const val SLOW_SNAPSHOT_THRESHOLD_MILLIS: Long = 100L
        const val SLOW_LOG_THROTTLE_NANOS: Long = 5_000L * NANOS_PER_MILLISECOND
    }
}
