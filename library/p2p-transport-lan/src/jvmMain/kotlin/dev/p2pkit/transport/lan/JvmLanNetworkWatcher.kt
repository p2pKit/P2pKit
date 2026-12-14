package dev.p2pkit.transport.lan

import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.coroutines.CoroutineContext

/**
 * Restart-safe polling owner for the JVM LAN bind target.
 *
 * A generation is published before its first topology read and retired before
 * its job is cancelled. Every observation and rebind request is admitted under
 * the same gate. Consequently a delayed iteration from an old stop/start
 * lifetime cannot overwrite the new observation or enqueue work against the
 * new JmDNS handle.
 */
internal class JvmLanNetworkWatcher(
    private val scope: CoroutineScope,
    private val pollIntervalMillis: Long,
    private val snapshotContext: CoroutineContext,
    private val currentTarget: () -> JvmLanBindTarget?,
    private val targetChanged: (
        previous: JvmLanBindTarget?,
        current: JvmLanBindTarget?,
        admit: () -> Boolean
    ) -> Unit
) {
    private class Generation {
        @Volatile
        var active: Boolean = true
    }

    private val gate = Any()
    private var generation: Generation? = null
    private var watcherJob: Job? = null

    @Volatile
    private var observed: JvmLanBindTarget? = null

    fun observedTarget(): JvmLanBindTarget? = observed

    fun isActive(): Boolean = synchronized(gate) {
        generation?.active == true && watcherJob?.isActive == true
    }

    /**
     * Start one polling lifetime. The initial topology read is scheduled on
     * [snapshotContext] after ownership is published, so this non-suspending
     * method never performs NIC enumeration while its caller owns a lifecycle
     * lock. Until that read settles, [boundTarget] is the observation.
     */
    fun start(boundTarget: JvmLanBindTarget?) {
        synchronized(gate) {
            if (generation?.active == true && watcherJob?.isActive == true) return
        }

        val owner = Generation()
        synchronized(gate) {
            // The coordinator serializes starts, but keep this fail-closed if
            // a platform caller ever violates that assumption.
            if (generation?.active == true && watcherJob?.isActive == true) return
            generation = owner
            observed = null
        }

        val job = scope.launch(start = CoroutineStart.LAZY) {
            while (currentCoroutineContext().isActive) {
                val next = try {
                    withContext(snapshotContext) { currentTarget() }
                } catch (cancelled: CancellationException) {
                    retireGeneration(owner)
                    throw cancelled
                } catch (error: IOException) {
                    // Transient interface-enumeration / socket error during network switch:
                    // keep watcher alive and retry on the next poll interval.
                    JvmLanDiag.log("watcher", "transient topology read error (${error.message}); retrying")
                    delay(pollIntervalMillis)
                    continue
                } catch (error: Throwable) {
                    retireGeneration(owner)
                    if (error !is Exception) throw error
                    return@launch
                }
                val shouldContinue = synchronized(gate) {
                    if (generation !== owner || !owner.active) {
                        false
                    } else {
                        val previous = observed
                        if (next != previous) {
                            observed = next
                            targetChanged(previous, next) { owner.active }
                        }
                        true
                    }
                }
                if (!shouldContinue) return@launch
                delay(pollIntervalMillis)
            }
        }

        val installed = synchronized(gate) {
            if (generation !== owner || !owner.active) {
                false
            } else {
                observed = boundTarget
                watcherJob = job
                true
            }
        }
        if (installed) job.start() else job.cancel()
    }

    /** Retire publication rights before cancelling the polling coroutine. */
    fun stop() {
        val retiredJob = synchronized(gate) {
            generation?.active = false
            generation = null
            observed = null
            watcherJob.also { watcherJob = null }
        }
        retiredJob?.cancel()
    }

    private fun retireGeneration(owner: Generation) {
        synchronized(gate) {
            if (generation === owner) {
                owner.active = false
                generation = null
                observed = null
                watcherJob = null
            }
        }
    }
}
