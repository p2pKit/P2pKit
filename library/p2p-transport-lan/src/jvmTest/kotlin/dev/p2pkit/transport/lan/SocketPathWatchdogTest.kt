package dev.p2pkit.transport.lan

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class)
class SocketPathWatchdogTest {
    @Test fun oneNewSnapshotPer250msCohortStillChecksEveryOriginalOwner() = runTest {
        var safe = true
        var reads = 0
        var predicates = 0
        var rejected = 0
        val monitor = SocketPathWatchdog(backgroundScope) { reads++; safe }
        val owners = List(512) { monitor.register({ predicates++; it }) { rejected++ } }
        runCurrent()
        advanceTimeBy(249); runCurrent()
        assertEquals(0, reads)
        advanceTimeBy(1); runCurrent()
        assertEquals(1, reads)
        assertEquals(512, predicates)
        assertEquals(0, rejected)
        safe = false
        advanceTimeBy(250); runCurrent()
        assertEquals(2, reads)
        assertEquals(1024, predicates)
        assertEquals(512, rejected)
        owners.forEach { it.close() }
        advanceTimeBy(1_000); runCurrent()
        assertEquals(2, reads, "No OS polling remains without socket owners")
    }

    @Test fun closedAndNewOwnersCannotConsumeAnInFlightCohortSnapshot() = runTest {
        lateinit var old: SocketPathWatch
        lateinit var replacement: SocketPathWatch
        lateinit var monitor: SocketPathWatchdog<Boolean>
        var reads = 0
        var oldRejected = 0
        var newRejected = 0
        monitor = SocketPathWatchdog(backgroundScope) {
            reads++
            if (reads == 1) {
                old.close()
                replacement = monitor.register({ it }) { newRejected++ }
            }
            false
        }
        old = monitor.register({ it }) { oldRejected++ }
        runCurrent(); advanceTimeBy(250); runCurrent()
        assertEquals(1, reads)
        assertEquals(0, oldRejected)
        assertEquals(0, newRejected)
        advanceTimeBy(250); runCurrent()
        assertEquals(2, reads)
        assertEquals(0, oldRejected)
        assertEquals(1, newRejected)
        replacement.close()
    }

    @Test fun snapshotFailureClosesEveryOwnerAndIsRetainedInsteadOfSilentlyRestarting() = runTest {
        val original = IOException("synthetic snapshot failure")
        val monitor = SocketPathWatchdog<Boolean>(backgroundScope) { throw original }
        var rejected = 0
        repeat(256) { monitor.register({ true }) { rejected++ } }
        runCurrent(); advanceTimeBy(250); runCurrent()
        assertEquals(256, rejected)
        assertSame(original, assertFailsWith<IOException> { monitor.register({ true }) {} }.cause)
        advanceTimeBy(1_000); runCurrent()
        assertEquals(256, rejected)
    }

    @Test fun predicateFailureRetiresOnlyThatOwnerAndExplicitCloseFencesFutureCallbacks() = runTest {
        var reads = 0
        var rejected = 0
        val monitor = SocketPathWatchdog(backgroundScope) { reads++; true }
        monitor.register({ throw IOException("synthetic per-socket failure") }) { rejected++ }
        val healthy = monitor.register({ it }) { error("Healthy original owner was rejected") }
        runCurrent(); advanceTimeBy(250); runCurrent()
        assertEquals(1, rejected)
        healthy.close()
        advanceTimeBy(1_000); runCurrent()
        assertEquals(1, reads)
        val next = monitor.register({ it }) { error("Replacement consumed retired state") }
        runCurrent(); advanceTimeBy(250); runCurrent()
        assertEquals(2, reads)
        next.close()
    }

    @Test fun externalScopeRetirementClosesOutstandingOwnersAndCannotLeaveAnUnmonitoredSocket() = runTest {
        val parent = SupervisorJob(backgroundScope.coroutineContext[Job])
        val monitor = SocketPathWatchdog(CoroutineScope(backgroundScope.coroutineContext + parent)) { true }
        var rejected = 0
        monitor.register({ it }) { rejected++ }
        runCurrent()
        parent.cancelAndJoin()
        assertEquals(1, rejected)
        assertFalse(parent.isActive)
        assertFailsWith<IOException> { monitor.register({ it }) {} }
    }

    @Test fun watchIsAllowedTracksFreshnessStalenessRejectionAndClose() = runTest {
        var nowNanos = 0L
        var safe = true
        val monitor = SocketPathWatchdog(
            scope = backgroundScope,
            readSnapshot = { safe },
            nanoTime = { nowNanos },
            maxStalenessNanos = 3_000_000_000L,
        )
        var rejected = 0
        val watch = monitor.register({ it }) { rejected++ }
        assertTrue(watch.isAllowed())

        // Within staleness bound: remains allowed without per-frame OS calls.
        nowNanos = 2_999_000_000L
        assertTrue(watch.isAllowed())

        // Past staleness bound with no completed refresh: fails closed.
        nowNanos = 3_001_000_000L
        assertFalse(watch.isAllowed())

        // Healthy watchdog pass refreshes lastVerifiedNanos and restores allowance.
        advanceTimeBy(250); runCurrent()
        assertEquals(0, rejected)
        assertTrue(watch.isAllowed())

        // Topology rejection immediately flips isAllowed() to false.
        safe = false
        advanceTimeBy(250); runCurrent()
        assertEquals(1, rejected)
        assertFalse(watch.isAllowed())

        // Explicit close on a healthy watch also flips isAllowed() to false.
        safe = true
        val second = monitor.register({ it }) { error("Closed watch must not reject") }
        assertTrue(second.isAllowed())
        second.close()
        assertFalse(second.isAllowed())
    }

    @Test fun slowSnapshotCallbackFiresAt100msAndThrottlesFor5Seconds() = runTest {
        var nowNanos = 1_000_000_000L
        val slowEvents = mutableListOf<Long>()
        val monitor = SocketPathWatchdog(
            scope = backgroundScope,
            readSnapshot = {
                nowNanos += 150_000_000L // Simulate 150 ms OS enumeration.
                true
            },
            nanoTime = { nowNanos },
            onSlowSnapshot = { slowEvents += it },
        )
        val watch = monitor.register({ it }) {}
        advanceTimeBy(250); runCurrent()
        assertEquals(listOf(150L), slowEvents)

        // Second slow snapshot 1s later is throttled.
        nowNanos += 1_000_000_000L
        advanceTimeBy(250); runCurrent()
        assertEquals(listOf(150L), slowEvents)

        // After >= 5s, slow snapshot logs again.
        nowNanos += 5_000_000_000L
        advanceTimeBy(250); runCurrent()
        assertEquals(listOf(150L, 150L), slowEvents)
        watch.close()
    }
}
