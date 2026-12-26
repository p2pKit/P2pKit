package dev.p2pkit.core.internal

import dev.p2pkit.core.NetworkPathStatus
import dev.p2pkit.core.P2pLogger
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class IosNetworkPathObserverTest {

    @Test
    fun mapIosNetworkPathStatusCoversExhaustiveTruthTable() {
        val booleans = listOf(false, true)
        for (isSatisfied in booleans) {
            for (isUnsatisfied in booleans) {
                for (usesCellular in booleans) {
                    for (usesWifi in booleans) {
                        for (usesWired in booleans) {
                            for (usesOther in booleans) {
                                val actual = mapIosNetworkPathStatus(
                                    isSatisfied = isSatisfied,
                                    isUnsatisfied = isUnsatisfied,
                                    usesCellular = usesCellular,
                                    usesWifi = usesWifi,
                                    usesWired = usesWired,
                                    usesOther = usesOther,
                                )
                                val cellularOnly = usesCellular && !usesWifi && !usesWired && !usesOther
                                val expected = when {
                                    isSatisfied && cellularOnly -> NetworkPathStatus.Unsatisfied
                                    isSatisfied -> NetworkPathStatus.Satisfied
                                    isUnsatisfied -> NetworkPathStatus.Unsatisfied
                                    else -> NetworkPathStatus.Unknown
                                }
                                assertEquals(
                                    expected,
                                    actual,
                                    "sat=$isSatisfied unsat=$isUnsatisfied cell=$usesCellular " +
                                        "wifi=$usesWifi wired=$usesWired other=$usesOther",
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    @Test
    fun startProhibitsCellularBeforeStartingAndPublishesAllTransitions() = runBlocking<Unit> {
        val monitor = FakeMonitor(
            initialSnapshot = wifiSatisfied(),
        )
        var created = 0
        val observer = IosNetworkPathObserver(P2pLogger.NoOp) {
            created++
            monitor
        }

        assertEquals(NetworkPathStatus.Unknown, observer.status.value)
        observer.start()
        assertEquals(1, created)
        assertEquals(listOf("prohibitCellular", "start"), monitor.events)
        assertEquals(NetworkPathStatus.Satisfied, observer.status.value)

        // Idempotent start does not allocate or reconfigure a second monitor.
        observer.start()
        assertEquals(1, created)
        assertEquals(listOf("prohibitCellular", "start"), monitor.events)

        monitor.emit(cellularOnlySatisfied())
        assertEquals(NetworkPathStatus.Unsatisfied, observer.status.value)

        // Personal Hotspot / AWDL report nw_interface_type_other alongside cellular.
        monitor.emit(
            IosNetworkPathSnapshot(
                isSatisfied = true,
                isUnsatisfied = false,
                usesCellular = true,
                usesWifi = false,
                usesWired = false,
                usesOther = true,
            )
        )
        assertEquals(NetworkPathStatus.Satisfied, observer.status.value)

        monitor.emit(
            IosNetworkPathSnapshot(
                isSatisfied = true,
                isUnsatisfied = false,
                usesCellular = true,
                usesWifi = false,
                usesWired = true,
                usesOther = false,
            )
        )
        assertEquals(NetworkPathStatus.Satisfied, observer.status.value)

        monitor.emit(unsatisfiedPath())
        assertEquals(NetworkPathStatus.Unsatisfied, observer.status.value)

        // Apple satisfiable/invalid paths map to Unknown.
        monitor.emit(
            IosNetworkPathSnapshot(
                isSatisfied = false,
                isUnsatisfied = false,
                usesCellular = false,
                usesWifi = false,
                usesWired = false,
                usesOther = false,
            )
        )
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)

        observer.close()
        assertEquals(listOf("prohibitCellular", "start", "cancel"), monitor.events)
    }

    @Test
    fun closeDetachesGenerationBeforeCancelSoCallbacksDuringOrAfterCancelAreIgnored() = runBlocking<Unit> {
        var statusObservedDuringCancel: NetworkPathStatus? = null
        lateinit var observer: IosNetworkPathObserver
        val monitor = FakeMonitor(
            onCancel = { handler ->
                statusObservedDuringCancel = observer.status.value
                // A synchronous callback delivered while cancel() is running must be rejected.
                handler?.invoke(wifiSatisfied())
            },
        )
        observer = IosNetworkPathObserver(P2pLogger.NoOp) { monitor }

        observer.start()
        monitor.emit(wifiSatisfied())
        assertEquals(NetworkPathStatus.Satisfied, observer.status.value)

        observer.close()
        assertEquals(NetworkPathStatus.Unknown, statusObservedDuringCancel)
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)

        // A late callback from the cancelled monitor after close() returns must also be ignored.
        monitor.emit(wifiSatisfied())
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)

        // Repeated close is idempotent and does not cancel the native monitor twice.
        observer.close()
        assertEquals(1, monitor.cancelCount)
    }

    @Test
    fun restartCreatesNewGenerationAndIgnoresStaleCallbacksFromPriorMonitor() = runBlocking<Unit> {
        val first = FakeMonitor()
        val second = FakeMonitor()
        val monitors = ArrayDeque(listOf(first, second))
        val observer = IosNetworkPathObserver(P2pLogger.NoOp) { monitors.removeFirst() }

        observer.start()
        first.emit(wifiSatisfied())
        assertEquals(NetworkPathStatus.Satisfied, observer.status.value)

        observer.close()
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)
        assertEquals(1, first.cancelCount)

        observer.start()
        second.emit(unsatisfiedPath())
        assertEquals(NetworkPathStatus.Unsatisfied, observer.status.value)

        // Stale callbacks from the first monitor cannot overwrite the restarted generation.
        first.emit(wifiSatisfied())
        assertEquals(NetworkPathStatus.Unsatisfied, observer.status.value)

        second.emit(wifiSatisfied())
        assertEquals(NetworkPathStatus.Satisfied, observer.status.value)

        observer.close()
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)
        assertEquals(1, second.cancelCount)
    }

    @Test
    fun nullMonitorLogsWarningStaysUnknownAndAllowsLaterStart() = runBlocking<Unit> {
        val warnings = mutableListOf<String>()
        val logger = RecordingWarnLogger(warnings)
        var available: IosNetworkPathMonitor? = null
        val observer = IosNetworkPathObserver(logger) { available }

        observer.start()
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)
        assertTrue(warnings.any { "nw_path_monitor_create returned null" in it })
        observer.close()
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)

        val healthy = FakeMonitor(initialSnapshot = wifiSatisfied())
        available = healthy
        observer.start()
        assertEquals(NetworkPathStatus.Satisfied, observer.status.value)
        observer.close()
        assertEquals(1, healthy.cancelCount)
    }

    @Test
    fun startFailureDetachesGenerationCancelsMonitorAndAllowsCleanRetry() = runBlocking<Unit> {
        val failing = FakeMonitor(
            initialSnapshot = wifiSatisfied(),
            startFailure = IllegalStateException("simulated monitor start failure"),
        )
        val healthy = FakeMonitor(initialSnapshot = wifiSatisfied())
        val monitors = ArrayDeque(listOf(failing, healthy))
        val observer = IosNetworkPathObserver(P2pLogger.NoOp) { monitors.removeFirst() }

        assertFailsWith<IllegalStateException> { observer.start() }
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)
        assertEquals(1, failing.cancelCount)

        // Stale callback from the failed monitor cannot leak status after rollback.
        failing.emit(wifiSatisfied())
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)

        // Subsequent start succeeds on a fresh generation.
        observer.start()
        assertEquals(NetworkPathStatus.Satisfied, observer.status.value)
        observer.close()
        assertEquals(NetworkPathStatus.Unknown, observer.status.value)
        assertEquals(1, healthy.cancelCount)
    }

    @Test
    fun liveDarwinNetworkPathMonitorStartsAndClosesCleanly() = runBlocking<Unit> {
        val observer = IosNetworkPathObserver(P2pLogger.NoOp)
        try {
            assertEquals(NetworkPathStatus.Unknown, observer.status.value)
            observer.start()
            observer.start()
            withTimeoutOrNull(1_000) {
                observer.status.first { it != NetworkPathStatus.Unknown }
            }
            assertTrue(
                observer.status.value in setOf(
                    NetworkPathStatus.Unknown,
                    NetworkPathStatus.Satisfied,
                    NetworkPathStatus.Unsatisfied,
                )
            )
            observer.close()
            assertEquals(NetworkPathStatus.Unknown, observer.status.value)

            // Verify native monitor can restart and close cleanly without stale state.
            observer.start()
            observer.close()
            assertEquals(NetworkPathStatus.Unknown, observer.status.value)
        } finally {
            observer.close()
        }
    }

    private fun wifiSatisfied(): IosNetworkPathSnapshot = IosNetworkPathSnapshot(
        isSatisfied = true,
        isUnsatisfied = false,
        usesCellular = false,
        usesWifi = true,
        usesWired = false,
        usesOther = false,
    )

    private fun cellularOnlySatisfied(): IosNetworkPathSnapshot = IosNetworkPathSnapshot(
        isSatisfied = true,
        isUnsatisfied = false,
        usesCellular = true,
        usesWifi = false,
        usesWired = false,
        usesOther = false,
    )

    private fun unsatisfiedPath(): IosNetworkPathSnapshot = IosNetworkPathSnapshot(
        isSatisfied = false,
        isUnsatisfied = true,
        usesCellular = false,
        usesWifi = false,
        usesWired = false,
        usesOther = false,
    )

    private class FakeMonitor(
        private val initialSnapshot: IosNetworkPathSnapshot? = null,
        private val startFailure: Throwable? = null,
        private val onCancel: (((IosNetworkPathSnapshot) -> Unit)?) -> Unit = {},
    ) : IosNetworkPathMonitor {
        val events: MutableList<String> = mutableListOf()
        var cancelCount: Int = 0
        private var handler: ((IosNetworkPathSnapshot) -> Unit)? = null

        override fun prohibitCellular() {
            events += "prohibitCellular"
        }

        override fun start(onUpdate: (IosNetworkPathSnapshot) -> Unit) {
            events += "start"
            handler = onUpdate
            initialSnapshot?.let(onUpdate)
            startFailure?.let { throw it }
        }

        override fun cancel() {
            events += "cancel"
            cancelCount++
            onCancel(handler)
        }

        fun emit(snapshot: IosNetworkPathSnapshot) {
            handler?.invoke(snapshot)
        }
    }

    private class RecordingWarnLogger(
        private val warnings: MutableList<String>,
    ) : P2pLogger {
        override fun debug(message: String) = Unit
        override fun info(message: String) = Unit
        override fun warn(message: String, throwable: Throwable?) {
            warnings += message
        }
        override fun error(message: String, throwable: Throwable?) = Unit
    }
}
