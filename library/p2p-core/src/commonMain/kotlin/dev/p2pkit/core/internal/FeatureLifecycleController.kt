package dev.p2pkit.core.internal

import dev.p2pkit.core.FeatureState
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.permission.P2pPermissionManager
import dev.p2pkit.core.transport.DiscoveryTransport
import dev.p2pkit.core.transport.LocalPeerInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Coordinates advertising and discovery feature start/stop transactions for
 * [P2pKitImpl], sharing the kit's [lifecycleMutex] as the innermost commit gate.
 */
internal class FeatureLifecycleController(
    private val lifecycleMutex: Mutex,
    private val isStoppedLocked: () -> Boolean,
    private val currentGenerationLocked: () -> Long,
    private val lifecycleIsActiveLocked: (Long?) -> Boolean,
    private val isLifecycleActive: suspend (Long?) -> Boolean,
    private val beginLifecycleOperation: suspend () -> Long,
    private val ensureStarted: suspend (Long) -> Unit,
    private val lifecycleStoppedFailure: () -> IllegalStateException,
    private val cleanupStaleResource: suspend (String, suspend () -> Unit) -> CleanupIssue?,
    private val discoveryTransports: List<DiscoveryTransport>,
    private val permissions: P2pPermissionManager,
    private val logger: P2pLogger,
    private val featureOperationSettleTimeoutMillis: Long,
    private val resourceCloseTimeoutMillis: Long
) {
    private val advertisingFeature = FeatureControl()
    val advertisingState: StateFlow<FeatureState> = advertisingFeature.state

    private val discoveryFeature = FeatureControl()
    val discoveryState: StateFlow<FeatureState> = discoveryFeature.state

    internal suspend fun startAdvertising(localInfo: LocalPeerInfo) {
        startFeature(
            control = advertisingFeature,
            featureName = "advertising",
            unsupportedReason = "No registered transport supports advertising",
            startTransport = { it.startAdvertising(localInfo) },
            stopTransport = { it.stopAdvertising() }
        )
    }

    internal suspend fun stopAdvertising() {
        stopFeature(advertisingFeature, "advertising") { it.stopAdvertising() }
    }

    internal suspend fun startDiscovery() {
        startFeature(
            control = discoveryFeature,
            featureName = "discovery",
            unsupportedReason = "No registered transport supports discovery",
            startTransport = { it.startDiscovery() },
            stopTransport = { it.stopDiscovery() }
        )
    }

    internal suspend fun stopDiscovery() {
        stopFeature(discoveryFeature, "discovery") { it.stopDiscovery() }
    }

    internal fun markAllStoppingForKitLocked() {
        markFeatureStoppingForKit(advertisingFeature)
        markFeatureStoppingForKit(discoveryFeature)
    }

    internal suspend fun teardownAllFeatures(): List<CleanupIssue> {
        val issues = mutableListOf<CleanupIssue>()
        val advertisingIssues = stopDiscoveryResources("stop advertising", preserveCancellation = false) {
            it.stopAdvertising()
        }
        finishTerminalFeatureTeardown(advertisingFeature, "stop advertising", advertisingIssues)
        issues += advertisingIssues
        val discoveryIssues = stopDiscoveryResources("stop discovery", preserveCancellation = false) {
            it.stopDiscovery()
        }
        finishTerminalFeatureTeardown(discoveryFeature, "stop discovery", discoveryIssues)
        issues += discoveryIssues
        return issues
    }

    private suspend fun startFeature(
        control: FeatureControl,
        featureName: String,
        unsupportedReason: String,
        startTransport: suspend (DiscoveryTransport) -> Unit,
        stopTransport: suspend (DiscoveryTransport) -> Unit
    ) {
        control.operationMutex.withLock {
            currentCoroutineContext().ensureActive()
            val generation = beginLifecycleOperation()
            val claim = lifecycleMutex.withLock {
                if (!lifecycleIsActiveLocked(generation)) throw lifecycleStoppedFailure()
                if (control.mutableState.value == FeatureState.Active) return@withLock null
                val token = ++control.nextStartToken
                control.activeStartToken = token
                control.stopRequestedToken = null
                control.mutableState.value = FeatureState.Starting
                FeatureStart(token, control.cleanupRequired)
            } ?: return

            FeatureStartTransaction(
                control, claim, generation, featureName, unsupportedReason, startTransport, stopTransport
            ).execute()
        }
    }

    /**
     * Owns one feature-start claim and every resource it may have touched.
     * Settlement returns an outcome; its error is thrown only outside the
     * execution catch. Cancellation can therefore never re-enter rollback
     * after a failure/stop path has already settled this transaction.
     */
    private inner class FeatureStartTransaction(
        private val control: FeatureControl,
        private val claim: FeatureStart,
        private val generation: Long,
        private val featureName: String,
        private val unsupportedReason: String,
        private val startTransport: suspend (DiscoveryTransport) -> Unit,
        private val stopTransport: suspend (DiscoveryTransport) -> Unit
    ) {
        private val attempted = mutableListOf<DiscoveryTransport>()

        suspend fun execute() {
            val outcome = try {
                performStart()
            } catch (error: Throwable) {
                fail(error)
            }
            // Cancellation received while an ordinary failure was settling
            // still belongs to the caller. Preserve the settled failure as
            // evidence, without replacing its state or repeating its cleanup.
            val failure = outcome.exceptionOrNull()
            if (failure !is CancellationException) {
                try {
                    currentCoroutineContext().ensureActive()
                } catch (cancelled: CancellationException) {
                    failure?.let(cancelled::addDistinctSuppressed)
                    throw cancelled
                }
            }
            outcome.getOrThrow()
        }

        private suspend fun performStart(): Result<Unit> {
            prepareRetry()?.let { return it }
            checkpoint()?.let { return it }

            // Static support precedes runtime permissions and lazy kit startup.
            if (discoveryTransports.isEmpty()) {
                return complete(FeatureState.Unsupported(unsupportedReason))
            }
            val missing = permissions.missingPermissions().also {
                currentCoroutineContext().ensureActive()
            }
            checkpoint()?.let { return it }
            if (missing.isNotEmpty()) {
                return complete(FeatureState.PermissionRequired(missing), P2pError.PermissionMissing(missing))
            }

            ensureStarted(generation)
            currentCoroutineContext().ensureActive()
            checkpoint()?.let { return it }
            for (transport in discoveryTransports) {
                checkpoint()?.let { return it }
                attempted += transport
                startTransport(transport)
                currentCoroutineContext().ensureActive()
                checkpoint()?.let { return it }
            }
            currentCoroutineContext().ensureActive()
            return complete(FeatureState.Active)
        }

        private suspend fun prepareRetry(): Result<Unit>? {
            if (!claim.cleanupRequired) return null
            // Cancellation before preparation settles must compensate all
            // possibly retained resources, not only a fresh start's subset.
            attempted += discoveryTransports
            val issues = stopDiscoveryResources(
                "prepare $featureName retry",
                preserveCancellation = false,
                cleanup = stopTransport
            )
            if (issues.isNotEmpty()) {
                val failure = cleanupError("prepare $featureName retry", issues)
                return withContext(NonCancellable) {
                    finishFeatureStart(control, claim.token, FeatureState.Failed(failure), cleanupRequired = true)
                    Result.failure(failure)
                }
            }
            lifecycleMutex.withLock {
                if (control.activeStartToken == claim.token) control.cleanupRequired = false
            }
            attempted.clear()
            return null
        }

        /** Null means continue; every other result has already discharged this claim. */
        private suspend fun checkpoint(): Result<Unit>? {
            val checkpoint = lifecycleMutex.withLock {
                when {
                    isStoppedLocked() -> FeatureStartCheckpoint.LifecycleStopped
                    control.activeStartToken != claim.token -> FeatureStartCheckpoint.Stale
                    control.stopRequestedToken == claim.token -> FeatureStartCheckpoint.StopRequested
                    else -> FeatureStartCheckpoint.Continue
                }
            }
            if (checkpoint == FeatureStartCheckpoint.Continue) return null
            return settleCheckpoint(checkpoint)
        }

        private suspend fun complete(state: FeatureState, error: Throwable? = null): Result<Unit> =
            when (completeFeatureStart(control, claim.token, state)) {
                FeatureCompletion.Applied -> error?.let { Result.failure(it) } ?: Result.success(Unit)
                FeatureCompletion.StopRequested -> checkNotNull(checkpoint())
                FeatureCompletion.LifecycleStopped -> settleCheckpoint(FeatureStartCheckpoint.LifecycleStopped)
                FeatureCompletion.Stale -> settleCheckpoint(FeatureStartCheckpoint.Stale)
            }

        private suspend fun settleCheckpoint(checkpoint: FeatureStartCheckpoint): Result<Unit> =
            withContext(NonCancellable) {
                val issues = rollbackDiscoveryOperation(featureName, attempted, stopTransport)
                if (checkpoint == FeatureStartCheckpoint.StopRequested) {
                    val failure = issues.takeIf { it.isNotEmpty() }
                        ?.let { cleanupError("stop $featureName during startup", it) }
                    finishFeatureStart(
                        control,
                        claim.token,
                        failure?.let { FeatureState.Failed(it) } ?: FeatureState.Idle,
                        cleanupRequired = failure != null
                    )
                    failure?.let { Result.failure(it) } ?: Result.success(Unit)
                } else {
                    // A terminal kit or bounded stop owns the public state.
                    // Compensate late resources without replacing that state
                    // or clearing the stop owner's retained-cleanup marker.
                    val stale = checkpoint == FeatureStartCheckpoint.Stale
                    val operation = "${if (stale) "stale" else "terminal"} $featureName startup rollback"
                    logCleanupIssues(logger, operation, issues)
                    val failure = if (stale) staleFeatureOperation(featureName) else lifecycleStoppedFailure()
                    if (issues.isNotEmpty()) failure.addSuppressed(cleanupError(operation, issues))
                    Result.failure(failure)
                }
            }

        /** Bounded rollback and its final state/cleanup marker form one cancellation-atomic settlement. */
        private suspend fun fail(error: Throwable): Result<Unit> = withContext(NonCancellable) {
            val issues = rollbackDiscoveryOperation(featureName, attempted, stopTransport)
            if (!isLifecycleActive(generation)) {
                val stoppedFailure = lifecycleStoppedFailure()
                // Select cancellation as the primary outcome before linking
                // evidence. Wrapping it here would let execute() suppress the
                // wrapper back onto the same cancellation, creating a cycle.
                val failure = if (error is CancellationException) {
                    error.also { it.addDistinctSuppressed(stoppedFailure) }
                } else {
                    stoppedFailure.also { it.addDistinctSuppressed(error) }
                }
                if (issues.isNotEmpty()) {
                    failure.addSuppressed(cleanupError("terminal $featureName startup rollback", issues))
                }
                return@withContext Result.failure(failure)
            }

            if (error is CancellationException) {
                val cleanupFailure = issues.takeIf { it.isNotEmpty() }
                    ?.let { cleanupError("cancel $featureName startup", it) }
                finishFeatureStart(
                    control,
                    claim.token,
                    cleanupFailure?.let { FeatureState.Failed(it) } ?: FeatureState.Idle,
                    cleanupRequired = cleanupFailure != null
                )
                cleanupFailure?.let(error::addDistinctSuppressed)
                return@withContext Result.failure(error)
            }

            val baseError = if (error is P2pError) {
                error
            } else {
                P2pError.ConnectionFailed(
                    "start $featureName failed: ${error.message ?: error::class.simpleName}"
                ).also { it.underlying = error }
            }
            val publicError = if (issues.isEmpty()) {
                baseError
            } else {
                P2pError.ConnectionFailed(
                    "start $featureName failed and rollback left ${issues.size} cleanup failure(s)"
                ).also {
                    it.underlying = CleanupAggregateException(
                        "start $featureName and rollback",
                        listOf(CleanupIssue("start $featureName", error)) + issues
                    )
                }
            }
            val stopWasRequested = lifecycleMutex.withLock {
                control.activeStartToken == claim.token && control.stopRequestedToken == claim.token
            }
            finishFeatureStart(
                control,
                claim.token,
                if (stopWasRequested && issues.isEmpty()) FeatureState.Idle else FeatureState.Failed(publicError),
                cleanupRequired = issues.isNotEmpty()
            )
            Result.failure(publicError)
        }
    }

    private suspend fun stopFeature(
        control: FeatureControl,
        featureName: String,
        stopTransport: suspend (DiscoveryTransport) -> Unit
    ) {
        val request = lifecycleMutex.withLock {
            if (isStoppedLocked()) throw lifecycleStoppedFailure()
            when (control.mutableState.value) {
                FeatureState.Idle -> return
                is FeatureState.PermissionRequired,
                is FeatureState.Unsupported -> {
                    control.mutableState.value = FeatureState.Idle
                    control.cleanupRequired = false
                    return
                }
                else -> {
                    control.stopCompletion?.let { existing ->
                        return@withLock FeatureStopRequest.Join(existing)
                    }
                    val completion = CompletableDeferred<Result<Unit>>()
                    control.stopCompletion = completion
                    control.stopRequestedToken = control.activeStartToken
                    control.mutableState.value = FeatureState.Stopping
                    FeatureStopRequest.Own(
                        lifecycleGeneration = currentGenerationLocked(),
                        completion = completion
                    )
                }
            }
        }
        if (request is FeatureStopRequest.Join) {
            request.completion.await().getOrThrow()
            return
        }
        request as FeatureStopRequest.Own
        val lifecycleGeneration = request.lifecycleGeneration
        var terminalFailure: Throwable? = null

        try {
            withContext(NonCancellable) {
                val operationSettled = control.operationMutex.acquireWithin(
                    featureOperationSettleTimeoutMillis
                )
                if (!operationSettled) {
                    val cleanupIssues = stopDiscoveryResources(
                        "stop $featureName after startup-settle timeout",
                        preserveCancellation = false,
                        cleanup = stopTransport
                    )
                    val timeoutIssue = CleanupIssue(
                        resource = "$featureName startup operation",
                        cause = IllegalStateException(
                            "$featureName startup did not settle within " +
                                "${featureOperationSettleTimeoutMillis}ms"
                        ),
                        deadlineExceeded = true
                    )
                    val failure = cleanupError(
                        "stop $featureName",
                        listOf(timeoutIssue) + cleanupIssues
                    )
                    lifecycleMutex.withLock {
                        if (lifecycleIsActiveLocked(lifecycleGeneration)) {
                            // Invalidate the late start token. If the original
                            // startup eventually returns, its stale completion
                            // path performs a second idempotent rollback.
                            control.activeStartToken = null
                            control.stopRequestedToken = null
                            control.cleanupRequired = true
                            control.mutableState.value = FeatureState.Failed(failure)
                        }
                    }
                    throw failure
                }
                try {
                    val needsCleanup = lifecycleMutex.withLock {
                        if (!lifecycleIsActiveLocked(lifecycleGeneration)) throw lifecycleStoppedFailure()
                        control.mutableState.value != FeatureState.Idle
                    }
                    if (needsCleanup) {
                        val issues = stopDiscoveryResources(
                            "stop $featureName",
                            preserveCancellation = false,
                            cleanup = stopTransport
                        )
                        val failure = issues.takeIf { it.isNotEmpty() }
                            ?.let { cleanupError("stop $featureName", it) }
                        lifecycleMutex.withLock {
                            if (lifecycleIsActiveLocked(lifecycleGeneration)) {
                                control.activeStartToken = null
                                control.stopRequestedToken = null
                                control.cleanupRequired = failure != null
                                control.mutableState.value = if (failure == null) {
                                    FeatureState.Idle
                                } else {
                                    FeatureState.Failed(failure)
                                }
                            }
                        }
                        if (failure != null) throw failure
                    }
                } finally {
                    control.operationMutex.unlock()
                }
            }
        } catch (failure: Throwable) {
            terminalFailure = failure
            throw failure
        } finally {
            withContext(NonCancellable) {
                lifecycleMutex.withLock {
                    if (control.stopCompletion === request.completion) {
                        control.stopCompletion = null
                    }
                }
                request.completion.complete(
                    terminalFailure?.let { Result.failure(it) } ?: Result.success(Unit)
                )
            }
        }
    }

    private suspend fun completeFeatureStart(
        control: FeatureControl,
        token: Long,
        state: FeatureState
    ): FeatureCompletion = lifecycleMutex.withLock {
        when {
            isStoppedLocked() -> FeatureCompletion.LifecycleStopped
            control.activeStartToken != token -> FeatureCompletion.Stale
            control.stopRequestedToken == token -> {
                control.mutableState.value = FeatureState.Stopping
                FeatureCompletion.StopRequested
            }
            else -> {
                control.activeStartToken = null
                control.stopRequestedToken = null
                control.cleanupRequired = false
                control.mutableState.value = state
                FeatureCompletion.Applied
            }
        }
    }

    private suspend fun finishFeatureStart(
        control: FeatureControl,
        token: Long,
        state: FeatureState,
        cleanupRequired: Boolean
    ) {
        lifecycleMutex.withLock {
            if (!isStoppedLocked() && control.activeStartToken == token) {
                control.activeStartToken = null
                control.stopRequestedToken = null
                control.cleanupRequired = cleanupRequired
                control.mutableState.value = state
            }
        }
    }

    private fun staleFeatureOperation(featureName: String): IllegalStateException =
        IllegalStateException("Stale $featureName lifecycle operation")

    private suspend fun rollbackDiscoveryOperation(
        operation: String,
        attempted: List<DiscoveryTransport>,
        cleanup: suspend (DiscoveryTransport) -> Unit
    ): List<CleanupIssue> {
        val issues = mutableListOf<CleanupIssue>()
        withContext(NonCancellable) {
            for (transport in attempted.asReversed()) {
                cleanupStaleResource("${transport.type} $operation") {
                    cleanup(transport)
                }?.let(issues::add)
            }
        }
        return issues
    }

    private fun markFeatureStoppingForKit(control: FeatureControl) {
        control.stopRequestedToken = control.activeStartToken
        if (control.mutableState.value != FeatureState.Idle) {
            control.mutableState.value = FeatureState.Stopping
        }
    }

    private fun finishTerminalFeatureTeardown(
        control: FeatureControl,
        operation: String,
        issues: List<CleanupIssue>
    ) {
        control.activeStartToken = null
        control.stopRequestedToken = null
        control.cleanupRequired = issues.isNotEmpty()
        control.mutableState.value = if (issues.isEmpty()) {
            FeatureState.Idle
        } else {
            FeatureState.Failed(cleanupError(operation, issues))
        }
    }

    private suspend fun stopDiscoveryResources(
        operation: String,
        preserveCancellation: Boolean = true,
        cleanup: suspend (DiscoveryTransport) -> Unit
    ): List<CleanupIssue> {
        val issues = mutableListOf<CleanupIssue>()
        for (transport in discoveryTransports) {
            captureCleanupIssue(
                resource = "${transport.type} discovery transport",
                timeoutMillis = resourceCloseTimeoutMillis,
                preserveCancellation = preserveCancellation
            ) {
                cleanup(transport)
            }?.let(issues::add)
        }
        logCleanupIssues(logger, operation, issues)
        return issues
    }
}

private class FeatureControl {
    val operationMutex: Mutex = Mutex()
    val mutableState: MutableStateFlow<FeatureState> = MutableStateFlow(FeatureState.Idle)
    val state: StateFlow<FeatureState> = mutableState.asStateFlow()

    /** Guarded by P2pKitImpl.lifecycleMutex, except after terminal stop owns teardown. */
    var nextStartToken: Long = 0L

    /** Guarded by P2pKitImpl.lifecycleMutex, except after terminal stop owns teardown. */
    var activeStartToken: Long? = null

    /** Guarded by P2pKitImpl.lifecycleMutex, except after terminal stop owns teardown. */
    var stopRequestedToken: Long? = null

    /** Guarded by P2pKitImpl.lifecycleMutex, except after terminal stop owns teardown. */
    var cleanupRequired: Boolean = false

    /** Exact result shared by concurrent explicit feature-stop callers. */
    var stopCompletion: CompletableDeferred<Result<Unit>>? = null
}

private data class FeatureStart(
    val token: Long,
    val cleanupRequired: Boolean
)

private sealed interface FeatureStopRequest {
    class Own(
        val lifecycleGeneration: Long,
        val completion: CompletableDeferred<Result<Unit>>
    ) : FeatureStopRequest

    class Join(
        val completion: CompletableDeferred<Result<Unit>>
    ) : FeatureStopRequest
}

/** Bounds how long explicit feature stop waits for a concurrent start owner. */
internal const val DEFAULT_FEATURE_OPERATION_SETTLE_TIMEOUT_MS: Long = 6_000

private enum class FeatureCompletion {
    Applied,
    StopRequested,
    LifecycleStopped,
    Stale
}

private enum class FeatureStartCheckpoint {
    Continue,
    StopRequested,
    LifecycleStopped,
    Stale
}
