package dev.p2pkit.provisioning.android

import dev.p2pkit.core.NetworkProvisioningError
import dev.p2pkit.core.provisioning.JoinNetworkResult
import dev.p2pkit.core.provisioning.LocalNetworkResult
import dev.p2pkit.core.provisioning.NetworkProvisioningEvent
import dev.p2pkit.core.provisioning.NetworkProvisioningState
import dev.p2pkit.core.provisioning.NetworkState
import dev.p2pkit.core.provisioning.ProvisioningContext
import dev.p2pkit.core.provisioning.WifiCredentials
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Owns the coroutine scope, published state/event flows, synchronization locks,
 * active/retained native handles, transaction runner, and terminal teardown for
 * [AndroidNetworkProvisioningManager].
 */
internal class AndroidProvisioningStateStore(
    private val ctx: ProvisioningContext,
    private val wifi: WifiManagerWrapper,
    private val closeTimeoutMs: Long
) {

    private val scopeJob = SupervisorJob(parent = ctx.parentJob)
    internal val scope: CoroutineScope = CoroutineScope(Dispatchers.Default + scopeJob)

    private val _state = MutableStateFlow<NetworkProvisioningState>(NetworkProvisioningState.Idle)
    internal val state: StateFlow<NetworkProvisioningState> = _state.asStateFlow()

    private val _networkState = MutableStateFlow<NetworkState>(NetworkState.Unknown)
    internal val networkState: StateFlow<NetworkState> = _networkState.asStateFlow()

    private val _events = MutableSharedFlow<NetworkProvisioningEvent>(
        replay = 0,
        extraBufferCapacity = 16,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    internal val events: Flow<NetworkProvisioningEvent> = _events.asSharedFlow()

    private val lifecycleLock = Mutex()
    private val closeLock = Mutex()
    private val closeAttemptLock = Any()
    private val handleLock = Any()

    // These owners are protected by handleLock, separately from native
    // cleanup ownership. An operation can replace `state` while the previous
    // successful resource still owns the observed `networkState` snapshot.
    internal val hotspotOperation: Any = Any()
    internal val joinOperation: Any = Any()
    private var stateOwner: Any? = null
    private var networkStateOwner: Any? = null

    // Unlike the resource/kind owners above, this identifies one API call.
    // A caller cancelled before acquiring lifecycleLock owns no publication.
    private var acquisitionStateOwner: Any? = null

    @kotlin.concurrent.Volatile
    private var handle: HotspotHandle? = null
    private var stopWatch: Job? = null

    private data class RetainedHotspotCleanup(val resource: HotspotHandle, val token: Long)

    @kotlin.concurrent.Volatile
    private var joinHandle: JoinHandle? = null
    private var joinReleaseWatch: Job? = null
    private var nextHotspotCleanupToken: Long = 0L
    private val retainedHotspotCleanup = mutableListOf<RetainedHotspotCleanup>()
    private val retainedJoinCleanup = mutableListOf<JoinHandle>()
    private var explicitCloseInProgress: Boolean = false
    private var closeAttempt: CompletableDeferred<Throwable?>? = null
    private var closeSucceeded: Boolean = false

    @kotlin.concurrent.Volatile
    private var closed: Boolean = false

    init {
        // Release native resources (LocalOnlyHotspot reservation, joined-network
        // process binding) whenever the scope completes — including when the
        // kit's parent job is cancelled by P2pKit.stop(). Previously stop() only
        // cancelled the scope (stopping the watcher coroutines) but never invoked
        // close(), so the hotspot reservation leaked for the process lifetime.
        // closeOwnedHandles() runs without lifecycleLock and uses handleLock to
        // claim the latest handles exactly once. Failed cleanup remains owned
        // for a later explicit close() retry.
        scopeJob.invokeOnCompletion {
            beginClose()
            val explicitCloseOwnsCleanup = synchronized(handleLock) { explicitCloseInProgress }
            if (!explicitCloseOwnsCleanup) {
                closeOwnedHandles()
                _networkState.value = NetworkState.Unknown
                _state.value = NetworkProvisioningState.Closed
            }
        }
    }

    internal suspend fun <T> withLifecycleLock(block: suspend () -> T): T = lifecycleLock.withLock {
        block()
    }

    internal fun currentHotspot(): HotspotHandle? = handle

    internal fun currentJoin(): JoinHandle? = joinHandle

    internal fun hasRetainedHotspotCleanup(): Boolean = synchronized(handleLock) {
        retainedHotspotCleanup.isNotEmpty()
    }

    internal fun hasRetainedJoinCleanup(): Boolean = synchronized(handleLock) {
        retainedJoinCleanup.isNotEmpty()
    }

    internal fun commitStartingHotspot(operationOwner: Any): Boolean =
        commitStateIfOpen(hotspotOperation, acquisitionOwner = operationOwner) {
            _state.value = NetworkProvisioningState.StartingLocalNetwork
        }

    internal fun commitHotspotStarted(
        resource: HotspotHandle,
        credentials: WifiCredentials?,
        ips: List<String>
    ): Boolean {
        val hostedState = NetworkState.LocalNetworkHosted(
            credentials = credentials,
            localIpAddresses = ips
        )
        return commitStateIfOpen(resource) {
            networkStateOwner = resource
            _networkState.value = hostedState
            _state.value = NetworkProvisioningState.LocalNetworkRunning
            _events.tryEmit(NetworkProvisioningEvent.LocalNetworkStarted(credentials))
        }
    }

    internal fun commitJoiningNetwork(operationOwner: Any, ssid: String): Boolean =
        commitStateIfOpen(joinOperation, acquisitionOwner = operationOwner) {
            _state.value = NetworkProvisioningState.JoiningNetwork
            _events.tryEmit(
                NetworkProvisioningEvent.UserActionRequired(
                    "Approve the Wi-Fi join prompt for \"$ssid\"."
                )
            )
        }

    internal fun commitJoinSucceeded(resource: JoinHandle, joinedState: NetworkState): Boolean =
        commitStateIfOpen(resource) {
            networkStateOwner = resource
            _networkState.value = joinedState
            _state.value = NetworkProvisioningState.JoinedNetwork
            _events.tryEmit(NetworkProvisioningEvent.NetworkJoined(joinedState))
        }

    internal fun commitFailedState(
        owner: Any,
        error: NetworkProvisioningError,
        emitEvent: Boolean = false
    ): Boolean = commitStateIfOpen(owner) {
        _state.value = NetworkProvisioningState.Failed(error)
        if (emitEvent) _events.tryEmit(NetworkProvisioningEvent.Failed(error))
    }

    internal fun emitEventIfOpen(event: NetworkProvisioningEvent): Boolean = commitIfOpen {
        _events.tryEmit(event)
    }

    internal fun rollbackAcquisitionIfOwner(operationOwner: Any) {
        commitIfOpen {
            if (acquisitionStateOwner === operationOwner) {
                _state.value = NetworkProvisioningState.Idle
                stateOwner = null
                acquisitionStateOwner = null
            }
        }
    }

    internal fun drainHotspotHandlesForStop(): Pair<List<HotspotHandle>, Job?>? = synchronized(handleLock) {
        if (isClosingOrClosed()) return null
        val resources = identityDistinct(
            buildList<HotspotHandle> {
                handle?.let { add(it) }
                retainedHotspotCleanup.forEach { add(it.resource) }
            }
        )
        if (resources.isEmpty()) return null
        handle = null
        retainedHotspotCleanup.clear()
        val watcher = stopWatch
        stopWatch = null
        resources to watcher
    }

    internal fun markStoppingHotspotIfOwned(resources: List<HotspotHandle>) {
        commitIfOpen {
            if (ownsHotspotState(resources)) {
                _state.value = NetworkProvisioningState.StoppingLocalNetwork
            }
        }
    }

    internal fun completeHotspotStop(
        resources: List<HotspotHandle>,
        failures: List<Throwable>
    ): NetworkProvisioningError.CleanupFailed? {
        if (failures.isEmpty()) {
            commitIfOpen {
                clearHotspotNetworkState(resources)
                if (ownsHotspotState(resources)) {
                    _state.value = NetworkProvisioningState.Idle
                    stateOwner = null
                }
                _events.tryEmit(NetworkProvisioningEvent.LocalNetworkStopped)
            }
            return null
        }
        val error = NetworkProvisioningError.CleanupFailed(
            "failed to release ${failures.size} hotspot resource(s)",
            aggregateCleanupCauses(failures)
        )
        commitIfOpen {
            clearHotspotNetworkState(resources)
            if (ownsHotspotState(resources)) {
                _state.value = NetworkProvisioningState.Failed(error)
            }
            _events.tryEmit(NetworkProvisioningEvent.Failed(error))
        }
        return error
    }

    internal fun beginHotspotSystemStop(firing: HotspotHandle, reason: HotspotStopReason): Long? =
        synchronized(handleLock) {
            if (handle !== firing) return null
            handle = null
            stopWatch = null
            val cleanupToken = retainHotspotLocked(firing)
            publishResourceFailure(firing, NetworkProvisioningError.HotspotStopped(reason.source))
            cleanupToken
        }

    internal fun claimRetainedHotspot(firing: HotspotHandle, expectedToken: Long): Boolean =
        synchronized(handleLock) {
            retainedHotspotCleanup.removeAll { it.resource === firing && it.token == expectedToken }
        }

    internal fun beginJoinSystemRelease(firing: JoinHandle, reason: String): Boolean =
        synchronized(handleLock) {
            if (joinHandle !== firing) return false
            joinHandle = null
            joinReleaseWatch = null
            // Ownership must survive cancellation while cleanup queues behind
            // another acquisition; stop/close can claim this retained handle.
            retainedJoinCleanup += firing
            publishResourceFailure(firing, NetworkProvisioningError.JoinFailed("join released: $reason"))
            true
        }

    internal fun claimRetainedJoin(firing: JoinHandle): Boolean = synchronized(handleLock) {
        retainedJoinCleanup.removeAll { it === firing }
    }

    /** Failure events concern a resource; they must not erase another owner's snapshot. */
    internal fun publishResourceFailure(resource: Any, error: NetworkProvisioningError) {
        commitIfOpen {
            if (stateOwner === resource) _state.value = NetworkProvisioningState.Failed(error)
            if (networkStateOwner === resource) _networkState.value = NetworkState.Unknown
            _events.tryEmit(NetworkProvisioningEvent.Failed(error))
        }
    }

    internal fun claimHotspot(resource: HotspotHandle): Boolean {
        var watcher: Job? = null
        val claimed = synchronized(handleLock) {
            if (handle !== resource) {
                false
            } else {
                handle = null
                watcher = stopWatch
                stopWatch = null
                true
            }
        }
        watcher?.cancel()
        return claimed
    }

    internal fun claimJoin(resource: JoinHandle): Boolean {
        var watcher: Job? = null
        val claimed = synchronized(handleLock) {
            if (joinHandle !== resource) {
                false
            } else {
                joinHandle = null
                watcher = joinReleaseWatch
                joinReleaseWatch = null
                true
            }
        }
        watcher?.cancel()
        return claimed
    }

    internal fun installHotspot(h: HotspotHandle, watcher: Job): Boolean = synchronized(handleLock) {
        if (isClosingOrClosed()) false else {
            handle = h
            stopWatch = watcher
            true
        }
    }

    internal fun installJoin(h: JoinHandle, watcher: Job): Boolean = synchronized(handleLock) {
        if (isClosingOrClosed()) false else {
            joinHandle = h
            joinReleaseWatch = watcher
            true
        }
    }

    internal suspend fun close(): Unit = withContext(NonCancellable) {
        val acquiredAttempt = synchronized(closeAttemptLock) {
            if (closeSucceeded) {
                null
            } else {
                val current = closeAttempt
                if (current != null && !current.isCompleted) {
                    current to false
                } else {
                    CompletableDeferred<Throwable?>().also { closeAttempt = it } to true
                }
            }
        }
        if (acquiredAttempt == null) return@withContext

        val (attempt, ownsAttempt) = acquiredAttempt
        if (ownsAttempt) {
            val failure = runCatching {
                closeLock.withLock { performCloseAttempt() }
            }.exceptionOrNull()
            synchronized(closeAttemptLock) {
                if (failure == null) closeSucceeded = true
            }
            attempt.complete(failure)
        }
        attempt.await()?.let { throw it }
    }

    internal fun retryWrapperOwnedCleanup(
        context: String,
        cleanup: () -> List<Throwable> = wifi::closePendingResources
    ): NetworkProvisioningError.CleanupFailed? {
        val failures = runCatching(cleanup)
            .getOrElse { listOf(it) }
        if (failures.isEmpty()) return null
        failures.forEach { failure ->
            ctx.logger.warn(
                "provisioning: wrapper-owned cleanup blocked $context",
                failure
            )
        }
        return NetworkProvisioningError.CleanupFailed(
            reason = "wrapper-owned native resources still require cleanup before $context",
            cleanupCause = aggregateCleanupCauses(failures)
        )
    }

    internal fun closeHotspotOrRetain(resource: HotspotHandle, context: String): Throwable? {
        val failure = runCatching(resource::close).exceptionOrNull()
        synchronized(handleLock) {
            retainedHotspotCleanup.removeAll { it.resource === resource }
            if (failure != null) retainHotspotLocked(resource)
        }
        if (failure != null) {
            ctx.logger.warn("provisioning: hotspot cleanup failed during $context; retained for retry", failure)
        }
        return failure
    }

    internal fun closeJoinOrRetain(resource: JoinHandle, context: String): Throwable? {
        val failure = runCatching(resource::close).exceptionOrNull()
        synchronized(handleLock) {
            retainedJoinCleanup.removeAll { it === resource }
            if (failure != null) retainedJoinCleanup += resource
        }
        if (failure != null) {
            ctx.logger.warn("provisioning: joined-network cleanup failed during $context; retained for retry", failure)
        }
        return failure
    }

    internal fun closedLocalNetworkResult(): LocalNetworkResult = LocalNetworkResult.Failed(
        NetworkProvisioningError.ManagerClosed()
    )

    internal fun closedJoinNetworkResult(): JoinNetworkResult = JoinNetworkResult.Failed(
        NetworkProvisioningError.ManagerClosed()
    )

    internal fun ensureOpen() {
        if (isClosingOrClosed()) throw NetworkProvisioningError.ManagerClosed()
    }

    internal fun isClosingOrClosed(): Boolean = closed || !scopeJob.isActive

    /**
     * Attach the complete API transaction, including post-callback handle
     * installation or cleanup, to manager ownership. Terminal close cancels
     * and joins these children; caller cancellation waits for deterministic
     * cleanup before it is rethrown. A cancelled caller may roll back only
     * its own transient acquisition publication, never a queued successor's.
     */
    internal suspend fun <T> runManagerOperation(
        closedResult: () -> T,
        block: suspend (operationOwner: Any) -> T
    ): T {
        val operationOwner = Any()
        val operation = scope.async { block(operationOwner) }
        return try {
            operation.await()
        } catch (e: CancellationException) {
            withContext(NonCancellable) { operation.cancelAndJoin() }
            if (isClosingOrClosed()) {
                closedResult()
            } else {
                commitIfOpen {
                    if (acquisitionStateOwner !== operationOwner) return@commitIfOpen
                    when (_state.value) {
                        NetworkProvisioningState.StartingLocalNetwork,
                        NetworkProvisioningState.JoiningNetwork -> {
                            _state.value = NetworkProvisioningState.Idle
                            stateOwner = null
                            acquisitionStateOwner = null
                        }
                        else -> Unit
                    }
                }
                throw e
            }
        }
    }

    private suspend fun performCloseAttempt() {
        beginExplicitClose()
        try {
            val joined = withTimeoutOrNull(closeTimeoutMs) {
                scopeJob.cancelAndJoin()
                true
            } ?: false
            val failures = closeOwnedHandles().toMutableList()
            if (!joined) {
                failures += IllegalStateException(
                    "provisioning scope did not stop within ${closeTimeoutMs}ms"
                )
            }
            _networkState.value = NetworkState.Unknown
            _state.value = NetworkProvisioningState.Closed
            if (failures.isNotEmpty()) {
                throw NetworkProvisioningError.CleanupFailed(
                    "failed to release ${failures.size} provisioning resource(s)",
                    aggregateCleanupCauses(failures)
                )
            }
        } finally {
            synchronized(handleLock) { explicitCloseInProgress = false }
        }
    }

    /** Called only while handleLock is held. */
    private fun ownsHotspotState(resources: List<HotspotHandle>): Boolean =
        stateOwner === hotspotOperation || resources.any { it === stateOwner }

    /** Called only while handleLock is held. */
    private fun clearHotspotNetworkState(resources: List<HotspotHandle>) {
        if (resources.any { it === networkStateOwner }) {
            _networkState.value = NetworkState.Unknown
            networkStateOwner = null
        }
    }

    private fun beginClose() {
        synchronized(handleLock) {
            if (closed) return
            closed = true
            _state.value = NetworkProvisioningState.Closing
        }
    }

    /** Atomically assigns cleanup ownership before terminal cancellation. */
    private fun beginExplicitClose() {
        synchronized(handleLock) {
            explicitCloseInProgress = true
            if (!closed) {
                closed = true
                _state.value = NetworkProvisioningState.Closing
            }
        }
    }

    /** Linearize every nonterminal publication against [beginClose]. */
    private inline fun commitIfOpen(block: () -> Unit): Boolean = synchronized(handleLock) {
        if (isClosingOrClosed()) false else {
            block()
            true
        }
    }

    private inline fun commitStateIfOpen(
        owner: Any,
        acquisitionOwner: Any? = null,
        block: () -> Unit
    ): Boolean = commitIfOpen {
        stateOwner = owner
        acquisitionStateOwner = acquisitionOwner
        block()
    }

    /** Called only while handleLock is held. */
    private fun retainHotspotLocked(resource: HotspotHandle): Long {
        retainedHotspotCleanup.removeAll { it.resource === resource }
        val token = ++nextHotspotCleanupToken
        retainedHotspotCleanup += RetainedHotspotCleanup(resource, token)
        return token
    }

    private fun closeOwnedHandles(): List<Throwable> {
        val owned = synchronized(handleLock) {
            val hotspots = identityDistinct(
                buildList<HotspotHandle> {
                    handle?.let { add(it) }
                    retainedHotspotCleanup.forEach { add(it.resource) }
                }
            )
            val joins = identityDistinct(
                buildList<JoinHandle> {
                    joinHandle?.let { add(it) }
                    addAll(retainedJoinCleanup)
                }
            )
            handle = null
            joinHandle = null
            stateOwner = null
            networkStateOwner = null
            acquisitionStateOwner = null
            retainedHotspotCleanup.clear()
            retainedJoinCleanup.clear()
            stopWatch?.cancel()
            stopWatch = null
            joinReleaseWatch?.cancel()
            joinReleaseWatch = null
            hotspots to joins
        }
        val failures = mutableListOf<Throwable>()
        owned.first.forEach { resource ->
            closeHotspotOrRetain(resource, "terminal teardown")?.let(failures::add)
        }
        owned.second.forEach { resource ->
            closeJoinOrRetain(resource, "terminal teardown")?.let(failures::add)
        }
        val wrapperFailures = runCatching { wifi.closePendingResources() }
            .getOrElse { listOf(it) }
        wrapperFailures.forEach { failure ->
            ctx.logger.warn("provisioning: wrapper-owned native cleanup remains pending", failure)
        }
        failures += wrapperFailures
        return failures
    }

    private fun aggregateCleanupCauses(failures: List<Throwable>): Throwable {
        val primary = failures.first()
        failures.drop(1).forEach { secondary ->
            if (secondary !== primary && primary.suppressedExceptions.none { it === secondary }) {
                primary.addSuppressed(secondary)
            }
        }
        return primary
    }

    private fun <T : Any> identityDistinct(values: List<T>): List<T> {
        val result = mutableListOf<T>()
        values.forEach { value ->
            if (result.none { it === value }) result += value
        }
        return result
    }
}
