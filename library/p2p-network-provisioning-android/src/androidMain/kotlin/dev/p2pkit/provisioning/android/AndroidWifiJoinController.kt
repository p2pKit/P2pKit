package dev.p2pkit.provisioning.android

import dev.p2pkit.core.NetworkProvisioningError
import dev.p2pkit.core.provisioning.JoinNetworkResult
import dev.p2pkit.core.provisioning.ProvisioningContext
import dev.p2pkit.core.provisioning.WifiCredentials
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Coordinates Android `WifiNetworkSpecifier` join acquisition and OS-initiated
 * release handling on top of [AndroidProvisioningStateStore].
 */
internal class AndroidWifiJoinController(
    private val ctx: ProvisioningContext,
    private val wifi: WifiManagerWrapper,
    private val lifecycleHooks: ProvisioningLifecycleHooks,
    private val stateStore: AndroidProvisioningStateStore,
    private val diagnostics: AndroidProvisioningDiagnostics,
    private val osCallbackTimeoutMs: Long
) {

    internal suspend fun joinLocalNetwork(credentials: WifiCredentials): JoinNetworkResult =
        stateStore.runManagerOperation(stateStore::closedJoinNetworkResult) { operationOwner ->
            joinLocalNetworkTransaction(credentials, operationOwner)
        }

    private suspend fun joinLocalNetworkTransaction(
        credentials: WifiCredentials,
        operationOwner: Any
    ): JoinNetworkResult = stateStore.withLifecycleLock {
        if (stateStore.isClosingOrClosed()) return@withLifecycleLock stateStore.closedJoinNetworkResult()
        if (!wifi.isSpecifierJoinSupported) {
            return@withLifecycleLock JoinNetworkResult.Unsupported(
                "WifiNetworkSpecifier join requires Android 10 (API 29)"
            )
        }
        if (stateStore.currentJoin() != null) {
            // AUDIT-2026-07 (PRM-16, decision #8c): joinHandle is only
            // ever non-null after a join has *completed successfully* and
            // is still active (an in-flight join holds lifecycleLock, so
            // concurrent callers wait rather than reach this branch) —
            // word the refusal for that state, not "in progress".
            return@withLifecycleLock JoinNetworkResult.Failed(
                NetworkProvisioningError.JoinFailed(
                    "a joined network is already active; it is released only when the kit is closed"
                )
            )
        }
        if (stateStore.hasRetainedJoinCleanup()) {
            val error = NetworkProvisioningError.CleanupFailed(
                "a previous joined-network binding still requires cleanup; close the manager to retry"
            )
            stateStore.commitFailedState(stateStore.joinOperation, error)
            return@withLifecycleLock JoinNetworkResult.Failed(error)
        }
        stateStore.retryWrapperOwnedCleanup("joining a network", wifi::closePendingJoinResources)?.let { error ->
            stateStore.commitFailedState(stateStore.joinOperation, error, emitEvent = true)
            return@withLifecycleLock JoinNetworkResult.Failed(error)
        }
        val validationError = validateWifiCredentials(credentials)
        if (validationError != null) {
            return@withLifecycleLock JoinNetworkResult.Failed(
                NetworkProvisioningError.JoinFailed(validationError)
            )
        }
        val ssid = credentials.ssid!!

        if (!stateStore.commitJoiningNetwork(operationOwner, ssid)) {
            return@withLifecycleLock stateStore.closedJoinNetworkResult()
        }

        val joinResult = try {
            // Bounded like the hotspot wait: the approval dialog can sit
            // unanswered indefinitely (AUDIT-2026-06 fix).
            withTimeoutOrNull(osCallbackTimeoutMs) { wifi.joinWifiNetwork(credentials) }
                ?: JoinResult.Failed(
                    "join timed out after ${osCallbackTimeoutMs / 1000}s (no user approval / no matching network)"
                )
        } catch (e: CancellationException) {
            if (stateStore.isClosingOrClosed()) return@withLifecycleLock stateStore.closedJoinNetworkResult()
            stateStore.rollbackAcquisitionIfOwner(operationOwner)
            throw e
        } catch (e: Throwable) {
            val mapped = diagnostics.mapStartException(e)
            ctx.logger.warn(
                "provisioning: joinWifiNetwork threw ${e::class.simpleName}: " +
                    "${e.message ?: "(no message)"} → ${mapped::class.simpleName}",
                e
            )
            if (!stateStore.commitFailedState(stateStore.joinOperation, mapped)) {
                return@withLifecycleLock stateStore.closedJoinNetworkResult()
            }
            return@withLifecycleLock JoinNetworkResult.Failed(mapped)
        }

        when (joinResult) {
            is JoinResult.Failed -> {
                val err = NetworkProvisioningError.JoinFailed(joinResult.reason)
                ctx.logger.warn("provisioning: join failed: ${joinResult.reason}")
                if (!stateStore.commitFailedState(stateStore.joinOperation, err)) {
                    return@withLifecycleLock stateStore.closedJoinNetworkResult()
                }
                JoinNetworkResult.Failed(err)
            }
            is JoinResult.Joined -> {
                val h = joinResult.handle
                val publication = CompletableDeferred<Unit>()
                // Subscribe before the joined handle becomes observable. This
                // closes the same zero-replay admission window as the hotspot
                // watcher and makes an immediate OS release deterministic.
                val watcher = stateStore.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    val reason = h.released.first()
                    publication.await()
                    handleJoinReleased(h, reason)
                }
                var installed = false
                var published = false
                try {
                    lifecycleHooks.afterJoinAcquired()
                    if (!stateStore.installJoin(h, watcher)) {
                        return@withLifecycleLock stateStore.closedJoinNetworkResult()
                    }
                    installed = true
                    val nstate = h.snapshotNetworkState()
                    if (!stateStore.commitJoinSucceeded(h, nstate)) {
                        return@withLifecycleLock stateStore.closedJoinNetworkResult()
                    }
                    published = true
                    publication.complete(Unit)
                    ctx.logger.info("provisioning: joined Wi-Fi network")
                    JoinNetworkResult.Joined(nstate)
                } finally {
                    if (!published) {
                        val operationOwnsCleanup = if (installed) stateStore.claimJoin(h) else true
                        watcher.cancel()
                        if (operationOwnsCleanup) {
                            stateStore.closeJoinOrRetain(h, "unpublished join result")
                        }
                    }
                }
            }
        }
    }

    private suspend fun handleJoinReleased(firing: JoinHandle, reason: String) {
        if (!stateStore.beginJoinSystemRelease(firing, reason)) return
        stateStore.withLifecycleLock {
            if (!stateStore.claimRetainedJoin(firing)) return@withLifecycleLock
            // close() clears the process binding and unregisters its callback.
            // Until it succeeds this resource is either in this manager-owned
            // transaction or retained for a later explicit close() retry.
            stateStore.closeJoinOrRetain(firing, "system join release")?.let { failure ->
                stateStore.publishResourceFailure(
                    firing,
                    NetworkProvisioningError.CleanupFailed(
                        "join was released but its process binding could not be cleaned up",
                        failure
                    )
                )
            }
        }
        ctx.logger.warn("provisioning: join released — $reason")
    }
}
