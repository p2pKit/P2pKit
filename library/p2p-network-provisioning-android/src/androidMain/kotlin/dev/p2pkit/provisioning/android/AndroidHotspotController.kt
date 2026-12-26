package dev.p2pkit.provisioning.android

import dev.p2pkit.core.NetworkProvisioningError
import dev.p2pkit.core.provisioning.LocalNetworkConfig
import dev.p2pkit.core.provisioning.LocalNetworkResult
import dev.p2pkit.core.provisioning.NetworkProvisioningEvent
import dev.p2pkit.core.provisioning.ProvisioningContext
import dev.p2pkit.core.provisioning.WifiCredentials
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Coordinates Android `LocalOnlyHotspot` start, stop, and OS-initiated
 * teardown transitions on top of [AndroidProvisioningStateStore].
 */
internal class AndroidHotspotController(
    private val ctx: ProvisioningContext,
    private val wifi: WifiManagerWrapper,
    private val lifecycleHooks: ProvisioningLifecycleHooks,
    private val stateStore: AndroidProvisioningStateStore,
    private val diagnostics: AndroidProvisioningDiagnostics,
    private val osCallbackTimeoutMs: Long
) {

    internal suspend fun startLocalNetwork(config: LocalNetworkConfig): LocalNetworkResult =
        stateStore.runManagerOperation(stateStore::closedLocalNetworkResult) { operationOwner ->
            startLocalNetworkTransaction(config, operationOwner)
        }

    internal suspend fun stopLocalNetwork(): Unit = stateStore.runManagerOperation({}) {
        stateStore.withLifecycleLock {
            val owned = stateStore.drainHotspotHandlesForStop() ?: return@withLifecycleLock
            stateStore.markStoppingHotspotIfOwned(owned.first)
            owned.second?.cancel()
            val failures = owned.first.mapNotNull { resource ->
                stateStore.closeHotspotOrRetain(resource, "stopLocalNetwork")
            }
            stateStore.completeHotspotStop(owned.first, failures)?.let { throw it }
        }
    }

    private suspend fun startLocalNetworkTransaction(
        config: LocalNetworkConfig,
        operationOwner: Any
    ): LocalNetworkResult = stateStore.withLifecycleLock {
        if (stateStore.isClosingOrClosed()) return@withLifecycleLock stateStore.closedLocalNetworkResult()
        if (config.preferredSsidPrefix != null) {
            ctx.logger.debug(
                "provisioning: Android chooses LocalOnlyHotspot credentials; preferredSsidPrefix is a non-binding hint"
            )
        }
        if (!wifi.isLocalOnlyHotspotSupported) {
            // Contract result for unsupported platforms (API < 26 or no
            // Wi-Fi hardware) instead of a linkage-error-backed
            // PlatformError (AUDIT-2026-06 fix).
            return@withLifecycleLock LocalNetworkResult.Unsupported(
                "LocalOnlyHotspot requires Android 8.0 (API 26) and Wi-Fi hardware"
            )
        }
        if (stateStore.hasRetainedHotspotCleanup()) {
            val error = NetworkProvisioningError.CleanupFailed(
                "a previous hotspot reservation still requires cleanup; call stopLocalNetwork() or close() to retry"
            )
            stateStore.commitFailedState(stateStore.hotspotOperation, error)
            return@withLifecycleLock LocalNetworkResult.Failed(error)
        }
        // Snapshot: handleSystemStop nulls `handle` from a collector
        // coroutine, so a double-deref here could NPE between check and
        // use (AUDIT-2026-06 fix).
        val existing = stateStore.currentHotspot()
        if (existing != null) {
            ctx.logger.debug("provisioning: startLocalNetwork called while already running")
            val read = diagnostics.readHotspotCredentials(existing)
            val failure = read.exceptionOrNull()
            // Inspection of an already-published hotspot does not transfer or
            // destroy its ownership. stop/close still releases the reservation.
            val result = if (failure != null) {
                val error = diagnostics.mapStartException(failure)
                stateStore.emitEventIfOpen(NetworkProvisioningEvent.Failed(error))
                LocalNetworkResult.Failed(error)
            } else {
                buildStartedResult(read.getOrNull())
            }
            return@withLifecycleLock if (stateStore.isClosingOrClosed()) {
                stateStore.closedLocalNetworkResult()
            } else {
                result
            }
        }
        stateStore.retryWrapperOwnedCleanup("starting a hotspot")?.let { error ->
            stateStore.commitFailedState(stateStore.hotspotOperation, error, emitEvent = true)
            return@withLifecycleLock LocalNetworkResult.Failed(error)
        }
        if (!stateStore.commitStartingHotspot(operationOwner)) {
            return@withLifecycleLock stateStore.closedLocalNetworkResult()
        }

        // Bounded: the OS callback can simply never arrive on some OEMs;
        // an unbounded suspend here held lifecycleLock forever, wedging
        // every other provisioning API (AUDIT-2026-06 fix).
        val startResult = try {
            withTimeoutOrNull(osCallbackTimeoutMs) { wifi.startLocalOnlyHotspot() }
                ?: HotspotStartResult.Failed(reasonCode = -1)
        } catch (e: CancellationException) {
            if (stateStore.isClosingOrClosed()) return@withLifecycleLock stateStore.closedLocalNetworkResult()
            stateStore.rollbackAcquisitionIfOwner(operationOwner)
            throw e
        } catch (e: Throwable) {
            val mapped = diagnostics.mapStartException(e)
            ctx.logger.warn(
                "provisioning: startLocalOnlyHotspot threw ${e::class.simpleName}: " +
                    "${e.message ?: "(no message)"} → ${mapped::class.simpleName}",
                e
            )
            if (!stateStore.commitFailedState(stateStore.hotspotOperation, mapped)) {
                return@withLifecycleLock stateStore.closedLocalNetworkResult()
            }
            return@withLifecycleLock LocalNetworkResult.Failed(mapped)
        }

        when (startResult) {
            is HotspotStartResult.CleanupPending -> {
                val err = NetworkProvisioningError.CleanupFailed(startResult.reason)
                if (!stateStore.commitFailedState(stateStore.hotspotOperation, err, emitEvent = true)) {
                    return@withLifecycleLock stateStore.closedLocalNetworkResult()
                }
                LocalNetworkResult.Failed(err)
            }
            is HotspotStartResult.Failed -> {
                val err = NetworkProvisioningError.HotspotStopped(
                    "startLocalOnlyHotspot failed (reason code ${startResult.reasonCode}: " +
                        "${diagnostics.reasonCodeName(startResult.reasonCode)})"
                )
                ctx.logger.warn("provisioning: ${err.message}")
                if (!stateStore.commitFailedState(stateStore.hotspotOperation, err)) {
                    return@withLifecycleLock stateStore.closedLocalNetworkResult()
                }
                LocalNetworkResult.Failed(err)
            }
            is HotspotStartResult.Started -> {
                val h = startResult.handle
                val publication = CompletableDeferred<Unit>()
                // Enter collection before publishing the handle. The wrapper
                // seam promises a one-shot terminal signal, but does not
                // require replay; a normally scheduled collector could miss a
                // stop emitted immediately after this operation returned.
                val watcher = stateStore.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    val reason = h.stopped.first()
                    // Replayed/immediate stops must not retire an uninstalled
                    // handle, or be followed by a successful stale publication.
                    publication.await()
                    handleSystemStop(h, reason)
                }
                var installed = false
                var published = false
                var cleanupClaimed = false
                try {
                    lifecycleHooks.afterHotspotAcquired()
                    if (!stateStore.installHotspot(h, watcher)) {
                        return@withLifecycleLock stateStore.closedLocalNetworkResult()
                    }
                    installed = true
                    val read = diagnostics.readHotspotCredentials(h)
                    val creds = read.getOrNull()
                    val credentialFailure = read.exceptionOrNull()
                    val ips = if (credentialFailure == null) diagnostics.collectInterfaceIPs() else emptyList()
                    val result = if (credentialFailure == null) {
                        buildStartedResult(creds, ips)
                    } else {
                        LocalNetworkResult.Failed(diagnostics.mapStartException(credentialFailure))
                    }
                    if (result is LocalNetworkResult.Failed) {
                        cleanupClaimed = stateStore.claimHotspot(h)
                        val cleanupFailure = if (cleanupClaimed) {
                            stateStore.closeHotspotOrRetain(h, "failed hotspot start")
                        } else {
                            null
                        }
                        val failureResult = cleanupFailure?.let {
                            LocalNetworkResult.Failed(
                                NetworkProvisioningError.CleanupFailed(
                                    "hotspot start failed and its reservation could not be released",
                                    it
                                )
                            )
                        } ?: result
                        if (!stateStore.commitFailedState(
                                stateStore.hotspotOperation,
                                failureResult.error,
                                emitEvent = true
                            )
                        ) {
                            return@withLifecycleLock stateStore.closedLocalNetworkResult()
                        }
                        return@withLifecycleLock failureResult
                    }
                    if (!stateStore.commitHotspotStarted(h, creds, ips)) {
                        return@withLifecycleLock stateStore.closedLocalNetworkResult()
                    }
                    published = true
                    publication.complete(Unit)
                    result
                } finally {
                    if (!published && !cleanupClaimed) {
                        val operationOwnsCleanup = if (installed) stateStore.claimHotspot(h) else true
                        watcher.cancel()
                        if (operationOwnsCleanup) {
                            stateStore.closeHotspotOrRetain(h, "unpublished hotspot result")
                        }
                    }
                }
            }
        }
    }

    private suspend fun buildStartedResult(
        credentials: WifiCredentials?,
        hosts: List<String>? = null
    ): LocalNetworkResult {
        val info = diagnostics.buildManualInfo(hosts)
        return if (credentials != null && credentials.ssid != null) {
            LocalNetworkResult.Started(credentials = credentials, manualConnectionInfo = info)
        } else if (info != null) {
            // No usable credentials were exposed, but the hotspot is up.
            // This returned-null path does not swallow a thrown permission failure.
            LocalNetworkResult.StartedWithoutCredentials(manualConnectionInfo = info)
        } else {
            // No creds AND no manual info — the only honest answer is Failed.
            val err = NetworkProvisioningError.HotspotStopped(
                "Hotspot started but neither credentials nor manualConnectionInfo are available."
            )
            LocalNetworkResult.Failed(err)
        }
    }

    private suspend fun handleSystemStop(firing: HotspotHandle, reason: HotspotStopReason) {
        val cleanupToken = stateStore.beginHotspotSystemStop(firing, reason) ?: return
        lifecycleHooks.beforeHotspotSystemStopCleanup()
        stateStore.withLifecycleLock {
            if (!stateStore.claimRetainedHotspot(firing, cleanupToken)) return@withLifecycleLock
            stateStore.closeHotspotOrRetain(firing, "system hotspot stop")?.let { failure ->
                stateStore.publishResourceFailure(
                    firing,
                    NetworkProvisioningError.CleanupFailed(
                        "hotspot stopped but its reservation could not be cleaned up",
                        failure
                    )
                )
            }
        }
        lifecycleHooks.afterHotspotSystemStopCleanup()
    }
}
