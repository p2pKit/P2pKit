package dev.p2pkit.core.internal

import dev.p2pkit.core.FileTransferFailureKind
import dev.p2pkit.core.FileTransferPhase
import dev.p2pkit.core.Retryability
import dev.p2pkit.core.protocol.FileResultCode
import dev.p2pkit.core.protocol.SecureFileResult
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.acceptedIdleTimeoutMillis
import dev.p2pkit.core.transfer.acceptedOverallTimeoutMillis
import dev.p2pkit.core.transfer.commitTimeoutMillis
import dev.p2pkit.core.transfer.outgoingOfferWatchdogMillis
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Offer, streaming idle/overall, and commit watchdogs for [FileTransferDispatcher].
 */
internal class FileTransferWatchdogs(
    private val dispatcher: FileTransferDispatcher
) {
    internal suspend fun armOutgoingOverallDeadline(entry: OutgoingEntry): Boolean {
        val timer = dispatcher.scope.launch(start = CoroutineStart.LAZY) {
            delay(dispatcher.config.acceptedOverallTimeoutMillis)
            timeoutOutgoingStreaming(entry, requiredIdleGeneration = null, kind = "overall")
        }
        val installed = dispatcher.lock.withLock {
            if (dispatcher.outgoing[entry.handle.transferId] === entry &&
                entry.phase == OutgoingPhase.STREAMING
            ) {
                entry.overallTimer = timer
                true
            } else {
                false
            }
        }
        if (installed) timer.start() else timer.cancel()
        return installed
    }

    internal suspend fun armOutgoingIdleDeadline(entry: OutgoingEntry): Boolean {
        var timer: Job? = null
        val installed = dispatcher.lock.withLock {
            if (dispatcher.outgoing[entry.handle.transferId] !== entry ||
                entry.phase != OutgoingPhase.STREAMING
            ) {
                false
            } else {
                val generation = ++entry.idleGeneration
                entry.lastIdleActivityMillis = dispatcher.monotonicClock()
                entry.idleActivityGen = generation
                timer = launchIdleWatchdog(
                    timeoutMillis = dispatcher.config.acceptedIdleTimeoutMillis,
                    readGeneration = { entry.idleActivityGen },
                    readLastActivityMillis = { entry.lastIdleActivityMillis },
                    onIdleTimeout = { timeoutOutgoingStreaming(entry, generation, "idle") }
                )
                entry.timer = timer
                true
            }
        }
        if (installed) checkNotNull(timer).start() else timer?.cancel()
        return installed
    }

    internal fun rearmOutgoingIdleDeadline(entry: OutgoingEntry) {
        entry.lastIdleActivityMillis = dispatcher.monotonicClock()
        entry.idleActivityGen = entry.idleActivityGen + 1L
    }

    private suspend fun timeoutOutgoingStreaming(
        entry: OutgoingEntry,
        requiredIdleGeneration: Long?,
        kind: String
    ) {
        val removed = dispatcher.lock.withLock {
            val current = dispatcher.outgoing[entry.handle.transferId]
            if (current !== entry || current.phase != OutgoingPhase.STREAMING) return
            if (requiredIdleGeneration != null &&
                current.idleGeneration != requiredIdleGeneration
            ) {
                return
            }
            dispatcher.outgoing.remove(entry.handle.transferId)
            current
        }
        withContext(NonCancellable) {
            removed.cancelJobs()
            val error = fileFailure(
                kind = FileTransferFailureKind.TIMEOUT,
                phase = FileTransferPhase.SEND,
                retryability = Retryability.RETRY_NEW_SESSION,
                transferId = removed.handle.transferId,
                reason = "$kind outgoing transfer timeout after " +
                    (if (kind == "idle") {
                        dispatcher.config.acceptedIdleTimeoutMillis
                    } else {
                        dispatcher.config.acceptedOverallTimeoutMillis
                    }) + "ms"
            )
            val resources = removed.handle.transitionTerminalWithoutCleanup(
                FileTransferState.Failed(error)
            )
            resources?.source?.let { source ->
                dispatcher.launchIndependentCleanup {
                    dispatcher.cleanupOutgoingSource(
                        source,
                        "$kind-timeout outgoing transfer ${removed.handle.transferId}"
                    )
                }
            }
            dispatcher.wire.sendCleanupBestEffort(
                "$kind-timeout terminal for ${removed.handle.transferId}",
                removed.writeEpoch
            ) { connection ->
                if (removed.handle.expectedDigest != null) {
                    dispatcher.protocol.sendFileResult(
                        connection,
                        SecureFileResult(
                            removed.handle.transferId,
                            FileResultCode.TIMEOUT,
                            FileTransferPhase.SEND,
                            "$kind outgoing transfer timeout"
                        )
                    )
                } else {
                    dispatcher.protocol.sendFileCancel(
                        connection,
                        removed.handle.transferId,
                        "$kind outgoing transfer timeout"
                    )
                }
            }
        }
    }

    internal suspend fun armOutgoingCommitWatchdog(entry: OutgoingEntry) {
        val job = dispatcher.scope.launch(start = CoroutineStart.LAZY) {
            delay(dispatcher.config.commitTimeoutMillis)
            val removed = dispatcher.lock.withLock {
                val current = dispatcher.outgoing[entry.handle.transferId]
                if (current !== entry || current.phase != OutgoingPhase.COMMIT_WAIT) return@launch
                dispatcher.outgoing.remove(entry.handle.transferId)
                current
            }
            withContext(NonCancellable) {
                removed.cancelJobs()
                dispatcher.terminalizeOutgoing(
                    removed,
                    FileTransferState.Failed(
                        fileFailure(
                            FileTransferFailureKind.TIMEOUT,
                            FileTransferPhase.DURABLE_COMMIT,
                            Retryability.RETRY_NEW_SESSION,
                            removed.handle.transferId,
                            "FILE_COMMIT not received within ${dispatcher.config.commitTimeoutMillis}ms"
                        )
                    ),
                    "commit-timeout outgoing transfer ${removed.handle.transferId}"
                )
            }
        }
        val installed = dispatcher.lock.withLock {
            if (dispatcher.outgoing[entry.handle.transferId] === entry && entry.phase == OutgoingPhase.COMMIT_WAIT) {
                entry.timer = job
                true
            } else false
        }
        if (installed) job.start() else job.cancel()
    }

    internal suspend fun armOutgoingOfferWatchdog(entry: OutgoingEntry) {
        val job = dispatcher.scope.launch(start = CoroutineStart.LAZY) {
            delay(dispatcher.config.outgoingOfferWatchdogMillis)
            handleOutgoingOfferWatchdog(entry)
        }
        val installed = dispatcher.lock.withLock {
            if (dispatcher.outgoing[entry.handle.transferId] === entry && entry.phase == OutgoingPhase.OFFERED) {
                entry.timer = job
                true
            } else {
                false
            }
        }
        if (installed) job.start() else job.cancel()
    }

    private suspend fun handleOutgoingOfferWatchdog(entry: OutgoingEntry) {
        val removed = dispatcher.lock.withLock {
            val current = dispatcher.outgoing[entry.handle.transferId]
            if (current !== entry || current.phase != OutgoingPhase.OFFERED) return
            dispatcher.outgoing.remove(entry.handle.transferId)
            current
        }
        withContext(NonCancellable) {
            removed.cancelJobs()
            dispatcher.terminalizeOutgoing(
                removed,
                FileTransferState.Failed(
                    fileFailure(
                        kind = FileTransferFailureKind.TIMEOUT,
                        phase = FileTransferPhase.OFFER,
                        retryability = Retryability.RETRY_SAME_SESSION,
                        transferId = entry.handle.transferId,
                        reason = "offer response not received within ${dispatcher.config.outgoingOfferWatchdogMillis}ms"
                    )
                ),
                "offer-timeout outgoing transfer ${entry.handle.transferId}"
            )
            dispatcher.wire.sendCleanupBestEffort(
                "offer-watchdog FILE_CANCEL for ${entry.handle.transferId}",
                entry.writeEpoch
            ) { connection ->
                dispatcher.protocol.sendFileCancel(
                    connection,
                    entry.handle.transferId,
                    "offer response timeout"
                )
            }
        }
    }

    internal suspend fun armIncomingOfferTimer(entry: IncomingEntry) {
        val job = dispatcher.scope.launch(start = CoroutineStart.LAZY) {
            delay(dispatcher.config.offerTimeoutMillis)
            autoRejectIncoming(entry)
        }
        val installed = dispatcher.lock.withLock {
            if (dispatcher.incoming[entry.session.transferId] === entry && entry.phase == IncomingPhase.OFFERED) {
                entry.offerTimer = job
                true
            } else {
                false
            }
        }
        if (installed) job.start() else job.cancel()
    }

    private suspend fun autoRejectIncoming(entry: IncomingEntry) {
        val response = IncomingTerminalResponse.Reject("timeout")
        val removed = dispatcher.lock.withLock {
            val current = dispatcher.incoming[entry.session.transferId]
            if (current !== entry || current.phase != IncomingPhase.OFFERED) return
            dispatcher.removeIncomingLocked(current, response)
        }
        withContext(NonCancellable) {
            removed.cancelJobs()
            dispatcher.terminalizeIncoming(removed, FileTransferState.Rejected("timeout"))
            dispatcher.wire.sendIncomingTerminalResponse(
                transferId = entry.session.transferId,
                response = response,
                expectedEpoch = entry.writeEpoch,
                label = "timeout FILE_REJECT"
            )
        }
    }

    internal suspend fun armAcceptedDeadlines(entry: IncomingEntry) {
        var idle: Job? = null
        var overall: Job? = null
        val installed = dispatcher.lock.withLock {
            if (dispatcher.incoming[entry.session.transferId] !== entry || entry.phase != IncomingPhase.ACCEPTED) {
                false
            } else {
                val idleGeneration = ++entry.idleGeneration
                idle = newIdleTimer(entry, idleGeneration)
                overall = dispatcher.scope.launch(start = CoroutineStart.LAZY) {
                    delay(dispatcher.config.acceptedOverallTimeoutMillis)
                    timeoutAcceptedIncoming(entry, null, "overall")
                }
                entry.idleTimer = idle
                entry.overallTimer = overall
                true
            }
        }
        if (installed) {
            checkNotNull(idle).start()
            checkNotNull(overall).start()
        } else {
            idle?.cancel()
            overall?.cancel()
        }
    }

    internal fun rearmIncomingIdleDeadline(entry: IncomingEntry) {
        entry.lastIdleActivityMillis = dispatcher.monotonicClock()
        entry.idleActivityGen = entry.idleActivityGen + 1L
    }

    private fun newIdleTimer(entry: IncomingEntry, generation: Long): Job {
        entry.lastIdleActivityMillis = dispatcher.monotonicClock()
        entry.idleActivityGen = generation
        return launchIdleWatchdog(
            timeoutMillis = dispatcher.config.acceptedIdleTimeoutMillis,
            readGeneration = { entry.idleActivityGen },
            readLastActivityMillis = { entry.lastIdleActivityMillis },
            onIdleTimeout = { timeoutAcceptedIncoming(entry, generation, "idle") }
        )
    }

    private fun launchIdleWatchdog(
        timeoutMillis: Long,
        readGeneration: () -> Long,
        readLastActivityMillis: () -> Long,
        onIdleTimeout: suspend () -> Unit,
    ): Job = dispatcher.scope.launch(start = CoroutineStart.LAZY) {
        // Capture generation BEFORE reading lastActivityMillis / entering delay so
        // concurrent activity between computing `remaining` and sleeping cannot pin
        // `observedGen` to the new generation while sleeping the older, shorter slice.
        var observedGen = readGeneration()
        var remaining = timeoutMillis
        while (true) {
            delay(remaining)
            val currentGen = readGeneration()
            if (currentGen == observedGen) {
                onIdleTimeout()
                return@launch
            }
            observedGen = currentGen
            val elapsed = (dispatcher.monotonicClock() - readLastActivityMillis()).coerceAtLeast(0L)
            if (elapsed >= timeoutMillis) {
                onIdleTimeout()
                return@launch
            }
            remaining = timeoutMillis - elapsed
        }
    }

    internal suspend fun timeoutAcceptedIncoming(
        entry: IncomingEntry,
        requiredIdleGeneration: Long?,
        kind: String
    ) {
        val response = if (entry.secureOffer != null) {
            IncomingTerminalResponse.Result(
                SecureFileResult(
                    entry.session.transferId,
                    FileResultCode.TIMEOUT,
                    FileTransferPhase.RECEIVE,
                    "$kind transfer timeout"
                )
            )
        } else {
            IncomingTerminalResponse.Cancel("$kind transfer timeout")
        }
        val removed = dispatcher.lock.withLock {
            val current = dispatcher.incoming[entry.session.transferId]
            val phaseAllowed = current?.phase == IncomingPhase.ACCEPTED ||
                (requiredIdleGeneration == null && current?.phase == IncomingPhase.ACCEPTING)
            if (current !== entry || !phaseAllowed) return
            if (requiredIdleGeneration != null && current.idleGeneration != requiredIdleGeneration) return
            dispatcher.removeIncomingLocked(current, response)
        }
        withContext(NonCancellable) {
            removed.cancelJobs()
            dispatcher.terminalizeIncoming(
                removed,
                FileTransferState.Failed(
                    fileFailure(
                        kind = FileTransferFailureKind.TIMEOUT,
                        phase = FileTransferPhase.RECEIVE,
                        retryability = Retryability.RETRY_NEW_SESSION,
                        transferId = entry.session.transferId,
                        reason = "$kind transfer timeout after " +
                            (if (kind == "idle") {
                                dispatcher.config.acceptedIdleTimeoutMillis
                            } else {
                                dispatcher.config.acceptedOverallTimeoutMillis
                            }) + "ms"
                    )
                )
            )
            dispatcher.wire.sendIncomingTerminalResponse(
                transferId = entry.session.transferId,
                response = response,
                expectedEpoch = entry.writeEpoch,
                label = "$kind-timeout terminal"
            )
        }
    }
}
