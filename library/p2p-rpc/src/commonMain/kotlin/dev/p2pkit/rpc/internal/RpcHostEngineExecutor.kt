package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.rpc.RpcAuthorizationOperation
import dev.p2pkit.rpc.RpcCallContext
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import dev.p2pkit.rpc.RpcRequestId
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** Handler execution, queued-call cancellation, and terminal result finalization for [RpcHostEngine]. */
internal class RpcHostEngineExecutor(
    private val scope: CoroutineScope,
    private val store: RpcHostEngineRecordStore,
    private val authorizer: RpcHostEngineAuthorizer,
    private val transport: RpcHostEngineTransport,
    private val budget: PayloadBudget,
    private val clock: RpcClock,
    private val trusted: (PeerFingerprint) -> Boolean,
    private val incarnation: String,
) {
    @OptIn(DelicateCoroutinesApi::class)
    internal fun launchRecord(record: RpcHostEngineRecord) {
        // Admission already owns a dedup record and leases. ATOMIC guarantees their finally cleanup
        // even when cancellation wins before dispatch; ensureActive prevents a cancelled handler start.
        val job = scope.launch(start = CoroutineStart.ATOMIC) {
            var terminal: WireMessage? = null
            var encoded: EncodedReply? = null
            var escaped: Throwable? = null
            try {
                currentCoroutineContext().ensureActive()
                if (record.cancelRequested.value) throw CancellationException("RPC cancellation requested")
                val remaining = record.deadline - clock.now()
                if (remaining <= 0) {
                    terminal = store.response(record, WireKind.Failure, code = WireFailure.DeadlineBeforeStart.code)
                } else {
                    val result = withTimeout(remaining) {
                        record.procedure.execute(
                            record.authorizationScope?.let {
                                RpcCallContext(
                                    record.identity, RpcRequestId(record.key.id), remaining,
                                    incarnation, record.observationId, it, checkNotNull(record.physicalSession),
                                )
                            } ?: RpcCallContext(
                                record.identity, RpcRequestId(record.key.id), remaining,
                                incarnation, record.observationId,
                            ),
                            record.request,
                            budget,
                            record.decodeAllowance,
                            record.resultAllowance,
                        ) {
                            val captured = record.authorizationScope
                            if (captured != null && !authorizer.allowedRecord(
                                    record, checkNotNull(record.physicalSession),
                                    RpcAuthorizationOperation.Execute, record.deadline - clock.now(),
                                )
                            ) throw RpcFailure(RpcFailureKind.Unauthorized, RpcFailurePhase.Admission)
                            val executionContext = currentCoroutineContext()
                            val begin: () -> Boolean = {
                                executionContext.ensureActive()
                                if (!trusted(record.key.peer) || record.cancelRequested.value) false else {
                                    record.executionBegan.value = true
                                    true
                                }
                            }
                            val began = if (captured == null) begin() else captured.session.commit(begin)
                            if (!began) throw CancellationException("RPC admission revoked or cancelled")
                        }.also { encoded = it }
                    }
                    terminal = store.response(record, result.kind, body = result.body)
                }
            } catch (_: TimeoutCancellationException) {
                terminal = store.response(
                    record, WireKind.Failure,
                    code = if (record.executionBegan.value) {
                        WireFailure.Deadline.code
                    } else {
                        WireFailure.DeadlineBeforeStart.code
                    },
                )
            } catch (_: CancellationException) {
                terminal = store.response(
                    record, WireKind.Failure,
                    code = if (record.executionBegan.value) {
                        WireFailure.Cancelled.code
                    } else {
                        WireFailure.CancelledBeforeStart.code
                    },
                )
            } catch (failure: Exception) {
                terminal = store.response(
                    record, WireKind.Failure,
                    code = when {
                        record.executionBegan.value -> WireFailure.HandlerFailed.code
                        failure is RpcFailure && failure.kind == RpcFailureKind.Unauthorized ->
                            WireFailure.AccessRevoked.code
                        else -> WireFailure.InvalidPayload.code
                    },
                )
            } catch (failure: Throwable) {
                escaped = failure
                throw failure
            } finally {
                // Prompt cancellation may discard a successfully encoded return value at withTimeout's boundary.
                encoded?.takeIf { terminal?.body !== it.body }?.body?.release()
                // Non-cooperative handlers keep their slot until this finally REALLY runs.
                try {
                    withContext(NonCancellable) {
                        finish(
                            record,
                            terminal ?: store.response(record, WireKind.Failure, code = WireFailure.HandlerFailed.code),
                        )
                    }
                } catch (failure: Throwable) {
                    val original = escaped
                    if (original == null) throw failure
                    // A result-authorizer Error must not replace the handler's original Error.
                    if (failure !== original) original.addSuppressed(failure)
                }
            }
        }
        record.job.value = job
        if (record.cancelRequested.value) job.cancel()
    }

    internal suspend fun completeQueued(record: RpcHostEngineRecord, reason: WireFailure) {
        if (store.claimQueuedForCompletion(record)) {
            withContext(NonCancellable) {
                finish(record, store.response(record, WireKind.Failure, code = reason.code), authorizeResult = false)
            }
        }
    }

    private suspend fun finish(
        record: RpcHostEngineRecord,
        terminal: WireMessage,
        authorizeResult: Boolean = true,
    ) {
        var authorizationFailure: Throwable? = null
        try {
            // Returning cached or new results requires current application authorization, not only transport trust.
            // A closing host will never deliver replies, so readyTrustedLink returns null and skips authorization.
            val candidate = store.readyTrustedLink(record.key.peer)
            val authorized = candidate != null && try {
                if (record.authorizationScope != null) {
                    authorizer.allowedRecord(
                        record, candidate.physicalSession, authorizer.disclosureOperation(terminal.kind),
                    )
                } else if (authorizeResult) {
                    authorizer.allowed(record.procedure, candidate)
                } else {
                    trusted(record.key.peer)
                }
            } catch (_: CancellationException) {
                false
            } catch (failure: Throwable) {
                // Deny delivery, but finish the owned execution before propagating the original Error.
                authorizationFailure = failure
                false
            }
            val transition = store.completeRecord(record, terminal, authorized, trusted) ?: return
            transition.first?.let(::launchRecord)
            if (transition.second) {
                candidate?.let {
                    transport.send(it, terminal, record.procedure, record.authorizationScope, record.physicalSession)
                }
            }
            authorizationFailure?.let { throw it }
        } finally {
            terminal.release()
            store.publishRetainedBytes()
        }
    }
}
