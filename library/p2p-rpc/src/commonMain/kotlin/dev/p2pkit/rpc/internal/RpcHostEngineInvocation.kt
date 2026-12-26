package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.security.payloadSha256
import dev.p2pkit.rpc.RpcAuthorizationOperation
import dev.p2pkit.rpc.RpcAuthorizationScope
import dev.p2pkit.rpc.RpcRetrySafety
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** Handles inbound Invoke, Status, Cancel, and Receipt admission and routing for [RpcHostEngine]. */
internal class RpcHostEngineInvocation(
    private val procedures: Map<String, RegisteredProcedure>,
    private val budget: PayloadBudget,
    private val clock: RpcClock,
    private val trusted: (PeerFingerprint) -> Boolean,
    private val store: RpcHostEngineRecordStore,
    private val authorizer: RpcHostEngineAuthorizer,
    private val transport: RpcHostEngineTransport,
    private val executor: RpcHostEngineExecutor,
) {
    internal suspend fun invoke(link: RpcLink, message: WireMessage, pin: PeerFingerprint) {
        val physicalSession = link.physicalSession // Capture before any lock or application suspension.
        val firstDeadline = clock.now() + message.budgetMillis
        val body = checkNotNull(message.body)
        val digest = payloadSha256(body.bytes)
        // Check ID reuse before schema/size/refusal paths. An altered duplicate must never be
        // described as a definitely-not-executed new request when the original may be running.
        val original = store.findRecordExpiring(pin, message.id)
        if (original != null && !store.matches(original, message, digest)) transport.protocolFailure(link)
        val procedure = procedures[message.key]
        if (procedure == null) {
            transport.refuse(link, message, WireFailure.UnknownProcedure)
            return
        }
        if (procedure.scoped && original != null) {
            scopedDuplicate(link, message, original, firstDeadline)
            return
        }
        var authorizationScope: RpcAuthorizationScope? = null
        if (procedure.scoped) {
            if (body.size > procedure.requestLimit) {
                transport.refuse(link, message, WireFailure.InvalidPayload)
                return
            }
            if (message.code == 1 && procedure.retrySafety != RpcRetrySafety.Idempotent) {
                // Retry flags are not part of the logical request digest. An ordinary invocation
                // can admit this same ID/body after the snapshot, so refuse without claiming rollback.
                transport.refuse(link, message, WireFailure.AccessRevoked)
                return
            }
            authorizationScope = authorizer.authenticate(
                procedure, link, pin, physicalSession, body, budget, firstDeadline - clock.now(),
            )
            val captured = authorizationScope
            if (captured == null || captured.session.peer != pin || !authorizer.allowedScope(
                    procedure, link.identity, message.id, captured, RpcAuthorizationOperation.Invoke,
                    physicalSession, physicalSession, firstDeadline - clock.now(),
                )
            ) {
                // Authentication may have suspended while another invocation admitted this ID.
                // Never turn an existing/ambiguous execution into a definitely-not-started refusal.
                val raced = store.findRecord(pin, message.id)
                if (raced != null) {
                    if (!store.matches(raced, message, digest)) transport.protocolFailure(link)
                    scopedDuplicate(link, message, raced, firstDeadline)
                } else {
                    transport.refuse(
                        link, message, WireFailure.AccessRevoked,
                        procedure, captured?.takeIf { it.session.peer == pin }, physicalSession,
                    )
                }
                return
            }
        } else if (!authorizer.allowed(procedure, link, firstDeadline - clock.now())) {
            val existing = original != null || store.hasRecord(pin, message.id)
            transport.refuse(
                link, message,
                when {
                    existing -> WireFailure.AccessRevoked
                    clock.now() >= firstDeadline -> WireFailure.DeadlineBeforeStart
                    else -> WireFailure.Unauthorized
                },
            )
            return
        }
        if (!procedure.scoped) {
            when (val lookup = store.lookupLegacyDuplicate(pin, message, digest)) {
                RpcHostEngineRecordStore.LegacyDuplicateLookup.Absent -> Unit
                RpcHostEngineRecordStore.LegacyDuplicateLookup.Mismatch -> transport.protocolFailure(link)
                is RpcHostEngineRecordStore.LegacyDuplicateLookup.Hit -> {
                    transport.sendOwned(link, lookup.response)
                    return
                }
            }
        }
        // Scoped routes already rejected this flag before authentication; this is the legacy guard.
        if (!procedure.scoped && message.code == 1 && procedure.retrySafety != RpcRetrySafety.Idempotent) {
            transport.refuse(link, message, WireFailure.InvalidPayload)
            return
        }
        if (clock.now() >= firstDeadline) {
            transport.refuse(
                link, message,
                if (procedure.scoped) WireFailure.AccessRevoked else WireFailure.DeadlineBeforeStart,
                procedure, authorizationScope, physicalSession,
            )
            return
        }
        if (body.size > procedure.requestLimit) {
            transport.refuse(link, message, WireFailure.InvalidPayload)
            return
        }
        var duplicate: WireMessage? = null
        try {
            val outcome = withContext(NonCancellable) {
                store.admitInvoke(
                    link, message, pin, procedure, digest, body, firstDeadline,
                    authorizationScope, physicalSession, trusted,
                ).also { result ->
                    when (result) {
                        is RpcHostEngineRecordStore.AdmissionOutcome.LegacyDuplicate -> duplicate = result.response
                        is RpcHostEngineRecordStore.AdmissionOutcome.Admitted ->
                            // No gap can leave an admitted record without an owner, even if this connection closes.
                            // A queued record promoted by another completion already has THAT completion as owner.
                            result.startImmediately?.let(executor::launchRecord)
                        else -> Unit
                    }
                }
            }
            when (outcome) {
                RpcHostEngineRecordStore.AdmissionOutcome.Mismatch -> transport.protocolFailure(link)
                is RpcHostEngineRecordStore.AdmissionOutcome.ScopedDuplicate ->
                    scopedDuplicate(link, message, outcome.record, firstDeadline)
                is RpcHostEngineRecordStore.AdmissionOutcome.LegacyDuplicate ->
                    transport.send(link, outcome.response)
                RpcHostEngineRecordStore.AdmissionOutcome.ScopeRevoked -> transport.refuse(
                    link, message, WireFailure.AccessRevoked, procedure, authorizationScope, physicalSession,
                )
                RpcHostEngineRecordStore.AdmissionOutcome.DeadlineExpired -> transport.refuse(
                    link, message,
                    if (procedure.scoped) WireFailure.AccessRevoked else WireFailure.DeadlineBeforeStart,
                    procedure, authorizationScope, physicalSession,
                )
                RpcHostEngineRecordStore.AdmissionOutcome.Rejected -> transport.refuse(
                    link, message, WireFailure.Overloaded, procedure, authorizationScope, physicalSession,
                )
                is RpcHostEngineRecordStore.AdmissionOutcome.Admitted -> Unit
            }
        } finally {
            // Also covers cancellation while leaving the non-cancellable admission transaction.
            duplicate?.release()
        }
    }

    internal suspend fun control(link: RpcLink, message: WireMessage, pin: PeerFingerprint) {
        val procedure = procedures[message.key]
        if (procedure?.scoped == true) {
            scopedControl(link, message, pin, procedure)
            return
        }
        if (procedure == null || !authorizer.allowed(procedure, link)) {
            transport.refuse(link, message, WireFailure.AccessRevoked)
            return
        }
        val outcome = store.applyLegacyControl(pin, message)
        if (outcome.mismatch) transport.protocolFailure(link)
        outcome.cancel?.let {
            executor.completeQueued(it, WireFailure.CancelledBeforeStart)
            // A queued record may have become Running since the control acquired the lock.
            it.job.value?.cancel()
        }
        outcome.response?.let { transport.sendOwned(link, it) }
    }

    private suspend fun scopedDuplicate(
        link: RpcLink,
        message: WireMessage,
        record: RpcHostEngineRecord,
        deadline: Long,
    ) {
        if (!authorizer.allowedRecord(
                record, link.physicalSession, RpcAuthorizationOperation.Duplicate, deadline - clock.now(),
            )
        ) {
            transport.refuse(
                link, message, WireFailure.AccessRevoked, record.procedure,
                record.authorizationScope, record.physicalSession,
            )
            return
        }
        val snapshot = store.snapshotScopedDuplicate(record, message)
        transport.sendOwned(link, snapshot, record.procedure, record.authorizationScope, record.physicalSession)
    }

    private suspend fun scopedControl(
        link: RpcLink,
        message: WireMessage,
        pin: PeerFingerprint,
        procedure: RegisteredProcedure,
    ) {
        val record = store.findRecordExpiring(pin, message.id)
        if (record == null) {
            // Controls carry only a digest, not validated application credentials. No original
            // scope survives retention expiry: do not borrow the device's current employee.
            store.recordRefused()
            return // Silence is conservative: no original application authority exists for any disclosure.
        }
        if (!store.matches(record, message, checkNotNull(message.body).bytes)) transport.protocolFailure(link)
        val operation = when (message.kind) {
            WireKind.Status -> RpcAuthorizationOperation.Status
            WireKind.Cancel -> RpcAuthorizationOperation.Cancel
            WireKind.Receipt -> RpcAuthorizationOperation.Receipt
            else -> error("Not a control operation")
        }
        if (!authorizer.allowedRecord(record, link.physicalSession, operation)) {
            transport.refuse(
                link, message, WireFailure.AccessRevoked, procedure,
                record.authorizationScope, record.physicalSession,
            )
            return
        }
        val outcome = store.applyScopedControl(pin, message, record, trusted)
        if (!outcome.committed) {
            transport.refuse(
                link, message, WireFailure.AccessRevoked, procedure,
                record.authorizationScope, record.physicalSession,
            )
            return
        }
        if (outcome.cancel) {
            executor.completeQueued(record, WireFailure.CancelledBeforeStart)
            record.job.value?.cancel()
        }
        outcome.response?.let {
            transport.sendOwned(link, it, procedure, record.authorizationScope, record.physicalSession)
        }
    }
}
