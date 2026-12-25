package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PayloadLease
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.core.security.payloadSha256
import dev.p2pkit.rpc.RpcApplicationSession
import dev.p2pkit.rpc.RpcAuthenticationContext
import dev.p2pkit.rpc.RpcAuthorizationContext
import dev.p2pkit.rpc.RpcAuthorizationOperation
import dev.p2pkit.rpc.RpcAuthorizationScope
import dev.p2pkit.rpc.RpcCallContext
import dev.p2pkit.rpc.RpcDiagnostics
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import dev.p2pkit.rpc.RpcLimits
import dev.p2pkit.rpc.RpcNotification
import dev.p2pkit.rpc.RpcNotifyResult
import dev.p2pkit.rpc.RpcPhysicalSession
import dev.p2pkit.rpc.RpcRequestId
import dev.p2pkit.rpc.RpcRetrySafety
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/** In-memory execution/result ownership belongs to this host, never an individual connection. */
internal class RpcHostEngine(
    private val scope: CoroutineScope,
    private val procedures: Map<String, RegisteredProcedure>,
    private val limits: RpcLimits,
    val budget: PayloadBudget,
    private val clock: RpcClock,
    private val trusted: (PeerFingerprint) -> Boolean,
    val incarnation: String = newWireId(),
    requestHistoryCapacity: Int = 0,
) {
    // Host-wide notification admission stays separate from per-peer limits and inside the shared
    // body accounting. Keeping it with the existing engine avoids changing RpcHost's constructor ABI.
    val notificationBudget = PayloadBudget(if (limits.trustedClients > 128) 2L * 1_048_576 else 1L * 1_048_576)

    private data class Key(val peer: PeerFingerprint, val id: String)
    private enum class Stage { Queued, Running, Finalizing, Complete }
    private class Record(
        val key: Key,
        val identity: PeerIdentity,
        val procedure: RegisteredProcedure,
        val digest: ByteArray,
        val request: OwnedBytes,
        val decodeAllowance: PayloadLease,
        val resultAllowance: PayloadLease,
        val deadline: Long,
        val admittedAt: Long,
        var stage: Stage,
        val authorizationScope: RpcAuthorizationScope? = null,
        val authorizationAllowance: PayloadLease? = null,
        val physicalSession: RpcPhysicalSession? = null,
    ) {
        val executionBegan = MutableStateFlow(false)
        val cancelRequested = MutableStateFlow(false)
        val job = MutableStateFlow<Job?>(null)
        var observationId: Long? = null
        var completedAt: Long = 0
        var result: WireMessage? = null
        var receiptAcknowledged: Boolean = false
    }

    private val requestRecorder = RpcHostRequestRecorder(requestHistoryCapacity, budget, incarnation)
    val requests = requestRecorder.state
    private val lock = Mutex()
    private val records = mutableMapOf<Key, Record>()
    private val activeRecords = LinkedHashMap<Key, Record>()
    private val recordsPerPeer = mutableMapOf<PeerFingerprint, Int>()
    private val activePerPeer = mutableMapOf<PeerFingerprint, Int>()
    private val pending = ArrayDeque<Record>()
    private val completed = LinkedHashMap<Key, Record>()
    private val completedIdempotent = LinkedHashMap<Key, Record>()
    private val completedIdempotentPerPeer = mutableMapOf<PeerFingerprint, LinkedHashSet<Record>>()
    private val receiptedIdempotent = LinkedHashMap<Key, Record>()
    private val receiptedIdempotentPerPeer = mutableMapOf<PeerFingerprint, LinkedHashSet<Record>>()
    private val cachedBodies = LinkedHashMap<Key, Record>()
    private var cachedBytes = 0L
    private var running = 0
    private var closed = false
    private val links = mutableMapOf<PeerFingerprint, RpcLink>()
    private val ready = mutableSetOf<RpcLink>()
    private val stats = MutableStateFlow(RpcDiagnostics())
    val diagnostics: StateFlow<RpcDiagnostics> = stats.asStateFlow()
    var onPairRequest: (suspend (RpcLink, WireMessage) -> Unit)? = null

    private val sweepWake = kotlinx.coroutines.channels.Channel<Unit>(
        kotlinx.coroutines.channels.Channel.CONFLATED
    )
    private val sweeper = scope.launch {
        while (isActive) {
            val waitMs = lock.withLock { nextSweepDelayLocked() } ?: break
            if (waitMs == Long.MAX_VALUE) {
                sweepWake.receiveCatching().getOrNull() ?: break
                continue
            }
            if (waitMs > 0L) {
                withTimeoutOrNull(waitMs) { sweepWake.receiveCatching() }
            }
            sweep()
        }
    }

    private fun nextSweepDelayLocked(): Long? {
        if (closed) return null
        if (records.isEmpty()) return Long.MAX_VALUE
        val now = clock.now()
        var earliest = Long.MAX_VALUE
        cachedBodies.values.firstOrNull()?.let { record ->
            val rem = (record.completedAt + 30_000L - now).coerceAtLeast(0L)
            if (rem < earliest) earliest = rem
        }
        completed.values.firstOrNull()?.let { record ->
            val rem = (record.completedAt + 60_000L - now).coerceAtLeast(0L)
            if (rem < earliest) earliest = rem
        }
        for (record in pending) {
            val rem = (record.deadline - now).coerceAtLeast(0L)
            if (rem < earliest) earliest = rem
        }
        return earliest
    }

    fun notificationDropped() {
        stats.update { it.copy(droppedNotifications = it.droppedNotifications + 1) }
    }

    suspend fun attach(link: RpcLink) {
        val fingerprint = checkNotNull(link.identity.fingerprint)
        val (accepted, old) = lock.withLock {
            if (closed) false to null else {
                val previous = links.put(fingerprint, link)
                if (previous != null && previous !== link) ready.remove(previous)
                true to previous
            }
        }
        if (!accepted) {
            withContext(NonCancellable) { link.close() }
            throw RpcFailure(RpcFailureKind.Closed, RpcFailurePhase.Admission)
        }
        if (old != null && old !== link) {
            // Detach is already committed under lock; start closing the superseded
            // transport immediately without blocking admission if a native close suspends.
            scope.launch(start = CoroutineStart.UNDISPATCHED) {
                try { old.close() } catch (_: Exception) { /* Core retains incomplete cleanup. */ }
            }
        }
    }

    suspend fun detach(link: RpcLink) = lock.withLock {
        val pin = link.identity.fingerprint
        if (links[pin] === link) links.remove(pin)
        ready.remove(link)
    }

    suspend fun onMessage(link: RpcLink, message: WireMessage) {
        val pin = checkNotNull(link.identity.fingerprint)
        if (message.kind == WireKind.Hello) {
            val permitted = lock.withLock {
                val permitted = !closed && links[pin] === link &&
                    (link.admission == PeerAdmission.EnrollmentOnly || trusted(pin))
                // Admission and readiness are one transaction: detach/replacement must not be
                // followed by an old HELLO resurrecting an unreachable ready-link reference.
                if (permitted) ready.add(link)
                permitted
            }
            if (!permitted) { link.close(); return }
            send(link, WireMessage(WireKind.Ready, message.id, incarnation,
                code = if (link.admission == PeerAdmission.Trusted) 1 else 2))
            return
        }
        if (!lock.withLock { link in ready && links[pin] === link && !closed }) protocolFailure(link)
        if (message.incarnation != incarnation) {
            if (message.name.isNotEmpty()) refuse(link, message, WireFailure.HostRestarted) else link.close()
            return
        }
        if (message.kind == WireKind.PairRequest || message.kind == WireKind.RequestApproval) {
            onPairRequest?.invoke(link, message) ?: protocolFailure(link)
            return
        }
        if (link.admission != PeerAdmission.Trusted || !trusted(pin)) {
            link.close()
            return
        }
        when (message.kind) {
            WireKind.Invoke -> invoke(link, message, pin)
            WireKind.Status, WireKind.Cancel, WireKind.Receipt -> control(link, message, pin)
            else -> protocolFailure(link)
        }
    }

    private suspend fun allowed(
        procedure: RegisteredProcedure, link: RpcLink, remainingMillis: Long = AUTHORIZATION_TIMEOUT_MILLIS,
    ): Boolean {
        val pin = link.identity.fingerprint ?: return false
        if (!trusted(pin) || remainingMillis <= 0) return false
        return try {
            // Also applies during NonCancellable result finalization: an otherwise cooperative
            // authorizer must not hold execution slots/leases forever after the handler exits.
            withTimeoutOrNull(minOf(remainingMillis, AUTHORIZATION_TIMEOUT_MILLIS)) {
                procedure.authorize(link.identity) && trusted(pin)
            } == true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) { false }
    }

    private suspend fun allowedScope(
        procedure: RegisteredProcedure,
        identity: PeerIdentity,
        requestId: String,
        authorizationScope: RpcAuthorizationScope,
        operation: RpcAuthorizationOperation,
        originalPhysicalSession: RpcPhysicalSession?,
        physicalSession: RpcPhysicalSession,
        remainingMillis: Long = AUTHORIZATION_TIMEOUT_MILLIS,
    ): Boolean {
        val pin = identity.fingerprint ?: return false
        if (!procedure.scoped || authorizationScope.session.peer != pin || !trusted(pin) ||
            !authorizationScope.session.isActive || remainingMillis <= 0
        ) return false
        return try {
            withTimeoutOrNull(minOf(remainingMillis, AUTHORIZATION_TIMEOUT_MILLIS)) {
                procedure.authorize(RpcAuthorizationContext(identity, RpcRequestId(requestId),
                    procedure.name, procedure.version, incarnation, authorizationScope, operation,
                    originalPhysicalSession, physicalSession)) &&
                    trusted(pin) && authorizationScope.session.isActive
            } == true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) { false }
    }

    private suspend fun allowedRecord(
        record: Record, physicalSession: RpcPhysicalSession, operation: RpcAuthorizationOperation,
        remainingMillis: Long = AUTHORIZATION_TIMEOUT_MILLIS,
    ): Boolean = record.authorizationScope?.let {
        allowedScope(record.procedure, physicalSession.peer, record.key.id, it, operation,
            record.physicalSession, physicalSession, remainingMillis)
    } ?: error("Scoped authorization requires original facts")

    private suspend fun scopedDuplicate(link: RpcLink, message: WireMessage, record: Record, deadline: Long) {
        if (!allowedRecord(record, link.physicalSession, RpcAuthorizationOperation.Duplicate, deadline - clock.now())) {
            refuse(link, message, WireFailure.AccessRevoked, record.procedure,
                record.authorizationScope, record.physicalSession)
            return
        }
        val snapshot = lock.withLock {
            stats.update { it.copy(duplicateRequests = it.duplicateRequests + 1) }
            if (records[record.key] === record) snapshotResult(record) else failure(message, WireFailure.UnknownOutcome)
        }
        sendOwned(link, snapshot, record.procedure, record.authorizationScope, record.physicalSession)
    }

    private suspend fun invoke(link: RpcLink, message: WireMessage, pin: PeerFingerprint) {
        val physicalSession = link.physicalSession // Capture before any lock or application suspension.
        val firstDeadline = clock.now() + message.budgetMillis
        val body = checkNotNull(message.body)
        val digest = payloadSha256(body.bytes)
        // Check ID reuse before schema/size/refusal paths. An altered duplicate must never be
        // described as a definitely-not-executed new request when the original may be running.
        val original = lock.withLock {
            expireLocked(HOT_PATH_EXPIRE_BATCH)
            records[Key(pin, message.id)]
        }
        if (original != null && !matches(original, message, digest)) protocolFailure(link)
        val procedure = procedures[message.key]
        if (procedure == null) { refuse(link, message, WireFailure.UnknownProcedure); return }
        if (procedure.scoped && original != null) {
            scopedDuplicate(link, message, original, firstDeadline)
            return
        }
        var authorizationScope: RpcAuthorizationScope? = null
        if (procedure.scoped) {
            if (body.size > procedure.requestLimit) { refuse(link, message, WireFailure.InvalidPayload); return }
            if (message.code == 1 && procedure.retrySafety != RpcRetrySafety.Idempotent) {
                // Retry flags are not part of the logical request digest. An ordinary invocation
                // can admit this same ID/body after the snapshot, so refuse without claiming rollback.
                refuse(link, message, WireFailure.AccessRevoked)
                return
            }
            authorizationScope = try {
                if (!trusted(pin) || firstDeadline <= clock.now()) null else
                    withTimeoutOrNull(minOf(firstDeadline - clock.now(), AUTHORIZATION_TIMEOUT_MILLIS)) {
                        procedure.authenticate(RpcAuthenticationContext(link.identity, physicalSession), body, budget)
                    }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) { null }
            val captured = authorizationScope
            if (captured == null || captured.session.peer != pin || !allowedScope(
                    procedure, link.identity, message.id, captured, RpcAuthorizationOperation.Invoke,
                    physicalSession, physicalSession, firstDeadline - clock.now(),
                )
            ) {
                // Authentication may have suspended while another invocation admitted this ID.
                // Never turn an existing/ambiguous execution into a definitely-not-started refusal.
                val raced = lock.withLock { records[Key(pin, message.id)] }
                if (raced != null) {
                    if (!matches(raced, message, digest)) protocolFailure(link)
                    scopedDuplicate(link, message, raced, firstDeadline)
                } else refuse(link, message, WireFailure.AccessRevoked,
                    procedure, captured?.takeIf { it.session.peer == pin }, physicalSession)
                return
            }
        } else if (!allowed(procedure, link, firstDeadline - clock.now())) {
            val existing = original != null || lock.withLock { Key(pin, message.id) in records }
            refuse(link, message, when {
                existing -> WireFailure.AccessRevoked
                clock.now() >= firstDeadline -> WireFailure.DeadlineBeforeStart
                else -> WireFailure.Unauthorized
            })
            return
        }
        var altered = false
        val retained = if (procedure.scoped) null else lock.withLock {
            records[Key(pin, message.id)]?.let { record ->
                if (!matches(record, message, digest)) {
                    altered = true
                    return@let null
                }
                stats.update { it.copy(duplicateRequests = it.duplicateRequests + 1) }
                snapshotResult(record)
            }
        }
        if (altered) protocolFailure(link)
        if (retained != null) {
            sendOwned(link, retained)
            return
        }
        // Scoped routes already rejected this flag before authentication; this is the legacy guard.
        if (!procedure.scoped && message.code == 1 && procedure.retrySafety != RpcRetrySafety.Idempotent) {
            refuse(link, message, WireFailure.InvalidPayload)
            return
        }
        if (clock.now() >= firstDeadline) {
            refuse(link, message, if (procedure.scoped) WireFailure.AccessRevoked else WireFailure.DeadlineBeforeStart,
                procedure, authorizationScope, physicalSession)
            return
        }
        if (body.size > procedure.requestLimit) { refuse(link, message, WireFailure.InvalidPayload); return }
        var duplicate: WireMessage? = null
        var rejected = false
        var startImmediately: Record? = null
        var mismatch = false
        var racedOriginal: Record? = null
        var scopeRevoked = false
        var deadlineExpired = false
        try {
            withContext(NonCancellable) {
                lock.withLock {
                    expireLocked(HOT_PATH_EXPIRE_BATCH)
                    val key = Key(pin, message.id)
                    val existing = records[key]
                    if (existing != null) {
                        mismatch = !matches(existing, message, digest)
                        if (!mismatch) {
                            if (procedure.scoped) racedOriginal = existing else {
                                duplicate = snapshotResult(existing)
                                stats.update { it.copy(duplicateRequests = it.duplicateRequests + 1) }
                            }
                        }
                        return@withLock
                    }
                    val admit: () -> Boolean = admit@{
                        if (clock.now() >= firstDeadline) { deadlineExpired = true; return@admit false }
                        if (closed || !trusted(pin) || (activePerPeer[pin] ?: 0) >= limits.callsPerClient ||
                            (running >= limits.runningCalls && pending.size >= limits.queuedCalls)
                        ) { rejected = true; return@admit false }
                        // Under capacity pressure, reclaim already-completed Idempotent entries
                        // (preferring client-receipted ones) while strictly preserving every
                        // NonIdempotent tombstone for the full 60s replay-protection window.
                        if ((recordsPerPeer[pin] ?: 0) >= limits.recordsPerClient) {
                            evictOneCompletedIdempotentLocked(pin)
                        }
                        if (records.size >= limits.totalRecords) {
                            evictOneCompletedIdempotentLocked(null)
                        }
                        if (records.size >= limits.totalRecords ||
                            (recordsPerPeer[pin] ?: 0) >= limits.recordsPerClient
                        ) { rejected = true; return@admit false }
                        val resultBytes = RpcBodyCodec.encodingAllowance(procedure.resultLimit)
                        val decodeBytes = 4L * body.size + 32_768
                        val authorizationBytes = authorizationScope?.let {
                            512L + 2L * (it.session.principal.length + it.session.sessionId.length + it.resource.length)
                        } ?: 0L
                        reclaimResultsFor(resultBytes + decodeBytes + authorizationBytes)
                        val authorizationAllowance = if (authorizationScope == null) null else
                            budget.tryReserve(authorizationBytes)
                        val resultAllowance = budget.tryReserve(resultBytes)
                        val decodeAllowance = budget.tryReserve(decodeBytes)
                        if (resultAllowance == null || decodeAllowance == null ||
                            (authorizationScope != null && authorizationAllowance == null)
                        ) {
                            authorizationAllowance?.release()
                            resultAllowance?.release()
                            decodeAllowance?.release()
                            rejected = true
                            return@admit false
                        }
                        val stage = if (running < limits.runningCalls) Stage.Running else Stage.Queued
                        val record = Record(key, link.identity, procedure, digest, body.retain(), decodeAllowance,
                            resultAllowance, firstDeadline, clock.now(), stage, authorizationScope,
                            authorizationAllowance, physicalSession.takeIf { authorizationScope != null })
                        records[key] = record // Dedup record precedes every possible handler start.
                        activeRecords[key] = record
                        sweepWake.trySend(Unit)
                        recordsPerPeer[pin] = (recordsPerPeer[pin] ?: 0) + 1
                        activePerPeer[pin] = (activePerPeer[pin] ?: 0) + 1
                        if (stage == Stage.Running) running++ else pending.addLast(record)
                        stats.update { it.copy(acceptedCalls = it.acceptedCalls + 1) }
                        record.observationId = requestRecorder.accept(key.id, pin.value,
                            procedure.name, procedure.version, stage == Stage.Queued)
                        publishLocked()
                        if (stage == Stage.Running) startImmediately = record
                        true
                    }
                    val captured = authorizationScope
                    if (captured == null) admit() else if (!captured.session.commit(admit) &&
                        !rejected && !deadlineExpired
                    ) scopeRevoked = true
                }
                // No gap can leave an admitted record without an owner, even if this connection closes.
                // A queued record promoted by another completion already has THAT completion as owner.
                startImmediately?.let(::launchRecord)
            }
            if (mismatch) protocolFailure(link)
            racedOriginal?.let { scopedDuplicate(link, message, it, firstDeadline) }
            duplicate?.let { send(link, it) }
            if (scopeRevoked) refuse(link, message, WireFailure.AccessRevoked,
                procedure, authorizationScope, physicalSession)
            else if (deadlineExpired) refuse(link, message,
                if (procedure.scoped) WireFailure.AccessRevoked else WireFailure.DeadlineBeforeStart,
                procedure, authorizationScope, physicalSession)
            else if (rejected) refuse(link, message, WireFailure.Overloaded,
                procedure, authorizationScope, physicalSession)
        } finally {
            // Also covers cancellation while leaving the non-cancellable admission transaction.
            duplicate?.release()
        }
    }

    private suspend fun control(link: RpcLink, message: WireMessage, pin: PeerFingerprint) {
        val procedure = procedures[message.key]
        if (procedure?.scoped == true) {
            scopedControl(link, message, pin, procedure)
            return
        }
        if (procedure == null || !allowed(procedure, link)) {
            refuse(link, message, WireFailure.AccessRevoked)
            return
        }
        var mismatch = false
        var response: WireMessage? = null
        var cancel: Record? = null
        lock.withLock {
            expireLocked(HOT_PATH_EXPIRE_BATCH)
            val record = records[Key(pin, message.id)]
            if (record == null) {
                if (message.kind == WireKind.Status) response = failure(message, WireFailure.UnknownOutcome)
                return@withLock
            }
            if (!matches(record, message, checkNotNull(message.body).bytes)) {
                mismatch = true
                return@withLock
            }
            when (message.kind) {
                WireKind.Receipt -> if (record.stage == Stage.Complete) markReceiptedLocked(record)
                WireKind.Cancel -> if (record.stage != Stage.Complete) {
                    record.cancelRequested.value = true
                    cancel = record
                }
                WireKind.Status -> response = snapshotResult(record)
                else -> Unit
            }
        }
        if (mismatch) protocolFailure(link)
        cancel?.let {
            completeQueued(it, WireFailure.CancelledBeforeStart)
            // A queued record may have become Running since the control acquired the lock.
            it.job.value?.cancel()
        }
        response?.let { sendOwned(link, it) }
    }

    private suspend fun scopedControl(
        link: RpcLink, message: WireMessage, pin: PeerFingerprint, procedure: RegisteredProcedure,
    ) {
        val record = lock.withLock { expireLocked(HOT_PATH_EXPIRE_BATCH); records[Key(pin, message.id)] }
        if (record == null) {
            // Controls carry only a digest, not validated application credentials. No original
            // scope survives retention expiry: do not borrow the device's current employee.
            stats.update { it.copy(refusedCalls = it.refusedCalls + 1) }
            return // Silence is conservative: no original application authority exists for any disclosure.
        }
        if (!matches(record, message, checkNotNull(message.body).bytes)) protocolFailure(link)
        val operation = when (message.kind) {
            WireKind.Status -> RpcAuthorizationOperation.Status
            WireKind.Cancel -> RpcAuthorizationOperation.Cancel
            WireKind.Receipt -> RpcAuthorizationOperation.Receipt
            else -> error("Not a control operation")
        }
        if (!allowedRecord(record, link.physicalSession, operation)) {
            refuse(link, message, WireFailure.AccessRevoked, procedure,
                record.authorizationScope, record.physicalSession)
            return
        }
        var response: WireMessage? = null
        var cancel = false
        val committed = lock.withLock {
            checkNotNull(record.authorizationScope).session.commit {
                if (!trusted(pin) || closed) return@commit false
                if (records[record.key] !== record) {
                    if (message.kind == WireKind.Status) response = failure(message, WireFailure.UnknownOutcome)
                } else when (message.kind) {
                    WireKind.Receipt -> if (record.stage == Stage.Complete) markReceiptedLocked(record)
                    WireKind.Cancel -> if (record.stage != Stage.Complete) {
                        record.cancelRequested.value = true
                        cancel = true
                    }
                    WireKind.Status -> response = snapshotResult(record)
                }
                true
            }
        }
        if (!committed) {
            refuse(link, message, WireFailure.AccessRevoked, procedure,
                record.authorizationScope, record.physicalSession)
            return
        }
        if (cancel) {
            completeQueued(record, WireFailure.CancelledBeforeStart)
            record.job.value?.cancel()
        }
        response?.let { sendOwned(link, it, procedure, record.authorizationScope, record.physicalSession) }
    }

    private fun matches(record: Record, message: WireMessage, digest: ByteArray): Boolean =
        record.procedure.key == message.key && constantTimeSame(record.digest, digest)

    private fun snapshotResult(record: Record): WireMessage = when (record.stage) {
        Stage.Queued, Stage.Running, Stage.Finalizing -> response(record, WireKind.Running)
        Stage.Complete -> record.result?.retained() ?: response(record, WireKind.Failure,
            code = WireFailure.ResultUnavailable.code)
    }

    @OptIn(DelicateCoroutinesApi::class)
    private fun launchRecord(record: Record) {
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
                    terminal = response(record, WireKind.Failure, code = WireFailure.DeadlineBeforeStart.code)
                } else {
                    val result = withTimeout(remaining) {
                        record.procedure.execute(
                            record.authorizationScope?.let {
                                RpcCallContext(record.identity, RpcRequestId(record.key.id), remaining,
                                    incarnation, record.observationId, it, checkNotNull(record.physicalSession))
                            } ?: RpcCallContext(record.identity, RpcRequestId(record.key.id), remaining,
                                incarnation, record.observationId), record.request,
                            budget, record.decodeAllowance, record.resultAllowance
                        ) {
                            val captured = record.authorizationScope
                            if (captured != null && !allowedRecord(record, checkNotNull(record.physicalSession),
                                    RpcAuthorizationOperation.Execute, record.deadline - clock.now())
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
                    terminal = response(record, result.kind, body = result.body)
                }
            } catch (_: TimeoutCancellationException) {
                terminal = response(record, WireKind.Failure, code = if (record.executionBegan.value) {
                    WireFailure.Deadline.code
                } else WireFailure.DeadlineBeforeStart.code)
            } catch (_: CancellationException) {
                terminal = response(record, WireKind.Failure, code = if (record.executionBegan.value) {
                    WireFailure.Cancelled.code
                } else WireFailure.CancelledBeforeStart.code)
            } catch (failure: Exception) {
                terminal = response(record, WireKind.Failure, code = when {
                    record.executionBegan.value -> WireFailure.HandlerFailed.code
                    failure is RpcFailure && failure.kind == RpcFailureKind.Unauthorized ->
                        WireFailure.AccessRevoked.code
                    else -> WireFailure.InvalidPayload.code
                })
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
                            terminal ?: response(record, WireKind.Failure, code = WireFailure.HandlerFailed.code),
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

    private suspend fun finish(record: Record, terminal: WireMessage, authorizeResult: Boolean = true) {
        var next: Record? = null
        var target: RpcLink? = null
        var authorizationFailure: Throwable? = null
        try {
            // Returning cached or new results requires current application authorization, not only transport trust.
            val candidate = lock.withLock {
                links[record.key.peer]?.takeIf { it in ready && it.admission == PeerAdmission.Trusted }
            }
            val authorized = candidate != null && try {
                if (record.authorizationScope != null) allowedRecord(record, candidate.physicalSession,
                    disclosureOperation(terminal.kind))
                else if (authorizeResult) allowed(record.procedure, candidate) else trusted(record.key.peer)
            } catch (_: CancellationException) {
                false
            } catch (failure: Throwable) {
                // Deny delivery, but finish the owned execution before propagating the original Error.
                authorizationFailure = failure
                false
            }
            lock.withLock {
                if (record.stage == Stage.Complete) return
                if (record.stage == Stage.Running) running--
                if (record.stage == Stage.Queued) pending.remove(record)
                activeRecords.remove(record.key)
                activePerPeer.computeCount(record.key.peer, -1)
                record.stage = Stage.Complete
                record.completedAt = clock.now()
                record.request.release()
                record.decodeAllowance.release()
                if (terminal.body == null) record.resultAllowance.release()
                if (!closed) {
                    record.result = terminal.retained()
                    completed[record.key] = record
                    if (record.procedure.retrySafety == RpcRetrySafety.Idempotent) {
                        completedIdempotent[record.key] = record
                        completedIdempotentPerPeer.getOrPut(record.key.peer) { LinkedHashSet() }.add(record)
                    }
                    if (terminal.body != null) {
                        cachedBodies[record.key] = record
                        cachedBytes += terminal.body.size
                        trimCache()
                    }
                    sweepWake.trySend(Unit)
                    if (authorized && trusted(record.key.peer)) target = candidate
                } else {
                    records.remove(record.key)
                    record.authorizationAllowance?.release()
                    recordsPerPeer.computeCount(record.key.peer, -1)
                }
                if (!closed && running < limits.runningCalls && pending.isNotEmpty()) {
                    next = pending.removeFirst().also {
                        it.stage = Stage.Running
                        running++
                        requestRecorder.running(it.key.id, it.key.peer.value, clock.now() - it.admittedAt)
                    }
                }
                stats.update { it.copy(completedCalls = it.completedCalls + 1) }
                requestRecorder.finish(record.key.id, record.key.peer.value, terminal.kind, terminal.code,
                    record.completedAt - record.admittedAt)
                publishLocked()
            }
            next?.let(::launchRecord)
            target?.let { send(it, terminal, record.procedure, record.authorizationScope, record.physicalSession) }
            authorizationFailure?.let { throw it }
        } finally {
            terminal.release()
            stats.update { it.copy(retainedPayloadBytes = budget.retainedBytes.value) }
        }
    }

    private suspend fun completeQueued(record: Record, reason: WireFailure) {
        val claimed = lock.withLock {
            if (record.stage != Stage.Queued) false else {
                pending.remove(record)
                // Do not counterfeit a running-handler slot while removing cancelled queued work.
                record.stage = Stage.Finalizing
                true
            }
        }
        if (claimed) withContext(NonCancellable) {
            finish(record, response(record, WireKind.Failure, code = reason.code), authorizeResult = false)
        }
    }

    suspend fun revoke(pin: PeerFingerprint) {
        val affected = lock.withLock {
            activeRecords.values.filter { it.key.peer == pin }.also { active ->
                active.forEach { it.cancelRequested.value = true }
            }
        }
        for (record in affected) {
            completeQueued(record, WireFailure.CancelledBeforeStart)
            record.job.value?.cancel()
        }
        lock.withLock { links[pin] }?.close()
    }

    suspend fun <T> tryNotifyScoped(
        authorizationScope: RpcAuthorizationScope,
        notification: RpcNotification<T>,
        value: T,
        authorize: suspend (RpcAuthorizationContext) -> Boolean,
    ): RpcNotifyResult = tryNotifyScopedFrom(null, authorizationScope, notification, value, authorize)

    suspend fun <T> tryNotifyScopedFrom(
        originalPhysicalSession: RpcPhysicalSession?,
        authorizationScope: RpcAuthorizationScope,
        notification: RpcNotification<T>,
        value: T,
        authorize: suspend (RpcAuthorizationContext) -> Boolean,
    ): RpcNotifyResult {
        val session = authorizationScope.session
        require(originalPhysicalSession == null || originalPhysicalSession.peer.fingerprint == session.peer) {
            "Notification origin must belong to the application's authenticated peer"
        }
        if (!session.isActive || !trusted(session.peer)) return RpcNotifyResult.NotAuthorized
        val link = trustedLink(session.peer) ?: return RpcNotifyResult.NotConnected
        val id = newWireId()
        val context = RpcAuthorizationContext(link.identity, RpcRequestId(id), notification.name,
            notification.version, incarnation, authorizationScope, RpcAuthorizationOperation.Notification,
            originalPhysicalSession, link.physicalSession)
        suspend fun permitted(): Boolean {
            if (!session.isActive || !trusted(session.peer)) return false
            return try {
                withTimeoutOrNull(AUTHORIZATION_TIMEOUT_MILLIS) {
                    authorize(context) && session.isActive && trusted(session.peer)
                } == true
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { false }
        }
        if (!permitted()) return RpcNotifyResult.NotAuthorized
        val body = try { RpcBodyCodec.encode(notification.payload, value, notification.limitBytes, budget) }
        catch (failure: RpcFailure) {
            if (failure.kind == RpcFailureKind.Overloaded) {
                notificationDropped()
                return RpcNotifyResult.DroppedAtCapacity
            }
            throw failure
        }
        val message = WireMessage(WireKind.Notify, id, incarnation,
            notification.name, notification.version, body = body)
        val authorization = RpcSendAuthorization(session, stillAllowed = { trusted(session.peer) }) { permitted() }
        return try {
            if (link.offer(message, clock.now() + 1_000, notification = true, authorization = authorization) == null) {
                notificationDropped()
                RpcNotifyResult.DroppedAtCapacity
            } else RpcNotifyResult.Enqueued
        } finally { message.release() }
    }

    suspend fun revokeApplicationSession(session: RpcApplicationSession) = withContext(NonCancellable) {
        session.revoke() // Fence every future admission/handler/output commit before collecting owned work.
        val affected = lock.withLock {
            activeRecords.values.filter { it.authorizationScope?.session === session }
                .also { affected -> affected.forEach { it.cancelRequested.value = true } }
        }
        affected.forEach { it.job.value?.cancel() }
        for (record in affected) completeQueued(record, WireFailure.CancelledBeforeStart)
    }

    suspend fun trustedLink(pin: PeerFingerprint): RpcLink? = lock.withLock {
        links[pin]?.takeIf { it in ready && it.admission == PeerAdmission.Trusted && trusted(pin) }
    }

    suspend fun sweep() {
        val expired = lock.withLock {
            expireLocked()
            publishLocked()
            pending.filter { clock.now() >= it.deadline }
        }
        expired.forEach { completeQueued(it, WireFailure.DeadlineBeforeStart) }
    }

    private fun expireLocked(maxBatch: Int = Int.MAX_VALUE) {
        var processed = 0
        while (processed < maxBatch && cachedBodies.isNotEmpty()) {
            val record = cachedBodies.values.first()
            if (clock.now() - record.completedAt < 30_000) break
            dropResultBody(record)
            processed++
        }
        while (processed < maxBatch && completed.isNotEmpty()) {
            val record = completed.values.first()
            if (clock.now() - record.completedAt < 60_000) break
            removeCompletedRecordLocked(record)
            processed++
        }
    }

    private fun markReceiptedLocked(record: Record) {
        dropResultBody(record)
        if (record.procedure.retrySafety == RpcRetrySafety.Idempotent && !record.receiptAcknowledged) {
            record.receiptAcknowledged = true
            receiptedIdempotent[record.key] = record
            receiptedIdempotentPerPeer.getOrPut(record.key.peer) { LinkedHashSet() }.add(record)
        }
    }

    private fun evictOneCompletedIdempotentLocked(peer: PeerFingerprint?): Boolean {
        val candidate = if (peer != null) {
            receiptedIdempotentPerPeer[peer]?.firstOrNull()
                ?: completedIdempotentPerPeer[peer]?.firstOrNull()
        } else {
            val now = clock.now()
            // Protect fresh unreceipted Idempotent records from cross-peer eviction
            // so a noisy neighbor cannot erase a peer's just-completed result before receipt.
            receiptedIdempotent.values.firstOrNull()
                ?: completedIdempotent.values.firstOrNull {
                    now - it.completedAt >= UNRECEIPTED_CROSS_PEER_GRACE_MILLIS
                }
        } ?: return false
        removeCompletedRecordLocked(candidate)
        return true
    }

    private fun removeCompletedRecordLocked(record: Record) {
        dropResultBody(record)
        record.result?.release()
        record.result = null
        completed.remove(record.key)
        completedIdempotent.remove(record.key)
        receiptedIdempotent.remove(record.key)
        completedIdempotentPerPeer[record.key.peer]?.let { peerSet ->
            peerSet.remove(record)
            if (peerSet.isEmpty()) completedIdempotentPerPeer.remove(record.key.peer)
        }
        receiptedIdempotentPerPeer[record.key.peer]?.let { peerSet ->
            peerSet.remove(record)
            if (peerSet.isEmpty()) receiptedIdempotentPerPeer.remove(record.key.peer)
        }
        records.remove(record.key)
        record.authorizationAllowance?.release()
        recordsPerPeer.computeCount(record.key.peer, -1)
    }

    private fun trimCache() {
        while (cachedBytes > limits.resultCacheBytes && cachedBodies.isNotEmpty()) {
            dropResultBody(cachedBodies.values.first())
        }
    }

    private fun reclaimResultsFor(required: Long) {
        while (budget.capacityBytes - budget.retainedBytes.value < required && cachedBodies.isNotEmpty()) {
            dropResultBody(cachedBodies.values.first())
        }
    }

    private fun dropResultBody(record: Record) {
        val cached = record.result ?: return
        if (cached.body == null) return
        cachedBytes -= cached.body.size
        cachedBodies.remove(record.key)
        record.result = null // Tombstone remains, NEVER permits re-execution.
        cached.release()
    }

    private fun publishLocked() {
        stats.update {
            it.copy(
                runningCalls = running, queuedCalls = pending.size,
                retainedRecords = records.size, retainedPayloadBytes = budget.retainedBytes.value,
            )
        }
    }

    private fun response(record: Record, kind: WireKind, code: Int = 0, body: OwnedBytes? = null): WireMessage =
        WireMessage(
            kind, record.key.id, incarnation, record.procedure.name, record.procedure.version, code = code, body = body,
        )

    private fun failure(message: WireMessage, reason: WireFailure): WireMessage = WireMessage(
        WireKind.Failure, message.id, incarnation, message.name, message.version,
        budgetMillis = if (reason == WireFailure.Overloaded) 100 else 0, code = reason.code
    )

    private suspend fun refuse(
        link: RpcLink, message: WireMessage, reason: WireFailure,
        procedure: RegisteredProcedure? = null, authorizationScope: RpcAuthorizationScope? = null,
        physicalSession: RpcPhysicalSession? = null,
    ) {
        stats.update { it.copy(refusedCalls = it.refusedCalls + 1) }
        if (message.kind == WireKind.Invoke) lock.withLock {
            requestRecorder.refuse(message.id, checkNotNull(link.identity.fingerprint).value,
                message.name, message.version, reason)
        }
        send(link, failure(message, reason), procedure, authorizationScope, physicalSession)
    }

    private fun disclosureOperation(kind: WireKind): RpcAuthorizationOperation = when (kind) {
        WireKind.Success -> RpcAuthorizationOperation.Success
        WireKind.ApplicationError -> RpcAuthorizationOperation.ApplicationError
        WireKind.Running -> RpcAuthorizationOperation.Running
        WireKind.Notify -> RpcAuthorizationOperation.Notification
        else -> RpcAuthorizationOperation.Failure
    }

    private suspend fun send(
        link: RpcLink, message: WireMessage,
        procedure: RegisteredProcedure? = null, authorizationScope: RpcAuthorizationScope? = null,
        physicalSession: RpcPhysicalSession? = null,
    ) {
        try {
            val authorization = authorizationScope?.let { captured ->
                RpcSendAuthorization(captured.session, stillAllowed = { trusted(captured.session.peer) }) {
                    allowedScope(checkNotNull(procedure), link.identity, message.id, captured,
                        disclosureOperation(message.kind), physicalSession, link.physicalSession)
                }
            }
            if (link.offer(message, clock.now() + 10_000, authorization = authorization) != null) return
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Result retention survives a failed connection; never launch an unowned retry.
        }
        stats.update { it.copy(connectionFailures = it.connectionFailures + 1) }
        try { link.close() } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Explicit host/kit close reobserves retained transport cleanup. Do not kill the sweeper.
        }
    }

    private suspend fun sendOwned(
        link: RpcLink, message: WireMessage,
        procedure: RegisteredProcedure? = null, authorizationScope: RpcAuthorizationScope? = null,
        physicalSession: RpcPhysicalSession? = null,
    ) {
        try { send(link, message, procedure, authorizationScope, physicalSession) } finally { message.release() }
    }

    private suspend fun protocolFailure(link: RpcLink): Nothing {
        stats.update { it.copy(protocolFailures = it.protocolFailures + 1) }
        link.recordFailure(RpcFailureKind.Protocol)
        link.close()
        throw RpcFailure(RpcFailureKind.Protocol, RpcFailurePhase.Decoding)
    }

    suspend fun close() = withContext(NonCancellable) {
        sweeper.cancel()
        sweepWake.close()
        val snapshot = lock.withLock {
            closed = true
            activeRecords.values.forEach { it.cancelRequested.value = true }
            links.values.toList() to activeRecords.values.toList()
        }
        var cleanupFailed = false
        // Always seal/cancel work even when one transport reports an incomplete native teardown.
        for (record in snapshot.second) {
            try {
                completeQueued(record, WireFailure.CancelledBeforeStart)
                record.job.value?.cancel()
            } catch (_: Exception) { cleanupFailed = true }
        }
        for (batch in snapshot.first.chunked(16)) {
            val released = coroutineScope {
                batch.map { link ->
                    async {
                        try {
                            link.close()
                            true
                        } catch (_: Exception) {
                            false
                        }
                    }
                }.awaitAll()
            }
            if (released.any { !it }) cleanupFailed = true
        }
        lock.withLock {
            completed.values.forEach {
                it.result?.release()
                it.result = null
                records.remove(it.key)
                it.authorizationAllowance?.release()
                recordsPerPeer.computeCount(it.key.peer, -1)
            }
            completed.clear()
            completedIdempotent.clear()
            completedIdempotentPerPeer.clear()
            receiptedIdempotent.clear()
            receiptedIdempotentPerPeer.clear()
            cachedBodies.clear()
            cachedBytes = 0
            // Active records retain their leases until their actual jobs terminate.
            ready.clear()
            links.clear()
            requestRecorder.close()
            publishLocked()
        }
        if (cleanupFailed) throw RpcFailure(RpcFailureKind.Closed, RpcFailurePhase.Admission)
    }

    private companion object {
        const val AUTHORIZATION_TIMEOUT_MILLIS: Long = 5_000
        const val HOT_PATH_EXPIRE_BATCH: Int = 1_024
        const val UNRECEIPTED_CROSS_PEER_GRACE_MILLIS: Long = 5_000
    }
}

private fun MutableMap<PeerFingerprint, Int>.computeCount(key: PeerFingerprint, delta: Int) {
    val next = (this[key] ?: 0) + delta
    check(next >= 0)
    if (next == 0) remove(key) else this[key] = next
}
