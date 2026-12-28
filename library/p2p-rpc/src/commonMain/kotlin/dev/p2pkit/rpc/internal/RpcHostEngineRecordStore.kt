package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PayloadLease
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.rpc.RpcApplicationSession
import dev.p2pkit.rpc.RpcAuthorizationScope
import dev.p2pkit.rpc.RpcDiagnostics
import dev.p2pkit.rpc.RpcHostRequests
import dev.p2pkit.rpc.RpcLimits
import dev.p2pkit.rpc.RpcPhysicalSession
import dev.p2pkit.rpc.RpcRetrySafety
import dev.p2pkit.rpc.RpcTransportFailureCode
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi

internal data class RpcHostEngineRecordKey(val peer: PeerFingerprint, val id: String)

internal enum class RpcHostEngineRecordStage { Queued, Running, Finalizing, Complete }

internal class RpcHostEngineRecord(
    internal val key: RpcHostEngineRecordKey,
    internal val identity: PeerIdentity,
    internal val procedure: RegisteredProcedure,
    internal val digest: ByteArray,
    internal val request: OwnedBytes,
    internal val decodeAllowance: PayloadLease,
    internal val resultAllowance: PayloadLease,
    internal val deadline: Long,
    internal val admittedAt: Long,
    internal var stage: RpcHostEngineRecordStage,
    internal val authorizationScope: RpcAuthorizationScope? = null,
    internal val authorizationAllowance: PayloadLease? = null,
    internal val physicalSession: RpcPhysicalSession? = null,
) {
    internal val executionBegan: MutableStateFlow<Boolean> = MutableStateFlow(false)
    internal val cancelRequested: MutableStateFlow<Boolean> = MutableStateFlow(false)
    internal val job: MutableStateFlow<Job?> = MutableStateFlow(null)
    internal var observationId: Long? = null
    internal var completedAt: Long = 0
    internal var result: WireMessage? = null
    internal var receiptAcknowledged: Boolean = false
}

/**
 * Owns all mutable record, queue, result-cache, link, and request-history state
 * for [RpcHostEngine] under a single [Mutex].
 */
internal class RpcHostEngineRecordStore(
    private val limits: RpcLimits,
    private val budget: PayloadBudget,
    private val clock: RpcClock,
    private val incarnation: String,
    requestHistoryCapacity: Int,
) {
    internal sealed class LegacyDuplicateLookup {
        internal data object Absent : LegacyDuplicateLookup()
        internal data object Mismatch : LegacyDuplicateLookup()
        internal data class Hit(val response: WireMessage) : LegacyDuplicateLookup()
    }

    internal sealed class AdmissionOutcome {
        internal data class Admitted(val startImmediately: RpcHostEngineRecord?) : AdmissionOutcome()
        internal data class LegacyDuplicate(val response: WireMessage) : AdmissionOutcome()
        internal data class ScopedDuplicate(val record: RpcHostEngineRecord) : AdmissionOutcome()
        internal data object Mismatch : AdmissionOutcome()
        internal data object ScopeRevoked : AdmissionOutcome()
        internal data object DeadlineExpired : AdmissionOutcome()
        internal data object Rejected : AdmissionOutcome()
    }

    internal data class LegacyControlOutcome(
        val mismatch: Boolean = false,
        val response: WireMessage? = null,
        val cancel: RpcHostEngineRecord? = null,
    )

    internal data class ScopedControlOutcome(
        val committed: Boolean,
        val response: WireMessage? = null,
        val cancel: Boolean = false,
    )

    private val requestRecorder = RpcHostRequestRecorder(requestHistoryCapacity, budget, incarnation)
    internal val requests: StateFlow<RpcHostRequests> = requestRecorder.state
    private val lock = Mutex()
    private val records = mutableMapOf<RpcHostEngineRecordKey, RpcHostEngineRecord>()
    private val activeRecords = LinkedHashMap<RpcHostEngineRecordKey, RpcHostEngineRecord>()
    private val recordsPerPeer = mutableMapOf<PeerFingerprint, Int>()
    private val activePerPeer = mutableMapOf<PeerFingerprint, Int>()
    private val pending = ArrayDeque<RpcHostEngineRecord>()
    private val completed = LinkedHashMap<RpcHostEngineRecordKey, RpcHostEngineRecord>()
    private val completedIdempotent = LinkedHashMap<RpcHostEngineRecordKey, RpcHostEngineRecord>()
    private val completedIdempotentPerPeer = mutableMapOf<PeerFingerprint, LinkedHashSet<RpcHostEngineRecord>>()
    private val receiptedIdempotent = LinkedHashMap<RpcHostEngineRecordKey, RpcHostEngineRecord>()
    private val receiptedIdempotentPerPeer = mutableMapOf<PeerFingerprint, LinkedHashSet<RpcHostEngineRecord>>()
    private val cachedBodies = LinkedHashMap<RpcHostEngineRecordKey, RpcHostEngineRecord>()
    private var cachedBytes = 0L
    private var running = 0
    private var closed = false
    private val links = mutableMapOf<PeerFingerprint, RpcLink>()
    private val ready = mutableSetOf<RpcLink>()
    private val stats = MutableStateFlow(RpcDiagnostics())
    @OptIn(ExperimentalAtomicApi::class)
    private val pendingRetainedSync = AtomicInt(0)
    internal val diagnostics: StateFlow<RpcDiagnostics> = stats.asStateFlow()
    internal val sweepWake: Channel<Unit> = Channel(Channel.CONFLATED)

    internal fun notificationDropped() {
        stats.update { it.copy(droppedNotifications = it.droppedNotifications + 1) }
    }

    internal fun recordRefused() {
        stats.update { it.copy(refusedCalls = it.refusedCalls + 1) }
    }

    internal fun recordConnectionFailure() {
        stats.update { it.copy(connectionFailures = it.connectionFailures + 1) }
    }

    internal fun recordProtocolFailure() {
        stats.update { it.copy(protocolFailures = it.protocolFailures + 1) }
    }

    internal fun recordTransportFailure(code: RpcTransportFailureCode) {
        stats.update { it.copy(lastTransportFailureCode = code) }
    }

    @OptIn(ExperimentalAtomicApi::class)
    internal fun publishRetainedBytes() {
        // Single-drainer handoff prevents an older reader from overwriting a newer post-release total.
        if (pendingRetainedSync.fetchAndAdd(1) != 0) return
        do {
            stats.update {
                val current = budget.retainedBytes.value
                if (it.retainedPayloadBytes == current) it else it.copy(retainedPayloadBytes = current)
            }
        } while (pendingRetainedSync.addAndFetch(-1) > 0)
    }

    internal suspend fun recordRefusedInvoke(message: WireMessage, peer: PeerFingerprint, reason: WireFailure) {
        lock.withLock {
            requestRecorder.refuse(message.id, peer.value, message.name, message.version, reason)
        }
    }

    internal suspend fun attachLink(link: RpcLink, fingerprint: PeerFingerprint): Pair<Boolean, RpcLink?> =
        lock.withLock {
            if (closed) false to null else {
                val previous = links.put(fingerprint, link)
                if (previous != null && previous !== link) ready.remove(previous)
                true to previous
            }
        }

    internal suspend fun detachLink(link: RpcLink) {
        lock.withLock {
            val pin = link.identity.fingerprint
            if (links[pin] === link) links.remove(pin)
            ready.remove(link)
        }
    }

    internal suspend fun acceptHello(
        pin: PeerFingerprint,
        link: RpcLink,
        trusted: (PeerFingerprint) -> Boolean,
    ): Boolean = lock.withLock {
        val permitted = !closed && links[pin] === link &&
            (link.admission == PeerAdmission.EnrollmentOnly || trusted(pin))
        // Admission and readiness are one transaction: detach/replacement must not be
        // followed by an old HELLO resurrecting an unreachable ready-link reference.
        if (permitted) ready.add(link)
        permitted
    }

    internal suspend fun isLinkReady(pin: PeerFingerprint, link: RpcLink): Boolean = lock.withLock {
        link in ready && links[pin] === link && !closed
    }

    internal suspend fun trustedLink(
        pin: PeerFingerprint,
        trusted: (PeerFingerprint) -> Boolean,
    ): RpcLink? = lock.withLock {
        if (closed) {
            null
        } else {
            links[pin]?.takeIf { it in ready && it.admission == PeerAdmission.Trusted && trusted(pin) }
        }
    }

    internal suspend fun readyTrustedLink(pin: PeerFingerprint): RpcLink? = lock.withLock {
        if (closed) null else links[pin]?.takeIf { it in ready && it.admission == PeerAdmission.Trusted }
    }

    internal suspend fun linkFor(pin: PeerFingerprint): RpcLink? = lock.withLock {
        links[pin]
    }

    internal suspend fun nextSweepDelay(): Long? = lock.withLock { nextSweepDelayLocked() }

    internal suspend fun sweepExpired(): List<RpcHostEngineRecord> = lock.withLock {
        expireLocked()
        publishLocked()
        pending.filter { clock.now() >= it.deadline }
    }

    internal suspend fun markPeerActiveRecordsCancelled(pin: PeerFingerprint): List<RpcHostEngineRecord> =
        lock.withLock {
            activeRecords.values.filter { it.key.peer == pin }.also { active ->
                active.forEach { it.cancelRequested.value = true }
            }
        }

    internal suspend fun markSessionActiveRecordsCancelled(
        session: RpcApplicationSession,
    ): List<RpcHostEngineRecord> = lock.withLock {
        activeRecords.values.filter { it.authorizationScope?.session === session }
            .also { affected -> affected.forEach { it.cancelRequested.value = true } }
    }

    internal suspend fun beginCloseAndSnapshot(): Pair<List<RpcLink>, List<RpcHostEngineRecord>> = lock.withLock {
        closed = true
        activeRecords.values.forEach { it.cancelRequested.value = true }
        links.values.toList() to activeRecords.values.toList()
    }

    internal suspend fun clearCompletedAndLinksOnClose() {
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
    }

    internal fun matches(record: RpcHostEngineRecord, message: WireMessage, digest: ByteArray): Boolean =
        record.procedure.key == message.key && constantTimeSame(record.digest, digest)

    internal fun response(
        record: RpcHostEngineRecord,
        kind: WireKind,
        code: Int = 0,
        body: OwnedBytes? = null,
    ): WireMessage = WireMessage(
        kind, record.key.id, incarnation, record.procedure.name, record.procedure.version, code = code, body = body,
    )

    internal fun failure(message: WireMessage, reason: WireFailure): WireMessage = WireMessage(
        WireKind.Failure, message.id, incarnation, message.name, message.version,
        budgetMillis = if (reason == WireFailure.Overloaded) 100 else 0, code = reason.code,
    )

    internal suspend fun findRecordExpiring(pin: PeerFingerprint, id: String): RpcHostEngineRecord? = lock.withLock {
        if (expireLocked(HOT_PATH_EXPIRE_BATCH)) publishLocked()
        records[RpcHostEngineRecordKey(pin, id)]
    }

    internal suspend fun findRecord(pin: PeerFingerprint, id: String): RpcHostEngineRecord? = lock.withLock {
        records[RpcHostEngineRecordKey(pin, id)]
    }

    internal suspend fun hasRecord(pin: PeerFingerprint, id: String): Boolean = lock.withLock {
        RpcHostEngineRecordKey(pin, id) in records
    }

    internal suspend fun snapshotScopedDuplicate(
        record: RpcHostEngineRecord,
        message: WireMessage,
    ): WireMessage = lock.withLock {
        stats.update { it.copy(duplicateRequests = it.duplicateRequests + 1) }
        if (records[record.key] === record) {
            snapshotResultLocked(record)
        } else {
            failure(message, WireFailure.UnknownOutcome)
        }
    }

    internal suspend fun lookupLegacyDuplicate(
        pin: PeerFingerprint,
        message: WireMessage,
        digest: ByteArray,
    ): LegacyDuplicateLookup = lock.withLock {
        val record = records[RpcHostEngineRecordKey(pin, message.id)]
            ?: return@withLock LegacyDuplicateLookup.Absent
        if (!matches(record, message, digest)) return@withLock LegacyDuplicateLookup.Mismatch
        stats.update { it.copy(duplicateRequests = it.duplicateRequests + 1) }
        LegacyDuplicateLookup.Hit(snapshotResultLocked(record))
    }

    internal suspend fun admitInvoke(
        link: RpcLink,
        message: WireMessage,
        pin: PeerFingerprint,
        procedure: RegisteredProcedure,
        digest: ByteArray,
        body: OwnedBytes,
        firstDeadline: Long,
        authorizationScope: RpcAuthorizationScope?,
        physicalSession: RpcPhysicalSession,
        trusted: (PeerFingerprint) -> Boolean,
    ): AdmissionOutcome = lock.withLock {
        var stateChanged = expireLocked(HOT_PATH_EXPIRE_BATCH)
        val key = RpcHostEngineRecordKey(pin, message.id)
        val existing = records[key]
        if (existing != null) {
            if (stateChanged) publishLocked()
            if (!matches(existing, message, digest)) return@withLock AdmissionOutcome.Mismatch
            return@withLock if (procedure.scoped) {
                AdmissionOutcome.ScopedDuplicate(existing)
            } else {
                val duplicate = snapshotResultLocked(existing)
                stats.update { it.copy(duplicateRequests = it.duplicateRequests + 1) }
                AdmissionOutcome.LegacyDuplicate(duplicate)
            }
        }
        var outcome: AdmissionOutcome? = null
        val admit: () -> Boolean = admit@{
            if (clock.now() >= firstDeadline) {
                outcome = AdmissionOutcome.DeadlineExpired
                return@admit false
            }
            if (closed || !trusted(pin) || (activePerPeer[pin] ?: 0) >= limits.callsPerClient ||
                (running >= limits.runningCalls && pending.size >= limits.queuedCalls)
            ) {
                outcome = AdmissionOutcome.Rejected
                return@admit false
            }
            // Under capacity pressure, reclaim already-completed Idempotent entries
            // (preferring client-receipted ones) while strictly preserving every
            // NonIdempotent tombstone for the full 60s replay-protection window.
            if ((recordsPerPeer[pin] ?: 0) >= limits.recordsPerClient && evictOneCompletedIdempotentLocked(pin)) {
                stateChanged = true
            }
            if (records.size >= limits.totalRecords && evictOneCompletedIdempotentLocked(null)) {
                stateChanged = true
            }
            if (records.size >= limits.totalRecords ||
                (recordsPerPeer[pin] ?: 0) >= limits.recordsPerClient
            ) {
                outcome = AdmissionOutcome.Rejected
                return@admit false
            }
            val resultBytes = RpcBodyCodec.encodingAllowance(procedure.resultLimit)
            val decodeBytes = 4L * body.size + 32_768
            val authorizationBytes = authorizationScope?.let {
                512L + 2L * (it.session.principal.length + it.session.sessionId.length + it.resource.length)
            } ?: 0L
            if (reclaimResultsForLocked(resultBytes + decodeBytes + authorizationBytes)) {
                stateChanged = true
            }
            val authorizationAllowance = if (authorizationScope == null) {
                null
            } else {
                budget.tryReserve(authorizationBytes)
            }
            val resultAllowance = budget.tryReserve(resultBytes)
            val decodeAllowance = budget.tryReserve(decodeBytes)
            if (resultAllowance == null || decodeAllowance == null ||
                (authorizationScope != null && authorizationAllowance == null)
            ) {
                authorizationAllowance?.release()
                resultAllowance?.release()
                decodeAllowance?.release()
                outcome = AdmissionOutcome.Rejected
                return@admit false
            }
            val stage = if (running < limits.runningCalls) {
                RpcHostEngineRecordStage.Running
            } else {
                RpcHostEngineRecordStage.Queued
            }
            val record = RpcHostEngineRecord(
                key, link.identity, procedure, digest, body.retain(), decodeAllowance,
                resultAllowance, firstDeadline, clock.now(), stage, authorizationScope,
                authorizationAllowance, physicalSession.takeIf { authorizationScope != null },
            )
            records[key] = record // Dedup record precedes every possible handler start.
            activeRecords[key] = record
            sweepWake.trySend(Unit)
            recordsPerPeer[pin] = (recordsPerPeer[pin] ?: 0) + 1
            activePerPeer[pin] = (activePerPeer[pin] ?: 0) + 1
            if (stage == RpcHostEngineRecordStage.Running) running++ else pending.addLast(record)
            stats.update { it.copy(acceptedCalls = it.acceptedCalls + 1) }
            record.observationId = requestRecorder.accept(
                key.id, pin.value, procedure.name, procedure.version,
                stage == RpcHostEngineRecordStage.Queued,
            )
            publishLocked()
            stateChanged = false
            outcome = AdmissionOutcome.Admitted(if (stage == RpcHostEngineRecordStage.Running) record else null)
            true
        }
        val finalOutcome = if (authorizationScope == null) {
            admit()
            checkNotNull(outcome)
        } else {
            val committed = authorizationScope.session.commit(admit)
            outcome ?: if (!committed) AdmissionOutcome.ScopeRevoked else AdmissionOutcome.Rejected
        }
        if (stateChanged) publishLocked()
        finalOutcome
    }

    internal suspend fun applyLegacyControl(
        pin: PeerFingerprint,
        message: WireMessage,
    ): LegacyControlOutcome = lock.withLock {
        var changed = expireLocked(HOT_PATH_EXPIRE_BATCH)
        val record = records[RpcHostEngineRecordKey(pin, message.id)]
        if (record == null) {
            if (changed) publishLocked()
            val response = if (message.kind == WireKind.Status) {
                failure(message, WireFailure.UnknownOutcome)
            } else {
                null
            }
            return@withLock LegacyControlOutcome(response = response)
        }
        if (!matches(record, message, checkNotNull(message.body).bytes)) {
            if (changed) publishLocked()
            return@withLock LegacyControlOutcome(mismatch = true)
        }
        val outcome = when (message.kind) {
            WireKind.Receipt -> {
                if (record.stage == RpcHostEngineRecordStage.Complete && markReceiptedLocked(record)) {
                    changed = true
                }
                LegacyControlOutcome()
            }
            WireKind.Cancel -> {
                val cancel = if (record.stage != RpcHostEngineRecordStage.Complete) {
                    record.cancelRequested.value = true
                    record
                } else {
                    null
                }
                LegacyControlOutcome(cancel = cancel)
            }
            WireKind.Status -> LegacyControlOutcome(response = snapshotResultLocked(record))
            else -> LegacyControlOutcome()
        }
        if (changed) publishLocked()
        outcome
    }

    internal suspend fun applyScopedControl(
        pin: PeerFingerprint,
        message: WireMessage,
        record: RpcHostEngineRecord,
        trusted: (PeerFingerprint) -> Boolean,
    ): ScopedControlOutcome = lock.withLock {
        var response: WireMessage? = null
        var cancel = false
        var droppedBody = false
        val committed = checkNotNull(record.authorizationScope).session.commit {
            if (!trusted(pin) || closed) return@commit false
            if (records[record.key] !== record) {
                if (message.kind == WireKind.Status) response = failure(message, WireFailure.UnknownOutcome)
            } else when (message.kind) {
                WireKind.Receipt -> if (record.stage == RpcHostEngineRecordStage.Complete) {
                    droppedBody = markReceiptedLocked(record)
                }
                WireKind.Cancel -> if (record.stage != RpcHostEngineRecordStage.Complete) {
                    record.cancelRequested.value = true
                    cancel = true
                }
                WireKind.Status -> response = snapshotResultLocked(record)
                else -> Unit
            }
            true
        }
        if (droppedBody) publishLocked()
        ScopedControlOutcome(committed, response, cancel)
    }

    internal suspend fun claimQueuedForCompletion(record: RpcHostEngineRecord): Boolean = lock.withLock {
        if (record.stage != RpcHostEngineRecordStage.Queued) {
            false
        } else {
            pending.remove(record)
            // Do not counterfeit a running-handler slot while removing cancelled queued work.
            record.stage = RpcHostEngineRecordStage.Finalizing
            true
        }
    }

    internal suspend fun completeRecord(
        record: RpcHostEngineRecord,
        terminal: WireMessage,
        authorized: Boolean,
        trusted: (PeerFingerprint) -> Boolean,
    ): Pair<RpcHostEngineRecord?, Boolean>? = lock.withLock {
        if (record.stage == RpcHostEngineRecordStage.Complete) return@withLock null
        if (record.stage == RpcHostEngineRecordStage.Running) running--
        if (record.stage == RpcHostEngineRecordStage.Queued) pending.remove(record)
        activeRecords.remove(record.key)
        activePerPeer.computeCount(record.key.peer, -1)
        record.stage = RpcHostEngineRecordStage.Complete
        record.completedAt = clock.now()
        record.request.release()
        record.decodeAllowance.release()
        if (terminal.body == null) record.resultAllowance.release()
        var deliver = false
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
                trimCacheLocked()
            }
            sweepWake.trySend(Unit)
            if (authorized && trusted(record.key.peer)) deliver = true
        } else {
            records.remove(record.key)
            record.authorizationAllowance?.release()
            recordsPerPeer.computeCount(record.key.peer, -1)
        }
        var next: RpcHostEngineRecord? = null
        if (!closed && running < limits.runningCalls && pending.isNotEmpty()) {
            next = pending.removeFirst().also {
                it.stage = RpcHostEngineRecordStage.Running
                running++
                requestRecorder.running(it.key.id, it.key.peer.value, clock.now() - it.admittedAt)
            }
        }
        stats.update { it.copy(completedCalls = it.completedCalls + 1) }
        requestRecorder.finish(
            record.key.id, record.key.peer.value, terminal.kind, terminal.code,
            record.completedAt - record.admittedAt,
        )
        publishLocked()
        next to deliver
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

    private fun snapshotResultLocked(record: RpcHostEngineRecord): WireMessage = when (record.stage) {
        RpcHostEngineRecordStage.Queued,
        RpcHostEngineRecordStage.Running,
        RpcHostEngineRecordStage.Finalizing -> response(record, WireKind.Running)
        RpcHostEngineRecordStage.Complete -> record.result?.retained() ?: response(
            record, WireKind.Failure, code = WireFailure.ResultUnavailable.code,
        )
    }

    private fun expireLocked(maxBatch: Int = Int.MAX_VALUE): Boolean {
        var processed = 0
        while (processed < maxBatch && cachedBodies.isNotEmpty()) {
            val record = cachedBodies.values.first()
            if (clock.now() - record.completedAt < 30_000) break
            dropResultBodyLocked(record)
            processed++
        }
        while (processed < maxBatch && completed.isNotEmpty()) {
            val record = completed.values.first()
            if (clock.now() - record.completedAt < 60_000) break
            removeCompletedRecordLocked(record)
            processed++
        }
        return processed > 0
    }

    private fun markReceiptedLocked(record: RpcHostEngineRecord): Boolean {
        val dropped = dropResultBodyLocked(record)
        if (record.procedure.retrySafety == RpcRetrySafety.Idempotent && !record.receiptAcknowledged) {
            record.receiptAcknowledged = true
            receiptedIdempotent[record.key] = record
            receiptedIdempotentPerPeer.getOrPut(record.key.peer) { LinkedHashSet() }.add(record)
        }
        return dropped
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

    private fun removeCompletedRecordLocked(record: RpcHostEngineRecord) {
        dropResultBodyLocked(record)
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

    private fun trimCacheLocked() {
        while (cachedBytes > limits.resultCacheBytes && cachedBodies.isNotEmpty()) {
            dropResultBodyLocked(cachedBodies.values.first())
        }
    }

    private fun reclaimResultsForLocked(required: Long): Boolean {
        var dropped = false
        while (budget.capacityBytes - budget.retainedBytes.value < required && cachedBodies.isNotEmpty()) {
            if (dropResultBodyLocked(cachedBodies.values.first())) dropped = true
        }
        return dropped
    }

    private fun dropResultBodyLocked(record: RpcHostEngineRecord): Boolean {
        val cached = record.result ?: return false
        if (cached.body == null) return false
        cachedBytes -= cached.body.size
        cachedBodies.remove(record.key)
        record.result = null // Tombstone remains, NEVER permits re-execution.
        cached.release()
        return true
    }

    private fun publishLocked() {
        stats.update {
            it.copy(
                runningCalls = running, queuedCalls = pending.size,
                retainedRecords = records.size, retainedPayloadBytes = budget.retainedBytes.value,
            )
        }
        publishRetainedBytes()
    }

    private companion object {
        const val HOT_PATH_EXPIRE_BATCH: Int = 1_024
        const val UNRECEIPTED_CROSS_PEER_GRACE_MILLIS: Long = 5_000
    }
}

private fun MutableMap<PeerFingerprint, Int>.computeCount(key: PeerFingerprint, delta: Int) {
    val next = (this[key] ?: 0) + delta
    check(next >= 0)
    if (next == 0) remove(key) else this[key] = next
}
