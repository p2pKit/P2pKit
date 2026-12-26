package dev.p2pkit.core.internal

import dev.p2pkit.core.FileTransferFailureKind
import dev.p2pkit.core.FileTransferPhase
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.Platform
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.internal.security.sha256
import dev.p2pkit.core.protocol.FileOfferPayload
import dev.p2pkit.core.protocol.FileResultCode
import dev.p2pkit.core.protocol.Frame
import dev.p2pkit.core.protocol.FrameFlags
import dev.p2pkit.core.protocol.HelloPayload
import dev.p2pkit.core.protocol.MessageId
import dev.p2pkit.core.protocol.P2pProtocol
import dev.p2pkit.core.protocol.PacketType
import dev.p2pkit.core.protocol.ProtocolEvent
import dev.p2pkit.core.protocol.ProtocolFeatures
import dev.p2pkit.core.protocol.ProtocolSessionState
import dev.p2pkit.core.protocol.SecureFileCommit
import dev.p2pkit.core.protocol.SecureFileFinish
import dev.p2pkit.core.protocol.SecureFileOffer
import dev.p2pkit.core.protocol.SecureFileResult
import dev.p2pkit.core.testfixtures.FakeConnectionPair
import dev.p2pkit.core.transfer.FileTransferConfig
import dev.p2pkit.core.transfer.FileTransferDestination
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.PreparedFileSource
import dev.p2pkit.core.transfer.Sha256Digest
import dev.p2pkit.core.transfer.acceptedIdleTimeoutMillis
import dev.p2pkit.core.transfer.isTerminal
import dev.p2pkit.core.transfer.outgoingOfferWatchdogMillis
import dev.p2pkit.core.transport.RawConnection
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.coroutines.CoroutineContext
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import kotlinx.io.write

/**
 * Deterministic regressions for issue #646: cancelling an outgoing terminal
 * path after the entry has been removed from [FileTransferDispatcher.outgoing]
 * (while `OutgoingFileTransferImpl.lifecycleLock` is contended) must still
 * terminalize the public handle and release its [RawSource].
 */
@OptIn(ExperimentalCoroutinesApi::class)
class FileTransferCancellationTerminalizationTest {

    @Test
    fun outgoingOfferWatchdogTerminalizesAndClosesSourceWhenCancelledAfterMapRemoval() = runTest {
        val dispatcherScope = CoroutineScope(coroutineContext + SupervisorJob())
        val protocol = RecordingTestProtocol()
        val config = FileTransferConfig(offerTimeoutMillis = 1_000L, chunkSizeBytes = 64)
        val dispatcher = testDispatcher(dispatcherScope, protocol, config)
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var lockHolder: Job? = null
        try {
            val source = CountingCloseSource(Buffer().apply { write(ByteArray(32) { 1 }) })
            val transfer = dispatcher.sendFile(
                name = "offer-timeout.bin",
                sizeBytes = 32L,
                mimeType = null,
                source = source
            ) as OutgoingFileTransferImpl
            val transferId = protocol.fileOffers.single()

            lockHolder = launch {
                transfer.withLifecycleLockForTest {
                    lockHeld.complete(Unit)
                    releaseLock.await()
                }
            }
            runCurrent()
            assertTrue(lockHeld.isCompleted)

            advanceTimeBy(config.outgoingOfferWatchdogMillis)
            runCurrent()
            assertFalse(
                dispatcher.outgoing.containsKey(transferId),
                "offer watchdog must already have removed the outgoing entry before cancelling"
            )
            assertIs<FileTransferState.Offered>(transfer.state.value)
            assertEquals(0, source.closeCount)

            // Cancel the watchdog scope while terminalizeOutgoing is parked on lifecycleLock.
            dispatcherScope.cancel()
            runCurrent()

            releaseLock.complete(Unit)
            lockHolder.join()
            runCurrent()

            val failed = assertIs<FileTransferState.Failed>(transfer.state.value)
            val err = assertIs<P2pError.FileTransferFailed>(failed.error)
            assertEquals(FileTransferFailureKind.TIMEOUT, err.kind)
            assertEquals(FileTransferPhase.OFFER, err.phase)
            assertEquals(1, source.closeCount)
            assertFalse(transfer.retainsSource())
            assertEquals(transferId, protocol.fileCancels.single().first)
        } finally {
            releaseLock.complete(Unit)
            lockHolder?.join()
            dispatcher.closeAll("test cleanup")
            dispatcherScope.cancel()
        }
    }

    @Test
    fun onFileRejectTerminalizesAndClosesSourceWhenCancelledAfterMapRemoval() = runTest {
        val dispatcherScope = CoroutineScope(coroutineContext + SupervisorJob())
        val protocol = RecordingTestProtocol()
        val dispatcher = testDispatcher(dispatcherScope, protocol)
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var lockHolder: Job? = null
        try {
            val source = CountingCloseSource(Buffer().apply { write(ByteArray(24) { 2 }) })
            val transfer = dispatcher.sendFile("rejected.bin", 24L, null, source) as OutgoingFileTransferImpl
            val transferId = protocol.fileOffers.single()

            lockHolder = launch {
                transfer.withLifecycleLockForTest {
                    lockHeld.complete(Unit)
                    releaseLock.await()
                }
            }
            runCurrent()
            assertTrue(lockHeld.isCompleted)

            val rejectJob = launch { dispatcher.onFileReject(transferId, "declined") }
            runCurrent()
            assertFalse(dispatcher.outgoing.containsKey(transferId))
            assertFalse(rejectJob.isCompleted)
            assertEquals(0, source.closeCount)

            rejectJob.cancel()
            runCurrent()
            assertFalse(rejectJob.isCompleted, "post-removal terminalization must run non-cancellably")

            releaseLock.complete(Unit)
            lockHolder.join()
            rejectJob.join()
            runCurrent()

            assertTrue(rejectJob.isCancelled)
            assertEquals(FileTransferState.Rejected("declined"), transfer.state.value)
            assertEquals(1, source.closeCount)
            assertFalse(transfer.retainsSource())
        } finally {
            releaseLock.complete(Unit)
            lockHolder?.join()
            dispatcher.closeAll("test cleanup")
            dispatcherScope.cancel()
        }
    }

    @Test
    fun onFileCommitTerminalizesCommittedAndInvalidTransitionWhenCancelledAfterMapRemoval() = runTest {
        // 1. Valid FILE_COMMIT while in COMMIT_WAIT must still reach Completed even if cancelled.
        val secureScope = CoroutineScope(coroutineContext + SupervisorJob())
        val secureProtocol = RecordingTestProtocol()
        val secureDispatcher = testDispatcher(
            scope = secureScope,
            protocol = secureProtocol,
            protocolState = secureProtocolState()
        )
        val secureLockHeld = CompletableDeferred<Unit>()
        val releaseSecureLock = CompletableDeferred<Unit>()
        var secureLockHolder: Job? = null
        try {
            val payload = ByteArray(16) { (it + 1).toByte() }
            val digest = sha256(payload)
            val openedSources = mutableListOf<CountingCloseSource>()
            val prepared = StaticPreparedSource(payload, digest) { openedSources += it }
            val transfer = secureDispatcher.sendPreparedFile(
                name = "secure-commit.bin",
                mimeType = null,
                source = prepared
            ) as OutgoingFileTransferImpl
            val offer = secureProtocol.secureOffers.single()

            secureDispatcher.onFileAccept(offer.transferId)
            runCurrent()
            assertEquals(offer.transferId, secureProtocol.fileFinishes.single().transferId)
            assertTrue(secureDispatcher.outgoing.containsKey(offer.transferId))
            assertFalse(transfer.state.value.isTerminal())
            assertEquals(1, openedSources.single().closeCount)

            secureLockHolder = launch {
                transfer.withLifecycleLockForTest {
                    secureLockHeld.complete(Unit)
                    releaseSecureLock.await()
                }
            }
            runCurrent()
            assertTrue(secureLockHeld.isCompleted)

            val commit = SecureFileCommit(
                transferId = offer.transferId,
                sizeBytes = payload.size.toLong(),
                contentDigest = digest,
                offerHash = offer.offerHash
            )
            val commitJob = launch { secureDispatcher.onFileCommit(commit) }
            runCurrent()
            assertFalse(secureDispatcher.outgoing.containsKey(offer.transferId))
            assertFalse(commitJob.isCompleted)

            commitJob.cancel()
            runCurrent()
            assertFalse(commitJob.isCompleted)

            releaseSecureLock.complete(Unit)
            secureLockHolder.join()
            commitJob.join()
            runCurrent()

            assertTrue(commitJob.isCancelled)
            assertIs<FileTransferState.Completed>(transfer.state.value)
        } finally {
            releaseSecureLock.complete(Unit)
            secureLockHolder?.join()
            secureDispatcher.closeAll("test cleanup")
            secureScope.cancel()
        }

        // 2. Invalid-phase FILE_COMMIT while OFFERED must still fail and close the retained RawSource.
        val legacyScope = CoroutineScope(coroutineContext + SupervisorJob())
        val legacyProtocol = RecordingTestProtocol()
        val legacyDispatcher = testDispatcher(legacyScope, legacyProtocol)
        val legacyLockHeld = CompletableDeferred<Unit>()
        val releaseLegacyLock = CompletableDeferred<Unit>()
        var legacyLockHolder: Job? = null
        try {
            val source = CountingCloseSource(Buffer().apply { write(ByteArray(16) { 3 }) })
            val transfer = legacyDispatcher.sendFile(
                name = "invalid-commit.bin",
                sizeBytes = 16L,
                mimeType = null,
                source = source
            ) as OutgoingFileTransferImpl
            val transferId = legacyProtocol.fileOffers.single()

            legacyLockHolder = launch {
                transfer.withLifecycleLockForTest {
                    legacyLockHeld.complete(Unit)
                    releaseLegacyLock.await()
                }
            }
            runCurrent()
            assertTrue(legacyLockHeld.isCompleted)

            val bogusDigest = sha256(ByteArray(16) { 3 })
            val commitJob = launch {
                legacyDispatcher.onFileCommit(
                    SecureFileCommit(transferId, 16L, bogusDigest, bogusDigest)
                )
            }
            runCurrent()
            assertFalse(legacyDispatcher.outgoing.containsKey(transferId))
            assertFalse(commitJob.isCompleted)

            commitJob.cancel()
            runCurrent()
            assertFalse(commitJob.isCompleted)

            releaseLegacyLock.complete(Unit)
            legacyLockHolder.join()
            commitJob.join()
            runCurrent()

            val failed = assertIs<FileTransferState.Failed>(transfer.state.value)
            val err = assertIs<P2pError.FileTransferFailed>(failed.error)
            assertEquals(FileTransferFailureKind.TRANSFER_PROTOCOL, err.kind)
            assertEquals(1, source.closeCount)
            assertFalse(transfer.retainsSource())
        } finally {
            releaseLegacyLock.complete(Unit)
            legacyLockHolder?.join()
            legacyDispatcher.closeAll("test cleanup")
            legacyScope.cancel()
        }
    }

    @Test
    fun onFileResultTerminalizesAndClosesSourceWhenCancelledAfterMapRemoval() = runTest {
        val dispatcherScope = CoroutineScope(coroutineContext + SupervisorJob())
        val protocol = RecordingTestProtocol()
        val dispatcher = testDispatcher(dispatcherScope, protocol)
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var lockHolder: Job? = null
        try {
            val source = CountingCloseSource(Buffer().apply { write(ByteArray(20) { 4 }) })
            val transfer = dispatcher.sendFile("result-fail.bin", 20L, null, source) as OutgoingFileTransferImpl
            val transferId = protocol.fileOffers.single()

            lockHolder = launch {
                transfer.withLifecycleLockForTest {
                    lockHeld.complete(Unit)
                    releaseLock.await()
                }
            }
            runCurrent()
            assertTrue(lockHeld.isCompleted)

            val resultJob = launch {
                dispatcher.onFileResult(
                    SecureFileResult(
                        transferId = transferId,
                        code = FileResultCode.STORAGE_FAILURE,
                        phase = FileTransferPhase.RECEIVE,
                        reason = "disk full"
                    )
                )
            }
            runCurrent()
            assertFalse(dispatcher.outgoing.containsKey(transferId))
            assertFalse(resultJob.isCompleted)
            assertEquals(0, source.closeCount)

            resultJob.cancel()
            runCurrent()
            assertFalse(resultJob.isCompleted)

            releaseLock.complete(Unit)
            lockHolder.join()
            resultJob.join()
            runCurrent()

            val failed = assertIs<FileTransferState.Failed>(transfer.state.value)
            val err = assertIs<P2pError.FileTransferFailed>(failed.error)
            assertEquals(FileTransferFailureKind.STORAGE, err.kind)
            assertEquals(1, source.closeCount)
            assertFalse(transfer.retainsSource())
        } finally {
            releaseLock.complete(Unit)
            lockHolder?.join()
            dispatcher.closeAll("test cleanup")
            dispatcherScope.cancel()
        }
    }

    @Test
    fun onFileCancelTerminalizesAndClosesSourceWhenCancelledAfterMapRemoval() = runTest {
        val dispatcherScope = CoroutineScope(coroutineContext + SupervisorJob())
        val protocol = RecordingTestProtocol()
        val dispatcher = testDispatcher(dispatcherScope, protocol)
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var lockHolder: Job? = null
        try {
            val source = CountingCloseSource(Buffer().apply { write(ByteArray(20) { 5 }) })
            val transfer = dispatcher.sendFile("remote-cancel.bin", 20L, null, source) as OutgoingFileTransferImpl
            val transferId = protocol.fileOffers.single()

            lockHolder = launch {
                transfer.withLifecycleLockForTest {
                    lockHeld.complete(Unit)
                    releaseLock.await()
                }
            }
            runCurrent()
            assertTrue(lockHeld.isCompleted)

            val cancelJob = launch { dispatcher.onFileCancel(transferId, "peer cancelled") }
            runCurrent()
            assertFalse(dispatcher.outgoing.containsKey(transferId))
            assertFalse(cancelJob.isCompleted)
            assertEquals(0, source.closeCount)

            cancelJob.cancel()
            runCurrent()
            assertFalse(cancelJob.isCompleted)

            releaseLock.complete(Unit)
            lockHolder.join()
            cancelJob.join()
            runCurrent()

            assertEquals(FileTransferState.Cancelled("peer cancelled"), transfer.state.value)
            assertEquals(1, source.closeCount)
            assertFalse(transfer.retainsSource())
        } finally {
            releaseLock.complete(Unit)
            lockHolder?.join()
            dispatcher.closeAll("test cleanup")
            dispatcherScope.cancel()
        }
    }

    @Test
    fun sendFileCancellationRollbackCompletesUnderContendedDispatcherLock() = runTest {
        val dispatcherScope = CoroutineScope(coroutineContext + SupervisorJob())
        val offerEntered = CompletableDeferred<MessageId>()
        val releaseOffer = CompletableDeferred<Unit>()
        val protocol = RecordingTestProtocol(
            onSendFileOffer = { transferId ->
                offerEntered.complete(transferId)
                releaseOffer.await()
            }
        )
        val dispatcher = testDispatcher(dispatcherScope, protocol)
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var lockHolder: Job? = null
        try {
            val source = CountingCloseSource(Buffer().apply { write(ByteArray(24) { 6 }) })
            val sendJob = launch { dispatcher.sendFile("cancel-offer.bin", 24L, null, source) }
            val transferId = offerEntered.await()
            val handle = dispatcher.outgoing.getValue(transferId).handle

            lockHolder = launch {
                dispatcher.lock.withLock {
                    lockHeld.complete(Unit)
                    releaseLock.await()
                }
            }
            runCurrent()
            assertTrue(lockHeld.isCompleted)

            sendJob.cancel()
            runCurrent()
            assertFalse(sendJob.isCompleted, "rollback must wait for contended dispatcher lock")
            assertTrue(dispatcher.outgoing.containsKey(transferId))
            assertEquals(0, source.closeCount)

            releaseLock.complete(Unit)
            lockHolder.join()
            sendJob.join()
            runCurrent()

            assertTrue(sendJob.isCancelled)
            assertFalse(dispatcher.outgoing.containsKey(transferId))
            assertIs<FileTransferState.Cancelled>(handle.state.value)
            assertEquals(1, source.closeCount)
            assertFalse(handle.retainsSource())
            assertEquals(transferId, protocol.fileCancels.single().first)
        } finally {
            releaseOffer.complete(Unit)
            releaseLock.complete(Unit)
            lockHolder?.join()
            dispatcher.closeAll("test cleanup")
            dispatcherScope.cancel()
        }
    }

    @Test
    fun sendFileWriteFailureRollbackCompletesWhenCancelledUnderContendedLock() = runTest {
        val dispatcherScope = CoroutineScope(coroutineContext + SupervisorJob())
        val offerEntered = CompletableDeferred<MessageId>()
        val failOffer = CompletableDeferred<Unit>()
        val protocol = RecordingTestProtocol(
            onSendFileOffer = { transferId ->
                offerEntered.complete(transferId)
                failOffer.await()
                throw IllegalStateException("simulated FILE_OFFER write failure")
            }
        )
        val dispatcher = testDispatcher(dispatcherScope, protocol)
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var lockHolder: Job? = null
        try {
            val source = CountingCloseSource(Buffer().apply { write(ByteArray(24) { 7 }) })
            val sendJob = launch { dispatcher.sendFile("fail-offer.bin", 24L, null, source) }
            val transferId = offerEntered.await()
            val handle = dispatcher.outgoing.getValue(transferId).handle

            lockHolder = launch {
                dispatcher.lock.withLock {
                    lockHeld.complete(Unit)
                    releaseLock.await()
                }
            }
            runCurrent()
            assertTrue(lockHeld.isCompleted)

            failOffer.complete(Unit)
            runCurrent()
            assertFalse(sendJob.isCompleted, "failure rollback must be parked on contended lock")

            sendJob.cancel()
            runCurrent()
            assertFalse(sendJob.isCompleted, "failure rollback must finish non-cancellably")

            releaseLock.complete(Unit)
            lockHolder.join()
            sendJob.join()
            runCurrent()

            assertTrue(sendJob.isCancelled)
            assertFalse(dispatcher.outgoing.containsKey(transferId))
            val failed = assertIs<FileTransferState.Failed>(handle.state.value)
            val err = assertIs<P2pError.FileTransferFailed>(failed.error)
            assertEquals(FileTransferFailureKind.TRANSPORT, err.kind)
            assertEquals(1, source.closeCount)
            assertFalse(handle.retainsSource())
            assertEquals(transferId, protocol.fileCancels.single().first)
        } finally {
            failOffer.complete(Unit)
            releaseLock.complete(Unit)
            lockHolder?.join()
            dispatcher.closeAll("test cleanup")
            dispatcherScope.cancel()
        }
    }

    @Test
    fun sendPreparedFileRollbackCompletesUnderContendedLockAndCancellation() = runTest {
        // 1. Cancellation path during secure FILE_OFFER write.
        val cancelScope = CoroutineScope(coroutineContext + SupervisorJob())
        val cancelOfferEntered = CompletableDeferred<MessageId>()
        val releaseCancelOffer = CompletableDeferred<Unit>()
        val cancelProtocol = RecordingTestProtocol(
            onSendSecureFileOffer = { offer ->
                cancelOfferEntered.complete(offer.transferId)
                releaseCancelOffer.await()
            }
        )
        val cancelDispatcher = testDispatcher(cancelScope, cancelProtocol, protocolState = secureProtocolState())
        val cancelLockHeld = CompletableDeferred<Unit>()
        val releaseCancelLock = CompletableDeferred<Unit>()
        var cancelLockHolder: Job? = null
        try {
            val payload = ByteArray(16) { 8 }
            val prepared = StaticPreparedSource(payload, sha256(payload)) {}
            val sendJob = launch { cancelDispatcher.sendPreparedFile("secure-cancel.bin", null, prepared) }
            val transferId = cancelOfferEntered.await()
            val handle = cancelDispatcher.outgoing.getValue(transferId).handle

            cancelLockHolder = launch {
                cancelDispatcher.lock.withLock {
                    cancelLockHeld.complete(Unit)
                    releaseCancelLock.await()
                }
            }
            runCurrent()
            assertTrue(cancelLockHeld.isCompleted)

            sendJob.cancel()
            runCurrent()
            assertFalse(sendJob.isCompleted)
            assertTrue(cancelDispatcher.outgoing.containsKey(transferId))

            releaseCancelLock.complete(Unit)
            cancelLockHolder.join()
            sendJob.join()
            runCurrent()

            assertTrue(sendJob.isCancelled)
            assertFalse(cancelDispatcher.outgoing.containsKey(transferId))
            assertIs<FileTransferState.Cancelled>(handle.state.value)
            assertEquals(transferId, cancelProtocol.fileCancels.single().first)
        } finally {
            releaseCancelOffer.complete(Unit)
            releaseCancelLock.complete(Unit)
            cancelLockHolder?.join()
            cancelDispatcher.closeAll("test cleanup")
            cancelScope.cancel()
        }

        // 2. Write-failure path cancelled while rollback waits on contended lock.
        val failScope = CoroutineScope(coroutineContext + SupervisorJob())
        val failOfferEntered = CompletableDeferred<MessageId>()
        val triggerFailOffer = CompletableDeferred<Unit>()
        val failProtocol = RecordingTestProtocol(
            onSendSecureFileOffer = { offer ->
                failOfferEntered.complete(offer.transferId)
                triggerFailOffer.await()
                throw IllegalStateException("simulated secure FILE_OFFER write failure")
            }
        )
        val failDispatcher = testDispatcher(failScope, failProtocol, protocolState = secureProtocolState())
        val failLockHeld = CompletableDeferred<Unit>()
        val releaseFailLock = CompletableDeferred<Unit>()
        var failLockHolder: Job? = null
        try {
            val payload = ByteArray(16) { 9 }
            val prepared = StaticPreparedSource(payload, sha256(payload)) {}
            val sendJob = launch { failDispatcher.sendPreparedFile("secure-fail.bin", null, prepared) }
            val transferId = failOfferEntered.await()
            val handle = failDispatcher.outgoing.getValue(transferId).handle

            failLockHolder = launch {
                failDispatcher.lock.withLock {
                    failLockHeld.complete(Unit)
                    releaseFailLock.await()
                }
            }
            runCurrent()
            assertTrue(failLockHeld.isCompleted)

            triggerFailOffer.complete(Unit)
            runCurrent()
            assertFalse(sendJob.isCompleted)

            sendJob.cancel()
            runCurrent()
            assertFalse(sendJob.isCompleted)

            releaseFailLock.complete(Unit)
            failLockHolder.join()
            sendJob.join()
            runCurrent()

            assertTrue(sendJob.isCancelled)
            assertFalse(failDispatcher.outgoing.containsKey(transferId))
            val failed = assertIs<FileTransferState.Failed>(handle.state.value)
            val err = assertIs<P2pError.FileTransferFailed>(failed.error)
            assertEquals(FileTransferFailureKind.TRANSPORT, err.kind)
            assertEquals(transferId, failProtocol.fileCancels.single().first)
        } finally {
            triggerFailOffer.complete(Unit)
            releaseFailLock.complete(Unit)
            failLockHolder?.join()
            failDispatcher.closeAll("test cleanup")
            failScope.cancel()
        }
    }

    @Test
    fun acceptOfferUninstalledRollbackCompletesUnderContendedLockAndCancellation() = runTest {
        val dispatcherScope = CoroutineScope(coroutineContext + SupervisorJob())
        val protocol = RecordingTestProtocol()
        val openDispatcher = PausableTestDispatcher()
        val dispatcher = testDispatcher(
            dispatcherScope,
            protocol,
            protocolState = secureProtocolState(),
            independentOperationDispatcher = openDispatcher
        )
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var lockHolder: Job? = null
        try {
            val transferId = MessageId(ByteArray(16) { (it + 11).toByte() })
            val payload = FileOfferPayload(name = "raced-accept.bin", sizeBytes = 16L, mimeType = null)
            val secureOffer = SecureFileOffer.create(
                transferId = transferId,
                name = payload.name,
                sizeBytes = payload.sizeBytes,
                mimeType = payload.mimeType,
                digest = sha256(ByteArray(16) { 10 })
            )
            dispatcher.onFileOffer(transferId, payload, secureOffer)
            val session = dispatcher.pendingFileOffers.value.single() as IncomingFileSession

            val destination = CountingAbortDestination(
                onOpen = {
                    session.transitionTerminalWithoutCleanup(FileTransferState.Cancelled("raced terminal"))
                    Buffer()
                }
            )

            val acceptJob = launch { dispatcher.acceptOffer(session, destination) }
            runCurrent()
            assertTrue(openDispatcher.dispatched.isCompleted)

            lockHolder = launch {
                dispatcher.lock.withLock {
                    lockHeld.complete(Unit)
                    releaseLock.await()
                }
            }
            runCurrent()
            assertTrue(lockHeld.isCompleted)

            openDispatcher.runQueued()
            runCurrent()
            assertFalse(acceptJob.isCompleted, "uninstalled rollback must wait on contended lock")
            assertEquals(0, destination.abortCount)

            acceptJob.cancel()
            runCurrent()
            assertFalse(acceptJob.isCompleted, "uninstalled rollback must run non-cancellably")

            releaseLock.complete(Unit)
            lockHolder.join()
            acceptJob.join()
            runCurrent()

            assertTrue(acceptJob.isCancelled)
            assertFalse(dispatcher.incoming.containsKey(transferId))
            assertTrue(dispatcher.terminalIncoming.containsKey(transferId))
            assertEquals(1, destination.abortCount)
            assertEquals(transferId, protocol.fileCancels.single().first)
        } finally {
            openDispatcher.runQueued()
            releaseLock.complete(Unit)
            lockHolder?.join()
            dispatcher.closeAll("test cleanup")
            dispatcherScope.cancel()
        }
    }

    @Test
    fun legacyAcceptOfferCancellationDuringInstallReceiverRollsBackAndUnblocksFileDone() = runTest {
        val dispatcherScope = CoroutineScope(coroutineContext + SupervisorJob())
        val protocol = RecordingTestProtocol()
        val dispatcher = testDispatcher(dispatcherScope, protocol)
        val lockHeld = CompletableDeferred<Unit>()
        val releaseLock = CompletableDeferred<Unit>()
        var lockHolder: Job? = null
        try {
            val transferId = MessageId(ByteArray(16) { (it + 21).toByte() })
            val payload = FileOfferPayload(name = "legacy-cancel.bin", sizeBytes = 16L, mimeType = null)
            dispatcher.onFileOffer(transferId, payload)
            val session = dispatcher.pendingFileOffers.value.single() as IncomingFileSession
            val entry = dispatcher.incoming.getValue(transferId)

            lockHolder = launch {
                session.withOperationLockForTest {
                    lockHeld.complete(Unit)
                    releaseLock.await()
                }
            }
            runCurrent()
            assertTrue(lockHeld.isCompleted)

            val acceptJob = launch { dispatcher.acceptOffer(session, Buffer()) }
            runCurrent()
            assertEquals(IncomingPhase.ACCEPTING, entry.phase)
            assertFalse(acceptJob.isCompleted)
            assertFalse(entry.acceptanceCommitted.isCompleted)

            val fileDoneJob = launch { dispatcher.onFileDone(transferId) }
            runCurrent()
            assertFalse(fileDoneJob.isCompleted, "FILE_DONE must await acceptanceCommitted while ACCEPTING")

            acceptJob.cancel()
            runCurrent()

            assertTrue(acceptJob.isCompleted)
            assertTrue(acceptJob.isCancelled)
            assertTrue(fileDoneJob.isCompleted, "FILE_DONE must unblock instead of deadlocking routeEvents")
            assertFalse(fileDoneJob.isCancelled)
            assertTrue(entry.acceptanceCommitted.isCompleted)
            assertFalse(entry.acceptanceCommitted.await())
            assertFalse(dispatcher.incoming.containsKey(transferId))
            assertTrue(dispatcher.pendingFileOffers.value.isEmpty())
            assertIs<FileTransferState.Cancelled>(session.state.value)
            assertEquals(transferId, protocol.fileCancels.single().first)
        } finally {
            releaseLock.complete(Unit)
            lockHolder?.join()
            dispatcher.closeAll("test cleanup")
            dispatcherScope.cancel()
        }
    }

    @Test
    fun chunkZeroTimeoutDuringAcceptingPhaseTerminalizesTransferAndCompletesAcceptanceCommitted() = runTest {
        // 1. Legacy transfer: chunk-0 write times out before ACCEPTING flips to ACCEPTED.
        val legacyScope = CoroutineScope(coroutineContext + SupervisorJob())
        val legacyProtocol = RecordingTestProtocol()
        val legacyChunkDispatcher = PausableTestDispatcher()
        val legacyAcceptDispatcher = PausableTestDispatcher()
        val legacyDeadlineDispatcher = StandardTestDispatcher(testScheduler)
        val config = FileTransferConfig(offerTimeoutMillis = 1_000L, chunkSizeBytes = 64)
        val legacyDispatcher = testDispatcher(
            scope = legacyScope,
            protocol = legacyProtocol,
            config = config,
            independentOperationDispatcher = legacyChunkDispatcher,
            operationDeadlineDispatcher = legacyDeadlineDispatcher
        )
        try {
            val transferId = MessageId(ByteArray(16) { (it + 31).toByte() })
            val payload = FileOfferPayload(name = "chunk0-legacy.bin", sizeBytes = 16L, mimeType = null)
            legacyDispatcher.onFileOffer(transferId, payload)
            val session = legacyDispatcher.pendingFileOffers.value.single() as IncomingFileSession
            val entry = legacyDispatcher.incoming.getValue(transferId)

            val acceptJob = launch(legacyAcceptDispatcher) { legacyDispatcher.acceptOffer(session, Buffer()) }
            legacyAcceptDispatcher.runQueued()
            runCurrent()
            assertEquals(IncomingPhase.ACCEPTING, entry.phase)
            assertEquals(listOf(transferId), legacyProtocol.fileAccepts)
            assertFalse(entry.acceptanceCommitted.isCompleted)
            assertFalse(acceptJob.isCompleted)

            val chunk0 = Frame(
                type = PacketType.FILE_DATA,
                flags = FrameFlags.LAST_CHUNK.toByte(),
                messageId = transferId,
                chunkIndex = 0,
                totalChunks = 1,
                payload = ByteArray(16) { 1 }
            )
            val dataJob = launch { legacyDispatcher.onFileData(chunk0) }
            val fileDoneJob = launch { legacyDispatcher.onFileDone(transferId) }
            runCurrent()
            assertFalse(dataJob.isCompleted)
            assertFalse(fileDoneJob.isCompleted)

            advanceTimeBy(config.acceptedIdleTimeoutMillis)
            runCurrent()

            assertTrue(dataJob.isCompleted)
            assertTrue(fileDoneJob.isCompleted, "FILE_DONE must unblock once chunk-0 timeout removes ACCEPTING")
            assertFalse(fileDoneJob.isCancelled)
            assertTrue(entry.acceptanceCommitted.isCompleted)
            assertFalse(entry.acceptanceCommitted.await())
            assertFalse(legacyDispatcher.incoming.containsKey(transferId))
            assertTrue(legacyDispatcher.pendingFileOffers.value.isEmpty())
            val failed = assertIs<FileTransferState.Failed>(session.state.value)
            val err = assertIs<P2pError.FileTransferFailed>(failed.error)
            assertEquals(FileTransferFailureKind.TIMEOUT, err.kind)
            assertEquals(FileTransferPhase.RECEIVE, err.phase)
            assertEquals(transferId, legacyProtocol.fileCancels.single().first)

            legacyAcceptDispatcher.runQueued()
            runCurrent()
            acceptJob.join()
            assertFalse(acceptJob.isCancelled)
            assertEquals(null, entry.idleTimer)
            assertEquals(null, entry.overallTimer)
        } finally {
            legacyChunkDispatcher.runQueued()
            legacyAcceptDispatcher.runQueued()
            legacyDispatcher.closeAll("test cleanup")
            legacyScope.cancel()
        }

        // 2. Secure transfer: chunk-0 write times out during ACCEPTING and records terminal FILE_RESULT.
        val secureScope = CoroutineScope(coroutineContext + SupervisorJob())
        val secureProtocol = RecordingTestProtocol()
        val secureWorkerDispatcher = PausableTestDispatcher()
        val secureAcceptDispatcher = PausableTestDispatcher()
        val secureDeadlineDispatcher = StandardTestDispatcher(testScheduler)
        val secureDispatcher = testDispatcher(
            scope = secureScope,
            protocol = secureProtocol,
            config = config,
            protocolState = secureProtocolState(),
            independentOperationDispatcher = secureWorkerDispatcher,
            operationDeadlineDispatcher = secureDeadlineDispatcher
        )
        try {
            val transferId = MessageId(ByteArray(16) { (it + 41).toByte() })
            val payload = FileOfferPayload(name = "chunk0-secure.bin", sizeBytes = 16L, mimeType = null)
            val secureOffer = SecureFileOffer.create(
                transferId = transferId,
                name = payload.name,
                sizeBytes = payload.sizeBytes,
                mimeType = payload.mimeType,
                digest = sha256(ByteArray(16) { 2 })
            )
            secureDispatcher.onFileOffer(transferId, payload, secureOffer)
            val session = secureDispatcher.pendingFileOffers.value.single() as IncomingFileSession
            val entry = secureDispatcher.incoming.getValue(transferId)
            val destination = CountingAbortDestination { Buffer() }

            val acceptJob = launch(secureAcceptDispatcher) { secureDispatcher.acceptOffer(session, destination) }
            // Step 1: openSink runs on secureWorkerDispatcher; pump it, then resume acceptJob into FILE_ACCEPT.
            secureAcceptDispatcher.runQueued()
            secureWorkerDispatcher.runQueued()
            runCurrent()
            secureAcceptDispatcher.runQueued()
            runCurrent()
            assertEquals(IncomingPhase.ACCEPTING, entry.phase)
            assertEquals(listOf(transferId), secureProtocol.secureFileAccepts)
            assertFalse(entry.acceptanceCommitted.isCompleted)
            assertFalse(acceptJob.isCompleted)

            val chunk0 = Frame(
                type = PacketType.FILE_DATA,
                flags = FrameFlags.LAST_CHUNK.toByte(),
                messageId = transferId,
                chunkIndex = 0,
                totalChunks = 1,
                payload = ByteArray(16) { 2 }
            )
            val dataJob = launch { secureDispatcher.onFileData(chunk0) }
            runCurrent()
            assertFalse(dataJob.isCompleted)

            advanceTimeBy(config.acceptedIdleTimeoutMillis)
            runCurrent()

            assertTrue(dataJob.isCompleted)
            assertTrue(entry.acceptanceCommitted.isCompleted)
            assertFalse(entry.acceptanceCommitted.await())
            assertFalse(secureDispatcher.incoming.containsKey(transferId))
            assertTrue(secureDispatcher.terminalIncoming.containsKey(transferId))
            assertEquals(1, destination.abortCount)
            val failed = assertIs<FileTransferState.Failed>(session.state.value)
            val err = assertIs<P2pError.FileTransferFailed>(failed.error)
            assertEquals(FileTransferFailureKind.TIMEOUT, err.kind)
            assertEquals(FileTransferPhase.RECEIVE, err.phase)
            val wireResult = secureProtocol.fileResults.single()
            assertEquals(transferId, wireResult.transferId)
            assertEquals(FileResultCode.TIMEOUT, wireResult.code)
            assertEquals(FileTransferPhase.RECEIVE, wireResult.phase)

            secureAcceptDispatcher.runQueued()
            runCurrent()
            acceptJob.join()
            assertFalse(acceptJob.isCancelled)
        } finally {
            secureWorkerDispatcher.runQueued()
            secureAcceptDispatcher.runQueued()
            secureDispatcher.closeAll("test cleanup")
            secureScope.cancel()
        }
    }

    @Test
    fun cancelAndRejectEmitBestEffortWireFramesNonCancellablyAndPropagateCancellation() = runTest {
        // 1. cancelOutgoing cancelled while waiting on lifecycleLock still emits FILE_CANCEL and rethrows.
        val outScope = CoroutineScope(coroutineContext + SupervisorJob())
        val outProtocol = RecordingTestProtocol()
        val outDispatcher = testDispatcher(outScope, outProtocol)
        val outLockHeld = CompletableDeferred<Unit>()
        val releaseOutLock = CompletableDeferred<Unit>()
        var outLockHolder: Job? = null
        try {
            val source = CountingCloseSource(Buffer().apply { write(ByteArray(16) { 12 }) })
            val transfer = outDispatcher.sendFile("cancel-wire.bin", 16L, null, source) as OutgoingFileTransferImpl
            val transferId = outProtocol.fileOffers.single()

            outLockHolder = launch {
                transfer.withLifecycleLockForTest {
                    outLockHeld.complete(Unit)
                    releaseOutLock.await()
                }
            }
            runCurrent()
            assertTrue(outLockHeld.isCompleted)

            val cancelJob = launch { outDispatcher.cancelOutgoing(transfer, "user cancelled") }
            runCurrent()
            assertFalse(outDispatcher.outgoing.containsKey(transferId))
            assertFalse(cancelJob.isCompleted)

            cancelJob.cancel()
            runCurrent()
            assertFalse(cancelJob.isCompleted, "post-removal cancelOutgoing must finish non-cancellably")

            releaseOutLock.complete(Unit)
            outLockHolder.join()
            cancelJob.join()
            runCurrent()

            assertTrue(cancelJob.isCancelled)
            assertEquals(FileTransferState.Cancelled("user cancelled"), transfer.state.value)
            assertEquals(1, source.closeCount)
            assertEquals(transferId to "user cancelled", outProtocol.fileCancels.single())
        } finally {
            releaseOutLock.complete(Unit)
            outLockHolder?.join()
            outDispatcher.closeAll("test cleanup")
            outScope.cancel()
        }

        // 2. rejectOffer cancelled while FILE_REJECT write is in flight still completes emission and rethrows.
        val rejectScope = CoroutineScope(coroutineContext + SupervisorJob())
        val rejectEntered = CompletableDeferred<Unit>()
        val releaseReject = CompletableDeferred<Unit>()
        val rejectProtocol = RecordingTestProtocol(
            onSendFileReject = { _, _ ->
                rejectEntered.complete(Unit)
                releaseReject.await()
            }
        )
        val rejectDispatcher = testDispatcher(rejectScope, rejectProtocol)
        try {
            val transferId = MessageId(ByteArray(16) { (it + 51).toByte() })
            rejectDispatcher.onFileOffer(transferId, FileOfferPayload("reject-wire.bin", 16L, null))
            val session = rejectDispatcher.pendingFileOffers.value.single() as IncomingFileSession

            val rejectJob = launch { rejectDispatcher.rejectOffer(session, "declined") }
            runCurrent()
            assertTrue(rejectEntered.isCompleted)
            assertFalse(rejectJob.isCompleted)

            rejectJob.cancel()
            runCurrent()
            assertFalse(rejectJob.isCompleted, "FILE_REJECT emission must complete non-cancellably")

            releaseReject.complete(Unit)
            rejectJob.join()
            runCurrent()

            assertTrue(rejectJob.isCancelled)
            assertEquals(FileTransferState.Rejected("declined"), session.state.value)
            assertEquals(transferId to "declined", rejectProtocol.fileRejects.single())
        } finally {
            releaseReject.complete(Unit)
            rejectDispatcher.closeAll("test cleanup")
            rejectScope.cancel()
        }

        // 3. cancelIncoming cancelled while FILE_CANCEL write is in flight still completes emission and rethrows.
        val cancelInScope = CoroutineScope(coroutineContext + SupervisorJob())
        val cancelInEntered = CompletableDeferred<Unit>()
        val releaseCancelIn = CompletableDeferred<Unit>()
        val cancelInProtocol = RecordingTestProtocol(
            onSendFileCancel = { _, _ ->
                cancelInEntered.complete(Unit)
                releaseCancelIn.await()
            }
        )
        val cancelInDispatcher = testDispatcher(cancelInScope, cancelInProtocol)
        try {
            val transferId = MessageId(ByteArray(16) { (it + 61).toByte() })
            cancelInDispatcher.onFileOffer(transferId, FileOfferPayload("cancel-in-wire.bin", 16L, null))
            val session = cancelInDispatcher.pendingFileOffers.value.single() as IncomingFileSession
            cancelInDispatcher.acceptOffer(session, Buffer())

            val cancelJob = launch { cancelInDispatcher.cancelIncoming(session, "stop now") }
            runCurrent()
            assertTrue(cancelInEntered.isCompleted)
            assertFalse(cancelJob.isCompleted)

            cancelJob.cancel()
            runCurrent()
            assertFalse(cancelJob.isCompleted, "FILE_CANCEL emission must complete non-cancellably")

            releaseCancelIn.complete(Unit)
            cancelJob.join()
            runCurrent()

            assertTrue(cancelJob.isCancelled)
            assertEquals(FileTransferState.Cancelled("stop now"), session.state.value)
            assertEquals(transferId to "stop now", cancelInProtocol.fileCancels.single())
        } finally {
            releaseCancelIn.complete(Unit)
            cancelInDispatcher.closeAll("test cleanup")
            cancelInScope.cancel()
        }
    }

    private fun TestScope.testDispatcher(
        scope: CoroutineScope,
        protocol: P2pProtocol,
        config: FileTransferConfig = FileTransferConfig(offerTimeoutMillis = 60_000L, chunkSizeBytes = 64),
        protocolState: ProtocolSessionState = ProtocolSessionState.legacy(),
        independentOperationDispatcher: CoroutineDispatcher = Dispatchers.Unconfined,
        operationDeadlineDispatcher: CoroutineDispatcher = Dispatchers.Unconfined
    ): FileTransferDispatcher {
        val pair = FakeConnectionPair()
        return FileTransferDispatcher(
            sessionId = "cancel-terminalize-test",
            remotePeer = Peer(
                id = PeerId("peer-id"),
                name = "Peer",
                platform = Platform.JVM_DESKTOP,
                supportedTransports = setOf(TransportKind.LAN)
            ),
            protocol = protocol,
            getConnection = { pair.a },
            getProtocolState = { protocolState },
            sendMutex = Mutex(),
            config = config,
            scope = scope,
            random = Random(646),
            logger = P2pLogger.NoOp,
            independentOperationDispatcher = independentOperationDispatcher,
            independentCleanupDispatcher = Dispatchers.Unconfined,
            outgoingReadDispatcher = null,
            protocolOperationDispatcher = Dispatchers.Unconfined,
            operationDeadlineDispatcher = operationDeadlineDispatcher,
            monotonicClock = { testScheduler.currentTime }
        )
    }

    private fun secureProtocolState(): ProtocolSessionState =
        ProtocolSessionState("local", secure = true).also {
            it.completeHello("remote", ProtocolFeatures.SECURE_V2)
        }
}

@OptIn(ExperimentalAtomicApi::class)
private class CountingCloseSource(private val delegate: RawSource) : RawSource {
    private val closes = AtomicInt(0)
    val closeCount: Int get() = closes.load()

    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long =
        delegate.readAtMostTo(sink, byteCount)

    override fun close() {
        closes.addAndFetch(1)
        delegate.close()
    }
}

private class StaticPreparedSource(
    private val bytes: ByteArray,
    override val sha256: Sha256Digest,
    private val onOpened: (CountingCloseSource) -> Unit
) : PreparedFileSource {
    override val sizeBytes: Long = bytes.size.toLong()

    override fun open(): RawSource =
        CountingCloseSource(Buffer().apply { write(bytes) }).also(onOpened)
}

private class PausableTestDispatcher : CoroutineDispatcher() {
    private val queued = ArrayDeque<Runnable>()
    val dispatched = CompletableDeferred<Unit>()

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        queued.addLast(block)
        dispatched.complete(Unit)
    }

    fun runQueued() {
        while (queued.isNotEmpty()) {
            queued.removeFirst().run()
        }
    }
}

@OptIn(ExperimentalAtomicApi::class)
private class CountingAbortDestination(
    private val onOpen: () -> RawSink
) : FileTransferDestination {
    private val aborts = AtomicInt(0)
    val abortCount: Int get() = aborts.load()

    override fun openSink(): RawSink = onOpen()

    override suspend fun commit() = Unit

    override suspend fun abort(cause: P2pError.FileTransferFailed?) {
        aborts.addAndFetch(1)
    }
}

private class RecordingTestProtocol(
    private val onSendFileOffer: (suspend (MessageId) -> Unit)? = null,
    private val onSendSecureFileOffer: (suspend (SecureFileOffer) -> Unit)? = null,
    private val onSendFileReject: (suspend (MessageId, String?) -> Unit)? = null,
    private val onSendFileCancel: (suspend (MessageId, String?) -> Unit)? = null
) : P2pProtocol {
    val fileOffers = mutableListOf<MessageId>()
    val secureOffers = mutableListOf<SecureFileOffer>()
    val fileAccepts = mutableListOf<MessageId>()
    val secureFileAccepts = mutableListOf<MessageId>()
    val fileRejects = mutableListOf<Pair<MessageId, String?>>()
    val fileFinishes = mutableListOf<SecureFileFinish>()
    val fileResults = mutableListOf<SecureFileResult>()
    val fileCancels = mutableListOf<Pair<MessageId, String?>>()

    override suspend fun sendMessage(
        connection: RawConnection,
        message: P2pMessage,
        sessionState: ProtocolSessionState
    ) = Unit

    override suspend fun sendHello(connection: RawConnection, hello: HelloPayload) = Unit
    override suspend fun sendPing(connection: RawConnection) = Unit
    override suspend fun sendPong(connection: RawConnection) = Unit
    override suspend fun sendClose(connection: RawConnection) = Unit
    override suspend fun sendError(connection: RawConnection, reason: String) = Unit

    override suspend fun sendFileOffer(
        connection: RawConnection,
        transferId: MessageId,
        offer: FileOfferPayload
    ) {
        fileOffers += transferId
        onSendFileOffer?.invoke(transferId)
    }

    override suspend fun sendSecureFileOffer(connection: RawConnection, offer: SecureFileOffer) {
        secureOffers += offer
        onSendSecureFileOffer?.invoke(offer)
    }

    override suspend fun sendFileAccept(connection: RawConnection, transferId: MessageId) {
        fileAccepts += transferId
    }

    override suspend fun sendSecureFileAccept(connection: RawConnection, transferId: MessageId) {
        secureFileAccepts += transferId
    }

    override suspend fun sendFileReject(connection: RawConnection, transferId: MessageId, reason: String?) {
        fileRejects += transferId to reason
        onSendFileReject?.invoke(transferId, reason)
    }

    override suspend fun sendFileDataFrame(connection: RawConnection, frame: Frame) = Unit
    override suspend fun sendFileDone(connection: RawConnection, transferId: MessageId) = Unit

    override suspend fun sendFileFinish(connection: RawConnection, finish: SecureFileFinish) {
        fileFinishes += finish
    }

    override suspend fun sendFileCommit(connection: RawConnection, commit: SecureFileCommit) = Unit

    override suspend fun sendFileResult(connection: RawConnection, result: SecureFileResult) {
        fileResults += result
    }

    override suspend fun sendFileCancel(connection: RawConnection, transferId: MessageId, reason: String?) {
        fileCancels += transferId to reason
        onSendFileCancel?.invoke(transferId, reason)
    }

    override fun events(
        connection: RawConnection,
        sessionState: ProtocolSessionState
    ): Flow<ProtocolEvent> = emptyFlow()
}
