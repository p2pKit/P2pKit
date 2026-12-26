package dev.p2pkit.sample.android

import android.app.Application
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.os.storage.StorageManager
import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.p2pkit.core.AndroidNetworkPathObserver
import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.NetworkPathStatus
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.sample.diagnostics.SampleConsole
import dev.p2pkit.sample.diagnostics.LocalPairingInfo
import dev.p2pkit.sample.diagnostics.consoleId
import dev.p2pkit.sample.diagnostics.SampleConsoleLogger
import dev.p2pkit.core.protocol.FrameTrace
import dev.p2pkit.core.protocol.FrameTraceLease
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.P2pState
import dev.p2pkit.core.Peer
import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.ExplicitSecurityRisk
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.ReconnectPolicy
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.permission.P2pPermission
import dev.p2pkit.core.provisioning.JoinNetworkResult
import dev.p2pkit.core.provisioning.LocalNetworkResult
import dev.p2pkit.core.provisioning.WifiCredentials
import dev.p2pkit.core.provisioning.WifiPassword
import dev.p2pkit.core.provisioning.WifiSecurityType
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import dev.p2pkit.core.transfer.sendFile
import dev.p2pkit.provisioning.android.AndroidP2pPermissionManager
import dev.p2pkit.provisioning.android.android
import dev.p2pkit.sample.diagnostics.DiagnosticEventNames
import dev.p2pkit.sample.diagnostics.DiagnosticDirection
import dev.p2pkit.sample.diagnostics.DiagnosticFilter
import dev.p2pkit.sample.diagnostics.DiagnosticOutcome
import dev.p2pkit.sample.diagnostics.DiagnosticRecord
import dev.p2pkit.sample.diagnostics.DiagnosticRecorder
import dev.p2pkit.sample.diagnostics.DiagnosticSeverity
import dev.p2pkit.sample.diagnostics.SessionTransferKey
import dev.p2pkit.sample.diagnostics.SessionTransferList
import dev.p2pkit.sample.diagnostics.secureV2ConnectionRecord
import dev.p2pkit.sample.diagnostics.StructuredFrameTrace
import dev.p2pkit.sample.diagnostics.StructuredSdkLogger
import dev.p2pkit.sample.kmp.createP2pKit
import dev.p2pkit.sample.kmp.runUnverifiedDiscoverAndGreetForLocalTestingOnly
import dev.p2pkit.transport.lan.AndroidLanDiag
import dev.p2pkit.transport.lan.lan
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Owns the [P2pKit] instance and the **room** state of the sample, which
 * doubles as P2pKit's primary visual test harness on Android.
 *
 * Exposed surface (consumed by [MainActivity]):
 *  - identity / config: [appId], [localDeviceName], [localPeerId]
 *  - lifecycle: [isRunning], [kitState], [advertising], [discovering]
 *  - configuration: [reconnectChoice]
 *  - discovery: [peers]
 *  - sessions / messaging: [connectedSessions], [roomMessages], [targetedPeerIds]
 *  - diagnostics: [logTail]
 *
 * No fixed cap on connected peers: broadcast sends to every entry in the
 * live [connectedSessions] snapshot; targeted sends use any subset of
 * peer ids in [targetedPeerIds]. Practical limits are network-dependent.
 *
 * Lifecycle survives Activity recreation (rotation, dark-mode, locale, …).
 * Process death is out of scope.
 */
class P2pKitViewModel internal constructor(
    application: Application,
    private val kitFactories: SampleKitFactories?,
    cleanupDispatcher: CoroutineDispatcher,
    private val processOwner: SampleProcessOwner = SampleProcessOwnership.owner,
    private val filePickerExecution: RoomFilePickerExecution = RoomFilePickerService.execution(application),
) : AndroidViewModel(application) {
    constructor(application: Application) : this(application, null, Dispatchers.Default)

    // --- identity ----------------------------------------------------------

    val appId: String = APP_ID
    var deviceName: String by mutableStateOf("Android-${(0..9999).random()}")
        private set

    private val _localPeerId = MutableStateFlow<String?>(null)
    val localPeerId: StateFlow<String?> = _localPeerId.asStateFlow()

    private val _localPairingInfo = MutableStateFlow<LocalPairingInfo?>(null)
    val localPairingInfo: StateFlow<LocalPairingInfo?> = _localPairingInfo.asStateFlow()

    // --- lifecycle ---------------------------------------------------------

    private val rpcNavigationNotice = MutableStateFlow<String?>(null)
    internal val rpcNavigationMessage: StateFlow<String?> = rpcNavigationNotice.asStateFlow()
    private val activeRpcSection = MutableStateFlow<SampleRpcSectionToken?>(null)
    internal val rpcSection: StateFlow<SampleRpcSectionToken?> = activeRpcSection.asStateFlow()

    private val _isRunning = MutableStateFlow(false)
    val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

    /** True for the brief duration of [start] (setting up flow collectors). */
    private val _isStarting = MutableStateFlow(false)
    val isStarting: StateFlow<Boolean> = _isStarting.asStateFlow()

    /** True from [stop] until the in-flight kit.stop() coroutine returns. */
    private val _isStopping = MutableStateFlow(false)
    val isStopping: StateFlow<Boolean> = _isStopping.asStateFlow()

    /** A kit still owns resources after a failed start/stop cleanup and must be retried. */
    private val _cleanupPending = MutableStateFlow(false)
    val cleanupPending: StateFlow<Boolean> = _cleanupPending.asStateFlow()

    private val _kmpSmokeBusy = MutableStateFlow(false)
    val kmpSmokeBusy: StateFlow<Boolean> = _kmpSmokeBusy.asStateFlow()

    private val _kmpSmokeResult = MutableStateFlow<String?>(null)
    val kmpSmokeResult: StateFlow<String?> = _kmpSmokeResult.asStateFlow()

    /**
     * True while a [startHotspot] / [joinHotspot] / [stopHotspot] call is
     * in-flight, so the UI can disable the relevant buttons and prevent the
     * user from spawning parallel provisioning attempts via rapid taps.
     */
    private val provisioningUi = ProvisioningUiState()
    val provisioningBusy: StateFlow<Boolean> = provisioningUi.busy
    /** Also disables joining after an asynchronous Pending result; hosting stays independent. */
    val joinProvisioningBusy: StateFlow<Boolean> = provisioningUi.joinBusy
    /** Clears ephemeral credentials even if a successful join is immediately released or dismissed. */
    val joinSuccessCount: StateFlow<Long> = provisioningUi.joinSuccessCount

    /**
     * Mirror of [P2pKit.networkPathStatus]. Surfaced in the room screen as
     * a colored chip so manual hardware testing can see "online / offline /
     * recovering" while toggling Wi-Fi during a §4 recovery test.
     *
     * Defaults to [NetworkPathStatus.Unknown] before the kit is running.
     * The collector is launched inside [start] so it tears down with the
     * run scope.
     */
    private val _networkPathStatus = MutableStateFlow<NetworkPathStatus>(NetworkPathStatus.Unknown)
    val networkPathStatus: StateFlow<NetworkPathStatus> = _networkPathStatus.asStateFlow()

    /**
     * Peers whose [connect] coroutine is in-flight. Used to disable their
     * Connect button and surface "Connecting…" while waiting on the SDK.
     */
    val pendingConnectPeerIds: SnapshotStateList<String> = mutableStateListOf()

    private val _kitState = MutableStateFlow<P2pState>(P2pState.Idle)
    val kitState: StateFlow<P2pState> = _kitState.asStateFlow()

    /** User intent; preserved while the default background policy pauses the feature. */
    private val _advertising = MutableStateFlow(false)
    val advertising: StateFlow<Boolean> = _advertising.asStateFlow()

    /** User intent; preserved while the default background policy pauses the feature. */
    private val _discovering = MutableStateFlow(false)
    val discovering: StateFlow<Boolean> = _discovering.asStateFlow()

    /**
     * AUDIT-2026-06: A-G8-samples-android-19 — "is at least one session
     * Connected" derived here once (updated from the per-session state
     * collectors) instead of `collectAsState()` inside a short-circuiting
     * `any {}` in the composable, which churned subscriptions.
     */
    private val _hasConnectedSession = MutableStateFlow(false)
    val hasConnectedSession: StateFlow<Boolean> = _hasConnectedSession.asStateFlow()

    /**
     * Auto-mesh: when ON, the sample auto-connects to every newly discovered
     * peer in the room. The SDK itself arbitrates simultaneous-open (the
     * smaller-peer-id side's outgoing connection wins, see the spec), so
     * duplicate sessions are not a correctness risk — the lexicographic
     * guard below merely avoids redundant dials and UI churn by having
     * exactly one side per pair initiate; the other accepts the incoming
     * session.
     * (AUDIT-2026-06: A-G8-samples-android-09 — comment previously claimed
     * the SDK does not arbitrate.)
     *
     * This sample deliberately uses [PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp]
     * to make local development testing easy. That policy does not verify a
     * peer's product or user identity, so auto-mesh is OFF by default: enabling
     * it connects to discovered peers whose fingerprints have not been verified.
     * Production apps should use [PeerAuthorizationPolicy.PinnedOnly].
     */
    private val _autoMesh = MutableStateFlow(DEFAULT_AUTO_MESH_ENABLED)
    val autoMesh: StateFlow<Boolean> = _autoMesh.asStateFlow()

    // --- configuration ----------------------------------------------------

    var reconnectChoice: ReconnectChoice by mutableStateOf(ReconnectChoice.Disabled)
        private set

    // --- discovery + sessions ---------------------------------------------

    private val _peers = MutableStateFlow<List<Peer>>(emptyList())
    val peers: StateFlow<List<Peer>> = _peers.asStateFlow()

    val connectedSessions: SnapshotStateList<P2pSession> = mutableStateListOf()
    val roomMessages: SnapshotStateList<RoomMessage> = mutableStateListOf()
    val targetedPeerIds: SnapshotStateList<String> = mutableStateListOf()
    val fileTransfers: SnapshotStateList<FileTransferRow> = mutableStateListOf()
    /** Incoming files remain pending until the user explicitly accepts/rejects them. */
    val pendingFileOffers: SnapshotStateList<IncomingFileOffer> = mutableStateListOf()
    private val _inFlightOfferDecisions = MutableStateFlow<Set<SessionTransferKey>>(emptySet())
    val inFlightOfferDecisions: StateFlow<Set<SessionTransferKey>> = _inFlightOfferDecisions.asStateFlow()
    private val transferRows = SessionTransferList(fileTransfers) { it.key }
    private val transferOffers = SessionTransferList(pendingFileOffers) { it.key }

    // --- diagnostics ------------------------------------------------------

    /** Last N lines from the logger; surfaced under the room timeline. */
    val logTail: SnapshotStateList<String> = mutableStateListOf()

    private val _diagnosticRevision = MutableStateFlow(0L)
    val diagnosticRevision: StateFlow<Long> = _diagnosticRevision.asStateFlow()
    var diagnosticTestId: String by mutableStateOf("PS-T04")
        private set
    var diagnosticRole: String by mutableStateOf("both")
        private set
    private val diagnostics = AndroidDiagnosticHarness(
        getApplication<Application>().applicationContext
    ) {
        _diagnosticRevision.update { it + 1L }
    }
    val diagnosticRecorder: DiagnosticRecorder get() = diagnostics.recorder

    // --- hotspot host (v0.2.1 task 11) ------------------------------------

    /**
     * Latest hotspot-host result. `null` when no live/result card is available.
     * `LocalNetworkResult.Started` or `StartedWithoutCredentials` while the
     * hotspot is up; `Failed` when start failed or the system stopped it.
     */
    val hotspotResult: StateFlow<LocalNetworkResult?> = provisioningUi.hotspotResult
    /** An explicit stop has not been confirmed; Retry must not start a new hotspot. */
    val hotspotStopPending: StateFlow<Boolean> = provisioningUi.hotspotStopPending

    /** Missing perms reported by [AndroidP2pPermissionManager]; sample requests them. */
    private val _missingPermissions = MutableStateFlow<List<P2pPermission>>(emptyList())
    val missingPermissions: StateFlow<List<P2pPermission>> = _missingPermissions.asStateFlow()

    /** LAN access is independent of hotspot/join's Nearby/Location requirements and launchers. */
    private val _lanPermissionState = MutableStateFlow(SampleLanPermissionState())
    internal val lanPermissionState: StateFlow<SampleLanPermissionState> = _lanPermissionState.asStateFlow()
    private val preCreationLanPermissions by lazy {
        SampleLanPermissionManager(getApplication<Application>().applicationContext)
    }
    private var lanPermissionRefreshJob: Job? = null
    private var lanPermissionObservation = 0L

    /**
     * Latest hotspot-join result. `null` when no join attempt has been
     * made. `Joined` while the device is connected to a peer's hotspot;
     * `Failed` when the user declined, the network couldn't be reached,
     * or the system released the join.
     */
    val joinResult: StateFlow<JoinNetworkResult?> = provisioningUi.joinResult

    // --- internals --------------------------------------------------------

    @Volatile
    private var ordinaryProcessToken: SampleProcessOwner.Token? = null
    private val roomKit = MutableStateFlow<P2pKit?>(null)
    private val smokeKit = MutableStateFlow<SampleSmokeKitOwner?>(null)
    private var kit: P2pKit?
        get() = roomKit.value
        set(value) { roomKit.value = value }
    private var runScope: CoroutineScope? = null
    private val cleanupScope = CoroutineScope(cleanupDispatcher + SupervisorJob())
    private val advertisingToggleMutex = Mutex()
    private val discoveryToggleMutex = Mutex()
    private val foregroundRestoreCoordinator = ForegroundRestoreCoordinator()
    private var appForeground = false
    private var foregroundEpisode = 0L
    private var viewModelCleared = false
    // The Activity Result belongs to this ViewModel across recreation. Keep its slot
    // reserved until delivery even if the original session has already been retired.
    private var filePickerResultOutstanding = false
    private var filePicker: FilePickerRequest? = null

    private class FilePickerRequest(val session: P2pSession, val deadline: Long) {
        var execution: AutoCloseable? = null
        var watchdog: Job? = null
    }

    @Volatile
    private var foregroundRestoreJob: Job? = null
    private val connectionIds: MutableMap<String, String> = mutableMapOf()
    private var frameTraceLease: FrameTraceLease? = null
    private var lanDiagnosticsLease: AndroidLanDiagnosticsLease? = null

    /**
     * AUDIT-2026-06: A-G8-samples-android-13 — all three per-session
     * collectors (incoming messages, state log, incoming files) are tracked
     * per session id so a dropped session cancels every collector, not just
     * the message one.
     */
    private val sessionJobs: MutableMap<String, List<Job>> = mutableMapOf()

    /**
     * AUDIT-2026-06: ARCH-samples-18 — the in-flight teardown job launched by
     * [stop], so [onCleared] can wait for it instead of cancelling
     * [cleanupScope] underneath it.
     */
    private var pendingStopJob: Job? = null
    private var pendingSmokeJob: Job? = null
    private var autoMeshEnableJob: Job? = null

    private var nextMessageId: Long = 1L

    internal val runAdmission: Flow<SampleRunAdmission> = combine(
        combine(_isRunning, _isStarting, _isStopping, _cleanupPending, _kmpSmokeBusy) {
            running, starting, stopping, cleanupPending, smokeBusy ->
            SampleRunAdmission(running, starting, stopping, cleanupPending, smokeBusy)
        },
        roomKit,
        smokeKit,
        activeRpcSection,
        sampleRpcRuntimeOccupancy(),
    ) { admission, ownedRoom, ownedSmoke, rpcEntry, rpcOccupied ->
        admission.copy(roomOwnsKit = ownedRoom != null, smokeOwnsKit = ownedSmoke != null,
            rpcOwnsSection = rpcEntry != null, rpcRuntimeOccupied = rpcOccupied)
    }.combine(processOwner.state) { admission, processOwner ->
        admission.copy(anotherProcessOwner = processOwner != null &&
            processOwner !== ordinaryProcessToken && processOwner !== activeRpcSection.value)
    }.distinctUntilChanged()

    /** Actions read synchronously; a not-yet-recomposed button must not bypass admission. */
    internal fun currentRunAdmission(): SampleRunAdmission = SampleRunAdmission(
        running = _isRunning.value,
        starting = _isStarting.value,
        stopping = _isStopping.value,
        cleanupPending = _cleanupPending.value,
        smokeBusy = _kmpSmokeBusy.value,
        roomOwnsKit = kit != null,
        smokeOwnsKit = smokeKit.value != null,
        rpcOwnsSection = activeRpcSection.value != null,
        rpcRuntimeOccupied = sampleRpcRuntimeOccupied(),
        anotherProcessOwner = processOwner.state.value.let { owner ->
            owner != null && owner !== ordinaryProcessToken && owner !== activeRpcSection.value
        },
    )

    /** Reserve synchronously: a queued Room/KMP action must fail before the old UI is disposed. */
    internal fun enterRpcSection(): SampleRpcSectionToken? {
        if (viewModelCleared || !appForeground || !currentRunAdmission().canEnterRpc) return null
        val entry = processOwner.acquire(SampleProcessOwner.Lane.RpcSection) ?: return null
        check(activeRpcSection.compareAndSet(null, entry))
        rpcNavigationNotice.value = null
        return entry
    }

    /** Fixed navigation request only. It cannot start a role, retry later, import settings, or approve trust. */
    internal fun openRpcFromNavigation() {
        if (activeRpcSection.value != null) return
        if (enterRpcSection() == null) {
            rpcNavigationNotice.value = "RPC was not opened. A sample owner still holds this process. " +
                "Stop Room or KMP smoke and finish cleanup before retrying; " +
                "failed final cleanup may require app restart."
        }
    }

    /** Invoked only by the entry's verified-cleanup completion, never a generic navigation button. */
    internal fun leaveRpcSection(entry: SampleRpcSectionToken): Boolean {
        if (viewModelCleared || !appForeground) return false
        if (!activeRpcSection.compareAndSet(entry, null)) return false
        check(processOwner.release(entry))
        return true
    }

    private fun reserveOrdinaryProcess(): SampleProcessOwner.Token? {
        // Cleanup publishes terminal flags before releasing its lease; stale UI callbacks must fail closed.
        if (ordinaryProcessToken != null) return null
        return processOwner.acquire(SampleProcessOwner.Lane.Ordinary, ::sampleRpcRuntimeOccupied)
            ?.also { ordinaryProcessToken = it }
    }

    /** Failed close retains both the kit reference and this process lease, including after VM destruction. */
    private fun releaseOrdinaryProcessIfIdle() {
        val token = ordinaryProcessToken ?: return
        if (kit != null || smokeKit.value != null || _isStarting.value || _isStopping.value ||
            _kmpSmokeBusy.value) return
        if (processOwner.release(token) && ordinaryProcessToken === token) ordinaryProcessToken = null
    }

    // --- intents from the UI ----------------------------------------------

    fun updateDeviceName(name: String) {
        deviceName = name
    }

    fun updateDiagnosticTestId(value: String) {
        diagnosticTestId = value
            .filter { it.isLetterOrDigit() || it == '-' || it == '_' }
            .uppercase()
            .take(64)
    }

    fun updateDiagnosticRole(value: String) {
        diagnosticRole = value
            .filter { it.isLetterOrDigit() || it == '-' || it == '_' }
            .lowercase()
            .take(24)
    }

    fun beginDiagnosticSession(requestedSessionId: String? = null) {
        runCatching {
            diagnostics.beginSession(diagnosticTestId, diagnosticRole, requestedSessionId)
        }.onSuccess { id ->
            diagnostics.setLocalPeerId(newKitLocalPeerId().takeIf { it.isNotBlank() })
            connectionIds.clear()
            connectedSessions.forEach { session ->
                val correlation = diagnostics.registerConnection(session.id, session.peer.id.value)
                correlation?.let { connectionIds[session.id] = it.connectionId }
                recordDiagnostic(
                    DiagnosticRecord(
                        peerId = session.peer.id.value,
                        connectionId = correlation?.connectionId,
                        category = "connection",
                        eventName = DiagnosticEventNames.CONNECTION_STATE_CHANGED,
                        currentState = session.state.value.toString(),
                        details = mapOf("sessionSnapshot" to "true")
                    )
                )
            }
            appendSystemMessage(
                "diagnostics active: test=${diagnosticRecorder.activeTestId} " +
                    "session=$id role=${diagnosticRecorder.activeRole}"
            )
        }.onFailure {
            appendSystemMessage("diagnostics could not start: ${it.message ?: it::class.simpleName}")
        }
    }

    fun completeDiagnostic(outcome: DiagnosticOutcome) {
        diagnostics.complete(outcome, "operator selected ${outcome.name}", outcome.name)
        appendSystemMessage("diagnostics completed: ${outcome.name}")
    }

    fun exportDiagnosticEvidence(): File? =
        runCatching { diagnostics.export() }
            .onSuccess { appendSystemMessage("evidence exported: ${it.absolutePath}") }
            .onFailure { appendSystemMessage("evidence export failed: ${it.message ?: it::class.simpleName}") }
            .getOrNull()

    suspend fun exportDiagnosticEvidenceAsync(): File? =
        withContext(Dispatchers.IO) { runCatching { diagnostics.export() } }
            .onSuccess { appendSystemMessage("evidence exported: ${it.absolutePath}") }
            .onFailure { appendSystemMessage("evidence export failed: ${it.message ?: it::class.simpleName}") }
            .getOrNull()

    fun clearCurrentDiagnosticSession(onCleared: (Int) -> Unit, onFailure: (String) -> Unit) =
        diagnostics.confirmClearCurrentSession(onCleared, onFailure)

    fun diagnosticEvents(filter: DiagnosticFilter = DiagnosticFilter()) =
        diagnosticRecorder.snapshot(filter)

    fun diagnosticSummary() = diagnosticRecorder.summary(
        selectedTransferId = diagnosticRecorder.snapshot().lastOrNull { it.transferId != null }?.transferId
    )

    internal fun recordDiagnostic(record: DiagnosticRecord) {
        diagnosticRecorder.record(record)
    }

    private fun recordTemporaryFileEvent(
        peerId: String,
        sessionId: String,
        transferId: String,
        eventName: String,
        state: String,
        storageDomain: String,
        outcome: DiagnosticOutcome? = null,
        error: Throwable? = null
    ) {
        recordDiagnostic(
            DiagnosticRecord(
                peerId = peerId,
                connectionId = diagnostics.registerTransfer(transferId, peerId, sessionId)?.connectionId,
                sdkSessionId = sessionId,
                transferId = transferId,
                category = "storage",
                eventName = eventName,
                severity = if (error == null) DiagnosticSeverity.INFO else DiagnosticSeverity.ERROR,
                currentState = state,
                direction = DiagnosticDirection.RECEIVED,
                outcome = outcome,
                errorCode = error?.let { it::class.simpleName },
                errorDescription = error?.message,
                details = mapOf("location" to storageDomain, "contentsExported" to "false")
            )
        )
    }

    fun updateReconnectChoice(choice: ReconnectChoice) {
        if (_isRunning.value) return  // locked at kit construction
        reconnectChoice = choice
    }

    /**
     * Physical-device consumer smoke for PS-T09; unavailable while the room
     * kit owns LAN. It intentionally exercises the KMP module's explicitly
     * risky local-test path because this diagnostic screen has no trusted
     * pairing-fingerprint input. Production consumers must use the factory's
     * default authorization and pinned [P2pKit.connect] overload instead.
     */
    @OptIn(ExplicitSecurityRisk::class)
    fun runKmpConsumerSmoke() {
        if (viewModelCleared) return
        val retained = smokeKit.value
        if (retained != null) {
            if (currentRunAdmission().canRetryKmpCleanup) retryKmpCleanup(retained)
            return
        }
        if (!currentRunAdmission().canRunKmpSmoke) return
        val episode = foregroundEpisodeForAction() ?: return
        val processToken = reserveOrdinaryProcess() ?: return
        _kmpSmokeBusy.value = true
        _kmpSmokeResult.value = "Running KMP advertise/discover/connect/send/close/stop…"
        pendingSmokeJob = viewModelScope.launch {
            var owner: SampleSmokeKitOwner? = null
            try {
                val smoke = kitFactories?.createSmokeKit() ?: createP2pKit(
                    appId = APP_ID,
                    deviceName = "Android-KMP-${Build.MODEL.take(16)}",
                    authorization = PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                )
                val owned = SampleSmokeKitOwner(smoke) { expected ->
                    requireCurrentSmokeAcquisition(expected, episode)
                    requireLanPermission(expected)
                    requireCurrentSmokeAcquisition(expected, episode)
                }
                owner = owned
                smokeKit.value = owned
                val result = runUnverifiedDiscoverAndGreetForLocalTestingOnly(
                    p2p = owned,
                    greetingFrom = "Android KMP consumer",
                    discoveryTimeoutMillis = 10_000
                )
                _kmpSmokeResult.value = "KMP consumer: $result"
            } catch (cancelled: CancellationException) {
                _kmpSmokeResult.value = "KMP consumer canceled; tap Run KMP consumer smoke again when ready."
                throw cancelled
            } catch (error: Throwable) {
                _kmpSmokeResult.value = "KMP consumer failed: ${error.message ?: error::class.simpleName}"
            } finally {
                if (owner?.stopped == true && smokeKit.value === owner) smokeKit.value = null
                if (smokeKit.value != null) {
                    _kmpSmokeResult.value = "${_kmpSmokeResult.value.orEmpty()} $KMP_CLEANUP_UNRESOLVED"
                }
                _kmpSmokeBusy.value = false
            }
        }.also { job ->
            job.invokeOnCompletion {
                if (ordinaryProcessToken === processToken) {
                    _kmpSmokeBusy.value = false
                    releaseOrdinaryProcessIfIdle()
                }
            }
        }
    }

    private fun requireCurrentSmokeAcquisition(expected: P2pKit, episode: Long) {
        if (viewModelCleared || smokeKit.value !== expected || !isActionForegroundCurrent(episode)) {
            throw CancellationException("KMP smoke no longer belongs to the current foreground episode")
        }
    }

    private fun retryKmpCleanup(retained: SampleSmokeKitOwner) {
        _kmpSmokeBusy.value = true
        _kmpSmokeResult.value = "Retrying KMP cleanup…"
        pendingSmokeJob = viewModelScope.launch {
            try {
                runCatchingNonCancel { retained.stop() }
                    .onSuccess {
                        if (smokeKit.value === retained) smokeKit.value = null
                        _kmpSmokeResult.value = "KMP cleanup completed. A new run may now be started."
                    }
                    .onFailure { _kmpSmokeResult.value = KMP_CLEANUP_UNRESOLVED }
            } finally {
                _kmpSmokeBusy.value = false
                releaseOrdinaryProcessIfIdle()
            }
        }
    }

    fun togglePeerTarget(peerId: String) {
        if (targetedPeerIds.contains(peerId)) targetedPeerIds.remove(peerId)
        else targetedPeerIds.add(peerId)
    }

    fun clearPeerTargets() {
        targetedPeerIds.clear()
    }

    fun toggleAutoMesh() {
        if (_autoMesh.value || autoMeshEnableJob?.isActive == true) {
            autoMeshEnableJob?.cancel()
            _autoMesh.value = false
            return
        }
        val currentKit = kit ?: return
        val scope = runScope ?: return
        val episode = foregroundEpisodeForAction() ?: return
        if (!_isRunning.value) return
        autoMeshEnableJob = scope.launch {
            runCatchingNonCancel {
                requireLanPermission(currentKit)
                if (!isRoomAcquisitionCurrent(currentKit, scope, episode) || !_isRunning.value) return@launch
                _autoMesh.value = true
                Log.i(LOG_TAG, "auto-mesh = true")
            }.onFailure { error ->
                Log.w(LOG_TAG, "enable auto-mesh failed; errorType=${SampleConsole.failure(error)}")
            }
        }
    }

    @OptIn(ExplicitSecurityRisk::class)
    fun start() {
        if (viewModelCleared) return
        // AUDIT-2026-06: D-G8-samples-android-02 — also refuse while the
        // previous kit is still stopping, or two kits would overlap (duplicate
        // mDNS advertisements + two TCP listeners).
        if (!currentRunAdmission().canStartOrRetryCleanup) return
        if (kit != null) {
            appendSystemMessage("cleanup is still pending; retrying kit stop before a new start")
            stop()
            return
        }
        val episode = foregroundEpisodeForAction() ?: return
        val trimmedName = deviceName.trim()
        if (trimmedName.isEmpty()) {
            Log.w(LOG_TAG, "start aborted: deviceName is blank")
            return
        }
        deviceName = trimmedName
        val processToken = reserveOrdinaryProcess() ?: return
        _isStarting.value = true
        val choice = reconnectChoice
        val ctx = getApplication<Application>().applicationContext
        if (diagnosticRecorder.activeSessionId == "session-unassigned") {
            beginDiagnosticSession()
        }
        recordDiagnostic(
            DiagnosticRecord(
                category = "application",
                eventName = DiagnosticEventNames.TEST_MODE_ACTIVATED,
                currentState = "starting"
            )
        )
        // Diagnostic frame-type trace (Issue #2/#3): route decoded frame lines
        // to logcat so they sit alongside the transport's bounded P2pKitLAN
        // lines. Library lifecycle diagnostics are default-off; this official
        // diagnostic harness opts in explicitly.
        val newKit = try {
            releaseDiagnosticInstrumentation()
            lanDiagnosticsLease = AndroidLanDiagnosticsLease.acquire()
            frameTraceLease = FrameTrace.installSink(enabled = true) {
                Log.d("P2pKitFrame", it)
                StructuredFrameTrace.record(
                    recorder = diagnosticRecorder,
                    line = it
                )
            }
            kitFactories?.createRoomKit() ?: P2pKit.create {
                appId = AppId(APP_ID)
                this.deviceName = this@P2pKitViewModel.deviceName
                security {
                    // DEVELOPMENT SAMPLE ONLY: this admits any authenticated
                    // peer using the public AppId, not a verified user or
                    // product identity. Auto-mesh remains opt-in and the UI
                    // labels this posture. Production apps must use
                    // PeerAuthorizationPolicy.PinnedOnly with a verified
                    // fingerprint before connecting.
                    mode = SecurityMode.AuthenticatedV2(
                        PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                    )
                }
                transports { lan(ctx) }
                // Sample-only tuning. SDK defaults are pingIntervalMillis=10_000 /
                // timeoutMillis=30_000 — appropriate for general-purpose / battery-
                // conscious apps. The values below are tuned for interactive /
                // real-time use (e.g. local-multiplayer games) where ~6s
                // disconnect detection matters more than the ~24s of extra
                // background pings per session. Apps consuming this library can
                // pick their own values via the same `keepAlive { ... }` block.
                keepAlive {
                    pingIntervalMillis = 2_000
                    timeoutMillis = 6_000
                }
                networkProvisioning {
                    enableLocalHotspot = true
                    enableManualIpFallback = true
                    android(ctx)
                }
                lifecycle {
                    reconnectPolicy = when (choice) {
                        ReconnectChoice.Disabled -> ReconnectPolicy.Disabled
                        is ReconnectChoice.Enabled -> ReconnectPolicy.Enabled(
                            maxAttempts = choice.maxAttempts,
                            retryDelayMillis = choice.retryDelayMillis
                        )
                    }
                    // §4 wire-up. Without this the Android sample would fall
                    // back to NoOpNetworkPathObserver and miss Wi-Fi off/on
                    // events — the kit would still recover via PING timeout
                    // but several seconds slower. ApplicationContext is safe;
                    // AndroidNetworkPathObserver does not hold onto the
                    // calling Activity.
                    networkPathObserver = AndroidNetworkPathObserver(ctx)
                }
                logger = StructuredSdkLogger(
                    recorder = diagnosticRecorder,
                    delegate = TailLogger(this@P2pKitViewModel::recordLog)
                )
            }
        } catch (t: Throwable) {
            releaseDiagnosticInstrumentation()
            _isStarting.value = false
            releaseOrdinaryProcessIfIdle()
            Log.e(LOG_TAG, "kit create failed; errorType=${SampleConsole.failure(t)}")
            appendSystemMessage("start failed: ${t.message ?: t::class.simpleName}")
            return
        }
        kit = newKit
        _cleanupPending.value = false
        refreshMissingPermissions()
        _localPeerId.value = newKit.localPeerId.value
        _localPairingInfo.value = LocalPairingInfo.from(newKit)
        diagnostics.setLocalPeerId(newKit.localPeerId.value)
        Log.i(
            LOG_TAG,
            "kit started: deviceName=<omitted> appId=${SampleConsole.identifier(newKit.appId.value)} " +
                "peerId=${SampleConsole.identifier(newKit.localPeerId.value)} reconnect=$choice"
        )

        val supervisor = SupervisorJob(viewModelScope.coroutineContext[Job])
        val scope = CoroutineScope(viewModelScope.coroutineContext + supervisor)
        runScope = scope
        provisioningUi.attach(newKit.networkProvisioning, scope)

        scope.launch {
            newKit.state.collect { _kitState.value = it }
        }
        scope.launch {
            AndroidLanDiag.events.collect { line ->
                recordDiagnostic(
                    DiagnosticRecord(
                        category = "transport",
                        eventName = DiagnosticEventNames.TRANSPORT_LOG,
                        severity = if ("WARN" in line || "error" in line.lowercase()) {
                            DiagnosticSeverity.WARNING
                        } else {
                            DiagnosticSeverity.DEBUG
                        },
                        details = mapOf("line" to line)
                    )
                )
            }
        }
        scope.launch {
            var previous: Set<String> = emptySet()
            newKit.peers.collect { current ->
                val currentIds = current.map { it.id.value }.toSet()
                current.filter { it.id.value !in previous }.forEach { peer ->
                    recordDiagnostic(
                        DiagnosticRecord(
                            peerId = peer.id.value,
                            category = "discovery",
                            eventName = DiagnosticEventNames.PEER_DISCOVERED,
                            details = mapOf("platform" to peer.platform.toString())
                        )
                    )
                }
                previous.filter { it !in currentIds }.forEach { peerId ->
                    recordDiagnostic(
                        DiagnosticRecord(
                            peerId = peerId,
                            category = "discovery",
                            eventName = DiagnosticEventNames.PEER_LOST
                        )
                    )
                }
                previous = currentIds
                _peers.value = current
            }
        }
        scope.launch {
            var previous: NetworkPathStatus? = null
            newKit.networkPathStatus.collect { current ->
                recordDiagnostic(
                    DiagnosticRecord(
                        category = "network",
                        eventName = DiagnosticEventNames.NETWORK_PATH_CHANGED,
                        previousState = previous?.toString(),
                        currentState = current.toString(),
                        details = mapOf("observer" to "AndroidNetworkPathObserver")
                    )
                )
                previous = current
                _networkPathStatus.value = current
            }
        }
        // Single source of truth for "which peers do we have a session with".
        scope.launch {
            newKit.sessions.collect { current ->
                reconcileSessions(current, scope)
            }
        }
        scope.launch {
            try {
                requireLanPermission(newKit)
                if (!isRoomAcquisitionCurrent(newKit, scope, episode)) {
                    throw CancellationException("Room startup no longer belongs to the current foreground episode")
                }
                newKit.startAdvertising()
                currentCoroutineContext().ensureActive()
                _advertising.value = true
                recordDiagnostic(
                    DiagnosticRecord(
                        category = "discovery",
                        eventName = DiagnosticEventNames.DISCOVERY_STARTED,
                        currentState = "advertising"
                    )
                )
                requireLanPermission(newKit)
                if (!isRoomAcquisitionCurrent(newKit, scope, episode)) {
                    throw CancellationException("Room startup no longer belongs to the current foreground episode")
                }
                newKit.startDiscovery()
                currentCoroutineContext().ensureActive()
                _discovering.value = true
                recordDiagnostic(
                    DiagnosticRecord(
                        category = "discovery",
                        eventName = DiagnosticEventNames.DISCOVERY_STARTED,
                        currentState = "discovering"
                    )
                )
                _isRunning.value = true
            } catch (cancelled: CancellationException) {
                // A new suspended preflight can outlive foreground intent. Stop still owns teardown,
                // unless Stop/onCleared already retired this run; do not abandon the constructed kit.
                if (!viewModelCleared && kit === newKit && runScope === scope && !_isStopping.value) stop()
                throw cancelled
            } catch (t: Throwable) {
                provisioningUi.detach()
                _advertising.value = false
                _discovering.value = false
                Log.e(LOG_TAG, "kit startup failed; errorType=${SampleConsole.failure(t)}")
                appendSystemMessage("start failed: ${t.message ?: t::class.simpleName}")
                try {
                    runCatchingNonCancel { newKit.stop() }
                        .onSuccess {
                            if (kit === newKit) {
                                kit = null
                                _localPairingInfo.value = null
                            }
                            _cleanupPending.value = false
                            diagnostics.setLocalPeerId(null)
                        }
                        .onFailure { cleanupError ->
                            _cleanupPending.value = true
                            Log.e(
                                LOG_TAG,
                                "startup cleanup failed; kit ownership retained; " +
                                    "errorType=${SampleConsole.failure(cleanupError)}"
                            )
                            appendSystemMessage(
                                "startup cleanup failed; tap Retry cleanup: " +
                                    (cleanupError.message ?: cleanupError::class.simpleName)
                            )
                        }
                } finally {
                    releaseDiagnosticInstrumentation()
                }
                runScope = null
                _kitState.value = P2pState.Stopped
                scope.cancel()
            } finally {
                _isStarting.value = false
                releaseOrdinaryProcessIfIdle()
            }
        }.invokeOnCompletion {
            // start(); stop() can cancel startup before its body/finally has ever entered.
            if (ordinaryProcessToken === processToken) {
                _isStarting.value = false
                releaseOrdinaryProcessIfIdle()
            }
        }

        // Auto-mesh: react to peer/session changes and connect to anyone we
        // should initiate toward (lexicographic tie-break by peer id).
        // Combining with [autoMesh] means toggling the flag back ON
        // re-evaluates immediately.
        //
        // AUDIT-2026-06: A-G8-samples-android-08 — kit.sessions is a combine
        // input (not read as a snapshot inside collect) so a session dropping
        // while the peer stays discovered re-fires mesh evaluation and the
        // initiator re-dials; previously only peer churn re-triggered it.
        //
        // We route through [connect] (not `newKit.connect` directly) so the
        // auto-mesh path shares [pendingConnectPeerIds] with the user-tap
        // path. Otherwise a user tap during the brief window where auto-mesh
        // has called `kit.connect` but the session hasn't shown up in
        // `connectedSessions` yet would slip past both guards — they'd then
        // race onto the SDK's dedup mutex and the UI would briefly show two
        // "Connecting…" states for the same peer.
        scope.launch {
            combine(_autoMesh, newKit.peers, newKit.sessions) { enabled, peers, sessions ->
                Triple(enabled, peers, sessions)
            }.collect { (enabled, peers, sessions) ->
                if (!enabled || !_isRunning.value) return@collect
                val myId = newKit.localPeerId.value
                val sessionPeerIds = sessions.map { it.peer.id.value }.toSet()
                for (peer in peers) {
                    if (peer.id.value in sessionPeerIds) continue
                    if (pendingConnectPeerIds.contains(peer.id.value)) continue
                    if (myId < peer.id.value) {
                        Log.i(LOG_TAG, "auto-mesh: initiating connect to ${peer.consoleId}")
                        connect(peer, automatic = true)
                    }
                }
            }
        }

        // The startup coroutine owns the Running transition so a partial
        // advertise/discover startup never presents a usable room.
    }

    fun connect(peer: Peer) = connect(peer, automatic = false)

    private fun connect(peer: Peer, automatic: Boolean) {
        val currentKit = kit ?: return
        val scope = runScope ?: return
        val episode = foregroundEpisodeForAction() ?: return
        if (!_isRunning.value || _isStopping.value || (automatic && !_autoMesh.value)) return
        val peerId = peer.id.value
        if (pendingConnectPeerIds.contains(peerId)) {
            appendSystemMessage("already connecting to ${peer.name}")
            return
        }
        val existing = connectedSessions.firstOrNull { it.peer.id.value == peerId }
        if (existing != null && existing.state.value == ConnectionState.Connected) {
            appendSystemMessage("already connected to ${peer.name}")
            return
        }
        recordDiagnostic(
            DiagnosticRecord(
                peerId = peerId,
                category = "connection",
                eventName = DiagnosticEventNames.CONNECTION_ATTEMPTED,
                currentState = "Connecting"
            )
        )
        pendingConnectPeerIds.add(peerId)
        scope.launch {
            try {
                runCatchingNonCancel {
                    requireLanPermission(currentKit)
                    if (!isRoomAcquisitionCurrent(currentKit, scope, episode) || !_isRunning.value ||
                        (automatic && !_autoMesh.value)
                    ) return@launch
                    currentKit.connect(peer)
                }.onFailure {
                    recordDiagnostic(
                        DiagnosticRecord(
                            peerId = peerId,
                            category = "connection",
                            eventName = DiagnosticEventNames.CONNECTION_AUTHENTICATION_FAILED,
                            severity = DiagnosticSeverity.ERROR,
                            errorCode = it::class.simpleName?.uppercase(),
                            errorDescription = it.message,
                            outcome = DiagnosticOutcome.FAILURE
                        )
                    )
                    Log.w(LOG_TAG, "connect to ${peer.consoleId} failed; errorType=${SampleConsole.failure(it)}")
                    appendSystemMessage("failed to connect to ${peer.name}: ${it.message ?: it::class.simpleName}")
                }
            } finally {
                pendingConnectPeerIds.remove(peerId)
            }
        }
    }

    /** User-driven prompt only. The launcher is invoked synchronously and is never retained by the ViewModel. */
    internal fun requestLanAccess(launch: (String) -> Unit) {
        if (!appForeground || !_lanPermissionState.value.canRequest) return
        _lanPermissionState.update { it.copy(requestInFlight = true) }
        try {
            launch(ACCESS_LOCAL_NETWORK_PERMISSION)
        } catch (cancelled: CancellationException) {
            _lanPermissionState.update { it.copy(requestInFlight = false) }
            throw cancelled
        } catch (error: RuntimeException) {
            _lanPermissionState.update {
                it.copy(requestInFlight = false, message = "Could not open the LAN permission request. Try again.")
            }
            Log.w(LOG_TAG, "LAN permission launcher failed; errorType=${SampleConsole.failure(error)}")
        }
    }

    /** Late, duplicate, denied and granted callbacks all observe live state; none replays an action. */
    internal fun onLanPermissionRequestResult() {
        _lanPermissionState.update { it.copy(requestInFlight = false) }
        refreshLanPermissions(afterRequest = true)
    }

    fun refreshLanPermissions() = refreshLanPermissions(afterRequest = false)

    private fun refreshLanPermissions(afterRequest: Boolean) {
        lanPermissionRefreshJob?.cancel()
        lanPermissionRefreshJob = viewModelScope.launch {
            runCatchingNonCancel { readLanPermissions(currentPermissionOwner(), afterRequest) }
        }
    }

    private fun currentPermissionOwner(): P2pKit? = kit ?: smokeKit.value

    private suspend fun readLanPermissions(owner: P2pKit?, afterRequest: Boolean = false): List<P2pPermission> {
        val observation = ++lanPermissionObservation
        try {
            val missing = (owner?.permissions ?: preCreationLanPermissions).missingPermissions()
            currentCoroutineContext().ensureActive()
            if (observation == lanPermissionObservation && currentPermissionOwner() === owner) {
                if (missing.isNotEmpty()) retirePermissionBlockedAutomaticActions(owner)
                _lanPermissionState.update { previous ->
                    previous.copy(
                        missing = missing,
                        checkFailed = false,
                        message = when {
                            missing.isNotEmpty() ->
                                "LAN access is missing. Grant access, then tap the intended action again."
                            afterRequest || previous.missing.isNotEmpty() || previous.checkFailed ->
                                "LAN access is available. Tap the intended action again."
                            else -> null
                        }
                    )
                }
            }
            return missing
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Throwable) {
            if (observation == lanPermissionObservation && currentPermissionOwner() === owner) {
                retirePermissionBlockedAutomaticActions(owner)
                _lanPermissionState.update {
                    it.copy(checkFailed = true, message = "Could not check LAN access. Refresh access before retrying.")
                }
            }
            Log.w(LOG_TAG, "LAN permission check failed; errorType=${SampleConsole.failure(error)}")
            throw error
        }
    }

    private suspend fun requireLanPermission(owner: P2pKit) {
        val missing = readLanPermissions(owner)
        if (missing.isNotEmpty()) throw P2pError.PermissionMissing(missing)
    }

    private fun retirePermissionBlockedAutomaticActions(owner: P2pKit?) {
        if (owner !== kit) return
        _autoMesh.value = false
        if (foregroundRestoreJob?.isActive == true) {
            // A background pause can still be settling when access is revoked and then granted.
            // Retire that pending restore, not just this observation, so the grant cannot replay it.
            _advertising.value = false
            _discovering.value = false
            foregroundRestoreJob?.cancel()
            foregroundRestoreJob = null
        }
    }

    private fun foregroundEpisodeForAction(): Long? = foregroundEpisode.takeIf { appForeground }

    private fun isActionForegroundCurrent(episode: Long): Boolean = appForeground && foregroundEpisode == episode

    private fun isRoomAcquisitionCurrent(owner: P2pKit, scope: CoroutineScope, episode: Long): Boolean =
        !viewModelCleared && kit === owner && runScope === scope && !_isStopping.value &&
            isActionForegroundCurrent(episode)

    /**
     * Refresh missing-permission state. Call this after the user grants or
     * denies a permission so the UI updates.
     */
    fun refreshMissingPermissions() {
        // A Nearby-group result may also change LAN access, but its callback Boolean proves neither grant.
        refreshLanPermissions()
        val scope = runScope ?: viewModelScope
        scope.launch {
            val pm = AndroidP2pPermissionManager(getApplication<Application>().applicationContext)
            runCatchingNonCancel { pm.missingPermissions() }
                .onSuccess { _missingPermissions.value = it }
                .onFailure {
                    // An exception is not equivalent to "nothing missing";
                    // preserve the last known list and surface the diagnostic.
                    Log.e(LOG_TAG, "permission check failed; errorType=${SampleConsole.failure(it)}")
                    appendSystemMessage("permission check failed: ${it.message ?: it::class.simpleName}")
                }
        }
    }

    fun startHotspot() {
        if (kit == null || runScope == null) return
        if (provisioningBusy.value) {
            Log.i(LOG_TAG, "startHotspot ignored: provisioning busy")
            return
        }
        refreshMissingPermissions()
        provisioningUi.startHotspot(::onHotspotResult)
    }

    fun retryHotspot() {
        retryHotspot(requestPermission = null)
    }

    fun retryHotspot(requestPermission: (() -> Unit)?) {
        if (kit == null || runScope == null) return
        provisioningUi.retryHotspot(
            onStartResult = ::onHotspotResult,
            onStopResult = ::onHotspotStopResult,
            beforeStart = {
                // Decide from current intent/permissions, not the card's last composition.
                // A stale acquisition callback must not prompt after Stop was admitted.
                refreshMissingPermissions()
                if (requestPermission != null && _missingPermissions.value.isNotEmpty()) {
                    requestPermission()
                    false
                } else {
                    true
                }
            }
        )
    }

    private fun onHotspotResult(result: LocalNetworkResult) {
        when (result) {
            is LocalNetworkResult.Started ->
                Log.i(LOG_TAG, "hotspot Started: credentials=<omitted> " +
                    "port=${result.manualConnectionInfo?.port} " +
                    "hostCount=${result.manualConnectionInfo?.hostAddresses?.size}")
            is LocalNetworkResult.StartedWithoutCredentials ->
                Log.i(LOG_TAG, "hotspot StartedWithoutCredentials: " +
                    "port=${result.manualConnectionInfo.port} " +
                    "hostCount=${result.manualConnectionInfo.hostAddresses.size}")
            is LocalNetworkResult.Failed ->
                Log.w(LOG_TAG, "hotspot Failed: ${result.error::class.simpleName} — <details omitted>")
            is LocalNetworkResult.Unsupported ->
                Log.w(LOG_TAG, "hotspot Unsupported: <details omitted>")
            is LocalNetworkResult.RequiresUserAction ->
                Log.i(LOG_TAG, "hotspot RequiresUserAction: see provisioning UI")
        }
    }

    fun stopHotspot() {
        provisioningUi.stopHotspot(::onHotspotStopResult)
    }

    private fun onHotspotStopResult(result: Result<Unit>) {
        result.onSuccess {
            Log.i(LOG_TAG, "hotspot stopped")
        }.onFailure { failure ->
            Log.w(LOG_TAG, "stopHotspot failed; errorType=${SampleConsole.failure(failure)}")
            appendSystemMessage("stop hotspot failed: ${failure.message ?: failure::class.simpleName}")
        }
    }

    fun joinHotspot(
        ssid: String,
        passphrase: String,
        // AUDIT-2026-06: A-G8-samples-android-11 — security type is selectable
        // (WPA2 default, WPA3 for SAE-only hotspots) instead of hardcoded WPA2.
        security: WifiSecurityType = WifiSecurityType.WPA2
    ) {
        if (kit == null || runScope == null) return
        if (joinProvisioningBusy.value) {
            Log.i(LOG_TAG, "joinHotspot ignored: provisioning busy")
            return
        }
        refreshMissingPermissions()
        val trimmedSsid = ssid.trim()
        val pass = passphrase.takeIf { it.isNotEmpty() }
        if (trimmedSsid.isEmpty()) {
            Log.w(LOG_TAG, "joinHotspot: SSID is blank")
            appendSystemMessage("join failed: SSID cannot be blank")
            return
        }
        // WPA2/WPA3 minimum passphrase is 8 chars; surface early instead of
        // letting the OS bounce the request silently.
        if (pass != null && pass.length < 8) {
            appendSystemMessage("join failed: passphrase must be 8+ chars (got ${pass.length})")
            return
        }
        val creds = WifiCredentials(
            ssid = trimmedSsid,
            password = pass?.let { WifiPassword(it) },
            securityType = if (pass != null) security else WifiSecurityType.OPEN
        )
        provisioningUi.joinHotspot(creds) { result ->
            when (result) {
                is JoinNetworkResult.Joined ->
                    Log.i(LOG_TAG, "join Joined: state=${result.networkState::class.simpleName}")
                is JoinNetworkResult.Failed ->
                    Log.w(LOG_TAG, "join Failed: ${result.error::class.simpleName} — <details omitted>")
                is JoinNetworkResult.Unsupported ->
                    Log.w(LOG_TAG, "join Unsupported: <details omitted>")
                is JoinNetworkResult.RequiresUserAction ->
                    Log.i(LOG_TAG, "join RequiresUserAction: see provisioning UI")
                JoinNetworkResult.Pending ->
                    Log.i(LOG_TAG, "join Pending")
            }
        }
    }

    fun clearJoinResult() {
        provisioningUi.dismissJoin()
    }

    // --- file transfer (v0.2.2) -------------------------------------------

    internal fun openFilePicker(session: P2pSession, launch: () -> Unit) {
        if (!appForeground || viewModelCleared) return
        if (filePickerResultOutstanding) {
            appendSystemMessage("Finish or cancel the open file picker first.")
            return
        }
        val scope = runScope
        if (scope == null || !canSendTo(session)) {
            reportFileSessionLost()
            return
        }
        val request = FilePickerRequest(session, SystemClock.elapsedRealtime() + FILE_PICKER_WINDOW_MS)
        val execution = filePickerExecution.start { interruptFilePicker(request, "execution-lost") }
        if (execution == null) {
            appendSystemMessage("Could not keep the connection active for file selection. Try Send file… again.")
            return
        }
        request.execution = execution
        filePicker = request
        filePickerResultOutstanding = true
        Log.i(LOG_TAG, "file-picker opened")
        request.watchdog = scope.launch {
            val changed = withTimeoutOrNull(FILE_PICKER_WINDOW_MS) {
                session.state.first { it != ConnectionState.Connected }
            }
            interruptFilePicker(request, if (changed == null) "selection-expired" else "session-lost")
        }
        try {
            launch()
        } catch (_: RuntimeException) {
            filePickerResultOutstanding = false
            retireFilePicker(request, "launch-failed")
            appendSystemMessage("Could not open the file picker. Try Send file… again.")
        }
    }

    internal fun onFilePickerResult(uri: Uri?) {
        if (!filePickerResultOutstanding && uri == null) return
        filePickerResultOutstanding = false
        val request = filePicker
        val valid = request != null && SystemClock.elapsedRealtime() < request.deadline && canSendTo(request.session)
        if (request != null) retireFilePicker(request, if (uri != null && valid) "selected" else "picker-returned")
        when {
            uri == null -> appendSystemMessage("File selection cancelled. No file was sent.")
            !valid -> reportFileSessionLost()
            else -> sendFile(request.session, uri)
        }
    }

    private fun retireFilePicker(request: FilePickerRequest, reason: String): Boolean {
        if (filePicker !== request) return false
        filePicker = null
        request.watchdog?.cancel()
        request.execution?.close()
        Log.i(LOG_TAG, "file-picker ended: $reason")
        return true
    }

    private fun interruptFilePicker(request: FilePickerRequest, reason: String) {
        if (retireFilePicker(request, reason) && !appForeground) applyRoomBackgroundPolicy()
    }

    private fun canSendTo(session: P2pSession): Boolean =
        session.state.value == ConnectionState.Connected && connectedSessions.any { it === session }

    private fun reportFileSessionLost() {
        appendSystemMessage("File not sent. Reconnect to the peer if needed, then choose Send file… again.")
    }

    /** The Android extension reads name, size and MIME type from the selected [Uri]. */
    private fun sendFile(session: P2pSession, uri: Uri) {
        val scope = runScope ?: return reportFileSessionLost()
        val peerId = session.peer.id.value
        val ctx = getApplication<Application>().applicationContext
        scope.launch {
            val preparedHash = TestFileDigests.readSourceHash { ctx.contentResolver.openInputStream(uri) }.getOrElse {
                Log.w(LOG_TAG, "sendFile preparation failed; errorType=${SampleConsole.failure(it)}")
                appendSystemMessage("send file failed: ${it.message ?: it::class.simpleName}")
                return@launch
            }
            if (preparedHash != null) {
                val size = TestFileDigests.readSourceSize {
                    ctx.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length }
                }.getOrNull()
                recordDiagnostic(
                    DiagnosticRecord(
                        peerId = peerId,
                        connectionId = diagnostics.connectionForPeer(peerId)?.connectionId,
                        category = "file",
                        eventName = DiagnosticEventNames.FILE_SELECTED,
                        payloadSizeBytes = size,
                        details = mapOf("source" to "android-content-uri")
                    )
                )
                appendSystemMessage("prepared file sha256=$preparedHash")
            }
            val transfer = runCatchingNonCancel {
                // AUDIT-2026-06: B-G8-samples-android-02 — the SAF extension does
                // ContentResolver getType/query/openInputStream with no internal
                // IO hop; run it off the main thread (cloud DocumentsProviders
                // can block for seconds → ANR risk).
                if (!canSendTo(session)) return@launch reportFileSessionLost()
                withContext(Dispatchers.IO) { session.sendFile(ctx, uri) }
            }.getOrElse {
                Log.w(LOG_TAG, "sendFile failed; errorType=${SampleConsole.failure(it)}")
                if (canSendTo(session)) appendSystemMessage("send file failed: ${it.message ?: it::class.simpleName}")
                else reportFileSessionLost()
                return@launch
            }
            val transferCorrelation = diagnostics.registerTransfer(transfer.id, peerId, session.id)
            recordDiagnostic(
                DiagnosticRecord(
                    peerId = peerId,
                    connectionId = transferCorrelation?.connectionId,
                    sdkSessionId = session.id,
                    transferId = transfer.id,
                    category = "transfer",
                    eventName = DiagnosticEventNames.TRANSFER_PREPARED,
                    currentState = transfer.state.value.toString(),
                    payloadSizeBytes = transfer.sizeBytes
                )
            )
            if (preparedHash != null) {
                recordDiagnostic(
                    DiagnosticRecord(
                        peerId = peerId,
                        connectionId = transferCorrelation?.connectionId,
                        sdkSessionId = session.id,
                        transferId = transfer.id,
                        category = "file",
                        eventName = DiagnosticEventNames.FILE_SENDER_HASH,
                        payloadSizeBytes = transfer.sizeBytes,
                        direction = DiagnosticDirection.SENT,
                        details = mapOf("sha256" to preparedHash)
                    )
                )
            }
            registerOutgoingTransfer(transfer, session.id, session.peer.name, scope)
        }
    }

    /**
     * Called by the UI when the user denies (or has permanently denied) a
     * runtime permission needed for hotspot / join flows. Distinct from the
     * "Grant permission and retry" affordance because the system-permission
     * launcher won't re-prompt if the user has set "Don't ask again".
     */
    fun notifyPermissionDenied(operation: String) {
        appendSystemMessage(
            "$operation: permission denied. Open Settings → App info → Permissions to enable it manually."
        )
    }

    /**
     * Permission dialogs can background the Activity, so hotspot credentials
     * are discarded rather than retained for an automatic retry.
     */
    fun notifyJoinPermissionGranted() {
        appendSystemMessage(
            "hotspot join: permission granted. Re-enter the passphrase and tap Join hotspot."
        )
    }

    private fun wireIncomingFiles(session: P2pSession, scope: CoroutineScope): Job {
        return scope.launch {
            var previousIds: Set<String> = emptySet()
            try {
                session.pendingFileOffers.collect { offers ->
                    val currentIds = offers.mapTo(mutableSetOf()) { it.id }
                    transferOffers.remove(session.id, previousIds - currentIds)
                    for (offer in offers) {
                        val key = SessionTransferKey(session.id, offer.id)
                        if (key in _inFlightOfferDecisions.value || transferRows[key] != null) continue
                        if (pendingFileOffers.none { it.sessionId == session.id && it.id == offer.id }) {
                            pendingFileOffers.add(
                                IncomingFileOffer(
                                    sessionId = session.id,
                                    id = offer.id,
                                    name = offer.name,
                                    sizeBytes = offer.sizeBytes,
                                    peerName = session.peer.name,
                                    offer = offer
                                )
                            )
                            appendSystemMessage(
                                "incoming file '${offer.name}' from ${session.peer.name} — awaiting consent"
                            )
                            recordDiagnostic(
                                DiagnosticRecord(
                                    peerId = session.peer.id.value,
                                    connectionId = diagnostics.registerTransfer(
                                        offer.id,
                                        session.peer.id.value,
                                        session.id
                                    )?.connectionId,
                                    sdkSessionId = session.id,
                                    transferId = offer.id,
                                    category = "transfer",
                                    eventName = DiagnosticEventNames.TRANSFER_OFFER_RECEIVED,
                                    currentState = "Offered",
                                    payloadSizeBytes = offer.sizeBytes
                                )
                            )
                        }
                    }
                    previousIds = currentIds
                }
            } finally {
                transferOffers.remove(session.id, previousIds)
            }
        }
    }

    fun rejectFileOffer(key: SessionTransferKey) {
        if (key in _inFlightOfferDecisions.value) return
        val pending = transferOffers.take(key) ?: return
        _inFlightOfferDecisions.update { it + key }
        val released = AtomicBoolean(false)
        fun releaseDecision() {
            if (released.compareAndSet(false, true)) {
                _inFlightOfferDecisions.update { it - key }
            }
        }
        cleanupScope.launch {
            try {
                runCatchingNonCancel { pending.offer.reject("rejected by user") }
            } finally {
                releaseDecision()
            }
        }.invokeOnCompletion { releaseDecision() }
        appendSystemMessage("rejected file '${pending.name}' from ${pending.peerName}")
        recordDiagnostic(
            DiagnosticRecord(
                peerId = pending.offer.peer.id.value,
                connectionId = diagnostics.registerTransfer(
                    pending.id,
                    pending.offer.peer.id.value,
                    pending.sessionId
                )?.connectionId,
                sdkSessionId = pending.sessionId,
                transferId = pending.id,
                category = "transfer",
                eventName = DiagnosticEventNames.TRANSFER_OFFER_REJECTED,
                currentState = "Rejected",
                outcome = DiagnosticOutcome.CANCELLATION,
                details = mapOf("reason" to "operator rejected")
            )
        )
    }

    fun acceptFileOffer(key: SessionTransferKey) {
        val scope = runScope?.takeIf { it.isActive } ?: return
        if (key in _inFlightOfferDecisions.value) return
        val pending = transferOffers.take(key) ?: return
        _inFlightOfferDecisions.update { it + key }
        recordDiagnostic(
            DiagnosticRecord(
                peerId = pending.offer.peer.id.value,
                connectionId = diagnostics.registerTransfer(
                    pending.id,
                    pending.offer.peer.id.value,
                    pending.sessionId
                )?.connectionId,
                sdkSessionId = pending.sessionId,
                transferId = pending.id,
                category = "transfer",
                eventName = DiagnosticEventNames.TRANSFER_OFFER_ACCEPTED,
                currentState = "Accepted"
            )
        )
        val released = AtomicBoolean(false)
        fun releaseDecision() {
            if (released.compareAndSet(false, true)) {
                _inFlightOfferDecisions.update { it - key }
            }
        }
        scope.launch {
            try {
                acceptIncomingFile(pending, scope)
            } finally {
                releaseDecision()
            }
        }.invokeOnCompletion { releaseDecision() }
    }

    private suspend fun acceptIncomingFile(pending: IncomingFileOffer, scope: CoroutineScope) {
        val ctx = getApplication<Application>().applicationContext
        val maxBytes = 50L * 1024 * 1024
        if (pending.sizeBytes !in 0..maxBytes) {
            runCatchingNonCancel { pending.offer.reject("receiver quota exceeded") }
            appendSystemMessage("rejected '${pending.name}': exceeds 50 MiB sample quota")
            return
        }
        val opened = runCatchingNonCancel {
            prepareIncomingDestination {
                val location = incomingFileDirectory(ctx.getExternalFilesDir(null), pending.peerName) { ctx.filesDir }
                val saveDir = location.file.also { it.mkdirs() }
                cleanupAndroidStaleTransferPartsOnce(saveDir)
                val allocatableBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    val storage = ctx.getSystemService(StorageManager::class.java)
                        ?: error("storage service unavailable")
                    storage.getAllocatableBytes(storage.getUuidForPath(saveDir))
                } else {
                    saveDir.usableSpace
                }
                if (allocatableBytes < pending.sizeBytes + 1L * 1024 * 1024) {
                    error("insufficient free space")
                }
                location.copy(file = uniqueDestination(saveDir, pending.name))
            }
        }
        val prepared = opened.getOrElse { e ->
            runCatchingNonCancel { pending.offer.reject("receiver storage unavailable") }
            appendSystemMessage("rejected '${pending.name}': ${e.message ?: "storage unavailable"}")
            return
        }
        val location = prepared.location
        val destination = prepared.destination
        Log.i(LOG_TAG, "incoming file offer <file> (${pending.sizeBytes}B) → <${location.storageDomain} destination>")
        recordTemporaryFileEvent(
            peerId = pending.offer.peer.id.value,
            sessionId = pending.sessionId,
            transferId = pending.id,
            eventName = DiagnosticEventNames.TEMP_FILE_CREATED,
            state = "prepared",
            storageDomain = location.storageDomain
        )
        val incoming = try {
            pending.offer.accept(destination)
        } catch (cancelled: CancellationException) {
            val cleanup = withContext(NonCancellable) {
                // Cleanup is best effort and must not replace the caller's
                // original cancellation if a broken callback throws its own
                // CancellationException.
                runCatching { destination.abort(null) }
            }
            recordTemporaryFileEvent(
                peerId = pending.offer.peer.id.value,
                sessionId = pending.sessionId,
                transferId = pending.id,
                eventName = DiagnosticEventNames.TEMP_FILE_CLEANED,
                state = if (cleanup.isSuccess) "aborted" else "cleanup-failed",
                storageDomain = location.storageDomain,
                outcome = if (cleanup.isSuccess) DiagnosticOutcome.SUCCESS else DiagnosticOutcome.FAILURE,
                error = cleanup.exceptionOrNull()
            )
            throw cancelled
        } catch (e: Throwable) {
            val cleanup = withContext(NonCancellable) {
                val result = runCatching { destination.abort(null) }
                runCatching { pending.offer.reject("accept failed on receiver") }
                result
            }
            recordTemporaryFileEvent(
                peerId = pending.offer.peer.id.value,
                sessionId = pending.sessionId,
                transferId = pending.id,
                eventName = DiagnosticEventNames.TEMP_FILE_CLEANED,
                state = if (cleanup.isSuccess) "aborted" else "cleanup-failed",
                storageDomain = location.storageDomain,
                outcome = if (cleanup.isSuccess) DiagnosticOutcome.SUCCESS else DiagnosticOutcome.FAILURE,
                error = cleanup.exceptionOrNull()
            )
            appendSystemMessage("receive '${pending.name}' failed: ${e.message ?: e::class.simpleName}")
            return
        }
        registerIncomingTransfer(incoming, pending.sessionId, pending.peerName, location, scope)
    }

    private fun registerOutgoingTransfer(
        transfer: P2pFileTransfer,
        sessionId: String,
        peerName: String,
        scope: CoroutineScope
    ) {
        val correlation = diagnostics.registerTransfer(transfer.id, transfer.peer.id.value, sessionId)
        addRow(
            FileTransferRow(
                sessionId = sessionId,
                id = transfer.id,
                direction = FileTransferDirection.Outgoing,
                name = transfer.name,
                sizeBytes = transfer.sizeBytes,
                peerName = peerName,
                state = transfer.state.value,
                bytesTransferred = transfer.bytesTransferred.value,
                destinationPath = null,
                sha256 = null,
                transfer = transfer
            )
        )
        recordDiagnostic(
            DiagnosticRecord(
                peerId = transfer.peer.id.value,
                connectionId = correlation?.connectionId,
                sdkSessionId = sessionId,
                transferId = transfer.id,
                category = "transfer",
                eventName = DiagnosticEventNames.TRANSFER_PREPARED,
                currentState = transfer.state.value.toString(),
                payloadSizeBytes = transfer.sizeBytes,
                direction = DiagnosticDirection.SENT
            )
        )
        appendSystemMessage("sending file '${transfer.name}' (${transfer.sizeBytes}B) to $peerName")
        watchTransfer(transfer, sessionId, scope)
    }

    internal fun registerIncomingTransfer(
        transfer: P2pFileTransfer,
        sessionId: String,
        peerName: String,
        destination: IncomingFileLocation,
        scope: CoroutineScope
    ) {
        val destinationPath = destination.file.absolutePath
        val correlation = diagnostics.registerTransfer(transfer.id, transfer.peer.id.value, sessionId)
        addRow(
            FileTransferRow(
                sessionId = sessionId,
                id = transfer.id,
                direction = FileTransferDirection.Incoming,
                name = transfer.name,
                sizeBytes = transfer.sizeBytes,
                peerName = peerName,
                state = transfer.state.value,
                bytesTransferred = transfer.bytesTransferred.value,
                destinationPath = destinationPath,
                sha256 = null,
                transfer = transfer
            )
        )
        recordDiagnostic(
            DiagnosticRecord(
                peerId = transfer.peer.id.value,
                connectionId = correlation?.connectionId,
                sdkSessionId = sessionId,
                transferId = transfer.id,
                category = "transfer",
                eventName = DiagnosticEventNames.TRANSFER_STARTED,
                currentState = transfer.state.value.toString(),
                payloadSizeBytes = transfer.sizeBytes,
                direction = DiagnosticDirection.RECEIVED
            )
        )
        // The transactional destination is SDK-owned and is committed or
        // aborted even if this UI collector is cancelled.
        appendSystemMessage("receiving file '${transfer.name}' from $peerName → $destinationPath")
        watchTransfer(transfer, sessionId, scope, destination)
    }

    /**
     * Watches one transfer until terminal state, cancels the byte collector,
     * and reports the SDK-owned destination's terminal outcome. Destination
     * cleanup stays exclusively with the transactional destination: deleting
     * its target here could remove bytes published before a durability error.
     */
    private fun watchTransfer(
        transfer: P2pFileTransfer,
        sessionId: String,
        scope: CoroutineScope,
        destination: IncomingFileLocation? = null
    ) {
        scope.launch {
            var completed = false
            val key = SessionTransferKey(sessionId, transfer.id)
            val bytesJob = launch {
                transfer.bytesTransferred.collect { b -> updateRowBytes(key, b) }
            }
            try {
                transfer.state.first { st ->
                    val previous = transferRows[key]?.state?.toString()
                    updateRowState(key, st)
                    val eventName = when (st) {
                        is FileTransferState.Completed -> DiagnosticEventNames.TRANSFER_COMPLETED
                        is FileTransferState.Failed -> DiagnosticEventNames.TRANSFER_FAILED
                        is FileTransferState.Cancelled -> DiagnosticEventNames.TRANSFER_CANCELLED
                        is FileTransferState.Rejected -> DiagnosticEventNames.TRANSFER_OFFER_REJECTED
                        else -> DiagnosticEventNames.TRANSFER_PROGRESS
                    }
                    recordDiagnostic(
                        DiagnosticRecord(
                            peerId = transfer.peer.id.value,
                            connectionId = diagnostics.registerTransfer(
                                transfer.id,
                                transfer.peer.id.value,
                                sessionId
                            )?.connectionId,
                            sdkSessionId = sessionId,
                            transferId = transfer.id,
                            category = "transfer",
                            eventName = eventName,
                            severity = if (st is FileTransferState.Failed) DiagnosticSeverity.ERROR else DiagnosticSeverity.INFO,
                            previousState = previous,
                            currentState = st.toString(),
                            payloadSizeBytes = transfer.bytesTransferred.value,
                            outcome = when (st) {
                                is FileTransferState.Completed -> DiagnosticOutcome.SUCCESS
                                is FileTransferState.Failed -> DiagnosticOutcome.FAILURE
                                is FileTransferState.Cancelled -> DiagnosticOutcome.CANCELLATION
                                is FileTransferState.Rejected -> DiagnosticOutcome.CANCELLATION
                                else -> null
                            },
                            errorDescription = (st as? FileTransferState.Failed)?.error?.message
                        )
                    )
                    if (st.isTerminal()) {
                        completed = st is FileTransferState.Completed
                        when (st) {
                            is FileTransferState.Rejected -> {
                                val detail = st.reason?.takeIf { it.isNotBlank() }
                                    ?.let { " — ${it.take(200)}" }.orEmpty()
                                appendSystemMessage("file transfer '${transfer.name}' rejected$detail")
                            }
                            is FileTransferState.Cancelled -> {
                                val detail = st.reason?.takeIf { it.isNotBlank() }
                                    ?.let { " — ${it.take(200)}" }.orEmpty()
                                appendSystemMessage("file transfer '${transfer.name}' cancelled$detail")
                            }
                            is FileTransferState.Failed -> {
                                val detail = (
                                    st.error.message ?: st.error::class.simpleName ?: "unknown error"
                                ).take(200)
                                appendSystemMessage("file transfer '${transfer.name}' failed — $detail")
                            }
                            else -> Unit
                        }
                        true
                    } else {
                        false
                    }
                }
            } finally {
                withContext(NonCancellable) {
                    bytesJob.cancelAndJoin()
                    updateRowBytes(key, transfer.bytesTransferred.value)
                    if (completed && destination != null) {
                        recordTemporaryFileEvent(
                            peerId = transfer.peer.id.value,
                            sessionId = sessionId,
                            transferId = transfer.id,
                            eventName = DiagnosticEventNames.TEMP_FILE_CLEANED,
                            state = "promoted",
                            storageDomain = destination.storageDomain,
                            outcome = DiagnosticOutcome.SUCCESS
                        )
                        val digest = withContext(Dispatchers.IO) {
                            runCatching { TestFileDigests.sha256(destination.file) }.getOrNull()
                        }
                        updateRowDigest(key, digest)
                        if (digest != null) {
                            val correlation = diagnostics.registerTransfer(
                                transfer.id,
                                transfer.peer.id.value,
                                sessionId
                            )
                            recordDiagnostic(
                                DiagnosticRecord(
                                    peerId = transfer.peer.id.value,
                                    connectionId = correlation?.connectionId,
                                    sdkSessionId = sessionId,
                                    transferId = transfer.id,
                                    category = "file",
                                    eventName = DiagnosticEventNames.FILE_RECEIVER_HASH,
                                    payloadSizeBytes = transfer.sizeBytes,
                                    direction = DiagnosticDirection.RECEIVED,
                                    details = mapOf("sha256" to digest)
                                )
                            )
                            val senderDigest = diagnosticRecorder.senderDigestFor(key)
                            // The sender and receiver normally export separate
                            // packages. Never report a local receiver hash as
                            // a cross-peer match when the sender package has
                            // not been correlated yet; the operator must
                            // compare both packages (or use the protocol's
                            // authenticated FILE_COMMIT result).
                            recordDiagnostic(
                                DiagnosticRecord(
                                    peerId = transfer.peer.id.value,
                                    connectionId = correlation?.connectionId,
                                    sdkSessionId = sessionId,
                                    transferId = transfer.id,
                                    category = "file",
                                    eventName = DiagnosticEventNames.FILE_INTEGRITY_CHECKED,
                                    currentState = if (senderDigest == null) {
                                        "awaiting-peer-evidence"
                                    } else if (senderDigest == digest) {
                                        "match"
                                    } else {
                                        "mismatch"
                                    },
                                    severity = if (senderDigest == null) {
                                        DiagnosticSeverity.INFO
                                    } else if (senderDigest == digest) {
                                        DiagnosticSeverity.INFO
                                    } else {
                                        DiagnosticSeverity.ERROR
                                    },
                                    outcome = if (senderDigest == null) null
                                    else if (senderDigest == digest) DiagnosticOutcome.SUCCESS
                                    else DiagnosticOutcome.FAILURE,
                                    details = mapOf(
                                        "match" to if (senderDigest == null) "unknown"
                                        else (senderDigest == digest).toString(),
                                        "senderDigestAvailable" to (senderDigest != null).toString()
                                    )
                                )
                            )
                            appendSystemMessage("received ${transfer.name} sha256=$digest")
                        }
                    }
                }
            }
        }
    }

    private fun addRow(row: FileTransferRow) {
        fileTransfers.add(0, row)
        // Keep the list bounded so the UI stays responsive.
        // AUDIT-2026-06: ARCH-samples-16 — evict only rows whose transfer is
        // terminal; an active (Offered/Accepted/Sending) row keeps its Cancel
        // affordance and live progress even when the history overflows.
        if (fileTransfers.size > FILE_TRANSFER_HISTORY_CAPACITY) {
            for (i in fileTransfers.indices.reversed()) {
                if (fileTransfers.size <= FILE_TRANSFER_HISTORY_CAPACITY) break
                if (fileTransfers[i].state.isTerminal()) fileTransfers.removeAt(i)
            }
        }
    }

    private fun updateRowState(key: SessionTransferKey, state: FileTransferState) {
        transferRows.update(key) { it.copy(state = state) }
    }

    private fun updateRowBytes(key: SessionTransferKey, bytes: Long) {
        transferRows.update(key) { it.copy(bytesTransferred = bytes) }
    }

    private fun updateRowDigest(key: SessionTransferKey, digest: String?) {
        transferRows.update(key) { it.copy(sha256 = digest) }
    }

    fun cancelFileTransfer(key: SessionTransferKey) {
        val row = transferRows[key] ?: return
        val scope = runScope ?: return
        scope.launch { runCatchingNonCancel { row.transfer.cancel("user cancelled") } }
    }

    fun closeSession(peerId: String) {
        val scope = runScope ?: return
        val target = connectedSessions.firstOrNull { it.peer.id.value == peerId }
        if (target == null) {
            appendSystemMessage("close failed: peer not in session list")
            return
        }
        scope.launch {
            runCatchingNonCancel { target.close() }.onFailure {
                Log.w(
                    LOG_TAG,
                    "close session to ${target.peer.consoleId} failed; errorType=${SampleConsole.failure(it)}"
                )
                appendSystemMessage("close ${target.peer.name} failed: ${it.message ?: it::class.simpleName}")
            }
        }
    }

    fun sendRoomMessage(text: String) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            appendSystemMessage("nothing sent — message was empty")
            return
        }
        val scope = runScope ?: return

        val sessionsSnapshot = connectedSessions.toList()
        val targetedSet = targetedPeerIds.toSet()
        val target: SendTarget = if (targetedSet.isEmpty()) SendTarget.All
        else SendTarget.Specific(targetedSet)

        // Only Connected sessions can actually receive — Connecting /
        // Reconnecting / Closing / Closed all silently drop the send at the
        // SDK level. Filter here so the UI accurately reports who got it.
        val recipients = when (target) {
            SendTarget.All -> sessionsSnapshot.filter { it.state.value == ConnectionState.Connected }
            is SendTarget.Specific -> sessionsSnapshot.filter {
                it.peer.id.value in target.peerIds && it.state.value == ConnectionState.Connected
            }
        }
        if (recipients.isEmpty()) {
            Log.i(LOG_TAG, "room: send skipped (no Connected recipients)")
            val why = if (sessionsSnapshot.isEmpty()) "no sessions"
            else "no peers are Connected (have ${sessionsSnapshot.size} session(s) in non-Connected states)"
            appendSystemMessage("nothing sent — $why")
            return
        }
        val skipped = sessionsSnapshot - recipients.toSet()
        for (s in skipped) {
            // Surface only the peers in the user's target set that we
            // skipped — skipping a Reconnecting peer outside their target
            // is not interesting noise.
            val inTarget = target is SendTarget.Specific && s.peer.id.value in target.peerIds
            val isTargeted = target is SendTarget.All || inTarget
            if (isTargeted) {
                appendSystemMessage("skipped ${s.peer.name} (state=${s.state.value})")
            }
        }

        val body = P2pMessage.Text(trimmed)
        val message = RoomMessage(
            id = nextMessageId++,
            senderName = "(me)",
            body = trimmed,
            timestamp = System.currentTimeMillis(),
            direction = RoomMessage.Direction.Outgoing,
            target = target
        )
        appendRoomMessage(message)
        Log.i(LOG_TAG, SampleConsole.sendingText(recipients.size, trimmed.toByteArray().size.toLong()))

        for (session in recipients) {
            val connectionId = connectionIds[session.id]
            val payloadSize = trimmed.toByteArray().size.toLong()
            recordDiagnostic(
                DiagnosticRecord(
                    peerId = session.peer.id.value,
                    connectionId = connectionId,
                    category = "metadata",
                    eventName = DiagnosticEventNames.METADATA_CREATED,
                    payloadSizeBytes = payloadSize,
                    direction = DiagnosticDirection.SENT,
                    details = mapOf("messageType" to "text")
                )
            )
            scope.launch {
                runCatchingNonCancel { session.send(body) }
                    .onSuccess {
                        recordDiagnostic(
                            DiagnosticRecord(
                                peerId = session.peer.id.value,
                                connectionId = connectionId,
                                category = "metadata",
                                eventName = DiagnosticEventNames.METADATA_SENT,
                                payloadSizeBytes = payloadSize,
                                direction = DiagnosticDirection.SENT,
                                outcome = DiagnosticOutcome.SUCCESS
                            )
                        )
                    }
                    .onFailure {
                        recordDiagnostic(
                            DiagnosticRecord(
                                peerId = session.peer.id.value,
                                connectionId = connectionId,
                                category = "metadata",
                                eventName = DiagnosticEventNames.METADATA_REJECTED,
                                severity = DiagnosticSeverity.ERROR,
                                payloadSizeBytes = payloadSize,
                                direction = DiagnosticDirection.SENT,
                                outcome = DiagnosticOutcome.FAILURE,
                                errorCode = it::class.simpleName,
                                errorDescription = it.message
                            )
                        )
                        Log.w(
                            LOG_TAG,
                            "room: send to ${session.peer.consoleId} failed; errorType=${SampleConsole.failure(it)}"
                        )
                        appendSystemMessage("send to ${session.peer.name} failed: ${it.message ?: it::class.simpleName}")
                    }
            }
        }
    }

    fun toggleAdvertising() {
        val currentKit = kit ?: return
        val scope = runScope ?: return
        val episode = foregroundEpisodeForAction()
        scope.launch {
            advertisingToggleMutex.withLock {
                if (kit !== currentKit || runScope !== scope || _isStopping.value) return@withLock
                if (_advertising.value) {
                    runCatchingNonCancel { currentKit.stopAdvertising() }
                        .onSuccess { _advertising.value = false }
                        .onFailure { Log.w(LOG_TAG, "stopAdvertising failed; errorType=${SampleConsole.failure(it)}") }
                } else {
                    if (episode == null) return@withLock
                    runCatchingNonCancel {
                        requireLanPermission(currentKit)
                        if (!isRoomAcquisitionCurrent(currentKit, scope, episode)) return@withLock
                        currentKit.startAdvertising()
                        currentCoroutineContext().ensureActive()
                    }
                        .onSuccess { _advertising.value = true }
                        .onFailure { Log.w(LOG_TAG, "startAdvertising failed; errorType=${SampleConsole.failure(it)}") }
                }
            }
        }
    }

    fun toggleDiscovery() {
        val currentKit = kit ?: return
        val scope = runScope ?: return
        val episode = foregroundEpisodeForAction()
        scope.launch {
            discoveryToggleMutex.withLock {
                if (kit !== currentKit || runScope !== scope || _isStopping.value) return@withLock
                if (_discovering.value) {
                    runCatchingNonCancel { currentKit.stopDiscovery() }
                        .onSuccess { _discovering.value = false }
                        .onFailure { Log.w(LOG_TAG, "stopDiscovery failed; errorType=${SampleConsole.failure(it)}") }
                } else {
                    if (episode == null) return@withLock
                    runCatchingNonCancel {
                        requireLanPermission(currentKit)
                        if (!isRoomAcquisitionCurrent(currentKit, scope, episode)) return@withLock
                        currentKit.startDiscovery()
                        currentCoroutineContext().ensureActive()
                    }
                        .onSuccess { _discovering.value = true }
                        .onFailure { Log.w(LOG_TAG, "startDiscovery failed; errorType=${SampleConsole.failure(it)}") }
                }
            }
        }
    }

    fun stop() {
        val toStop = kit ?: return
        if (_isStopping.value) return
        provisioningUi.detach()
        retireForegroundRestore()
        recordDiagnostic(
            DiagnosticRecord(
                category = "application",
                eventName = DiagnosticEventNames.APPLICATION_SHUTDOWN,
                currentState = "stopping"
            )
        )
        recordDiagnostic(
            DiagnosticRecord(
                category = "discovery",
                eventName = DiagnosticEventNames.DISCOVERY_STOPPED,
                currentState = "stopping"
            )
        )
        _isStopping.value = true
        filePicker?.let { retireFilePicker(it, "room-stopped") }
        _cleanupPending.value = true
        _isRunning.value = false
        _advertising.value = false
        _discovering.value = false
        _kitState.value = P2pState.Stopped
        runScope?.cancel()
        runScope = null
        sessionJobs.clear()
        _peers.value = emptyList()
        connectedSessions.clear()
        pendingConnectPeerIds.clear()
        targetedPeerIds.clear()
        roomMessages.clear()
        fileTransfers.clear()
        val offersToReject = pendingFileOffers.toList()
        pendingFileOffers.clear()
        _inFlightOfferDecisions.value = emptySet()
        _hasConnectedSession.value = false
        _localPeerId.value = null
        _localPairingInfo.value = null
        _missingPermissions.value = emptyList()
        _networkPathStatus.value = NetworkPathStatus.Unknown
        // Best-effort tear down the hotspot too. Cleared via cleanupScope
        // (not runScope, which we just cancelled) so the stop call survives.
        pendingStopJob = cleanupScope.launch {
            try {
                offersToReject.forEach { pending ->
                    runCatchingNonCancel { pending.offer.reject("sample stopped before consent") }
                }
                runCatchingNonCancel { toStop.networkProvisioning.stopLocalNetwork() }
                val stopped = runCatchingNonCancel { toStop.stop() }
                stopped.onFailure {
                    Log.e(LOG_TAG, "kit.stop failed; ownership retained; errorType=${SampleConsole.failure(it)}")
                    // Snapshot-backed UI state remains main-thread confined.
                    withContext(Dispatchers.Main.immediate) {
                        // Keep ownership without presenting a false Running
                        // state: all collectors were already cancelled.
                        _cleanupPending.value = true
                        appendSystemMessage("stop failed: ${it.message ?: it::class.simpleName}")
                    }
                }.onSuccess {
                    if (kit === toStop) kit = null
                    _cleanupPending.value = false
                    connectionIds.clear()
                    diagnostics.setLocalPeerId(null)
                }
            } finally {
                releaseDiagnosticInstrumentation()
                _isStopping.value = false
                releaseOrdinaryProcessIfIdle()
            }
        }
    }

    override fun onCleared() {
        viewModelCleared = true
        appForeground = false
        foregroundEpisode += 1
        provisioningUi.detach()
        filePicker?.let { retireFilePicker(it, "room-cleared") }
        // Retire only the UI lease. Existing RpcLabProcessRuntime still blocks ordinary acquisition until close.
        val rpcEntry = activeRpcSection.value
        if (rpcEntry != null && activeRpcSection.compareAndSet(rpcEntry, null)) processOwner.release(rpcEntry)
        retireForegroundRestore()
        releaseDiagnosticInstrumentation()
        diagnostics.shutdown()
        val offersToReject = pendingFileOffers.toList()
        pendingFileOffers.clear()
        _inFlightOfferDecisions.value = emptySet()
        // AUDIT-2026-06: ARCH-samples-18 — never cancel cleanupScope while a
        // stop() teardown launched into it is still in flight; join it first,
        // then finish our own teardown, and only cancel the scope at the end.
        val finalCleanup = cleanupScope.launch {
            pendingStopJob?.join()
            // The shared Demo owns its first stop. Join it before attempting final retained cleanup.
            pendingSmokeJob?.join()
            val toStop = kit
            if (toStop != null) {
                offersToReject.forEach { pending ->
                    runCatchingNonCancel { pending.offer.reject("sample cleared before consent") }
                }
                runCatchingNonCancel { toStop.networkProvisioning.stopLocalNetwork() }
                runCatchingNonCancel { toStop.stop() }
                    .onSuccess {
                        if (kit === toStop) kit = null
                        _cleanupPending.value = false
                    }
                    .onFailure {
                        Log.e(
                            LOG_TAG,
                            "final ViewModel cleanup failed; ownership retained; errorType=${SampleConsole.failure(it)}"
                        )
                        _cleanupPending.value = true
                    }
            }
            val retainedSmoke = smokeKit.value
            if (retainedSmoke != null) {
                runCatchingNonCancel { retainedSmoke.stop() }
                    .onSuccess { if (smokeKit.value === retainedSmoke) smokeKit.value = null }
                    .onFailure { error ->
                        Log.e(LOG_TAG, "final KMP cleanup failed; errorType=${SampleConsole.failure(error)}")
                    }
            }
            _kmpSmokeBusy.value = false
            _isStarting.value = false
            releaseOrdinaryProcessIfIdle()
        }
        finalCleanup.invokeOnCompletion { cleanupScope.cancel() }
    }

    private fun releaseDiagnosticInstrumentation() {
        val currentFrameTraceLease = frameTraceLease
        frameTraceLease = null
        val currentLanDiagnosticsLease = lanDiagnosticsLease
        lanDiagnosticsLease = null
        try {
            currentFrameTraceLease?.release()
        } finally {
            currentLanDiagnosticsLease?.release()
        }
    }

    fun notifyForegrounded() {
        if (viewModelCleared) return
        appForeground = true
        foregroundEpisode += 1
        refreshLanPermissions()
        val foregroundLease = foregroundRestoreCoordinator.foregrounded()
        recordDiagnostic(
            DiagnosticRecord(
                category = "application",
                eventName = DiagnosticEventNames.APPLICATION_FOREGROUNDED,
                currentState = "foreground"
            )
        )
        smokeKit.value?.notifyAppForegrounded()
        val currentKit = kit ?: return
        currentKit.notifyAppForegrounded()
        val scope = runScope ?: return
        foregroundRestoreJob?.cancel()
        foregroundRestoreJob = scope.launch {
            restoreRequestedFeaturesAfterForeground(currentKit, foregroundLease)
        }
    }

    fun notifyBackgrounded() {
        appForeground = false
        foregroundEpisode += 1
        retireForegroundRestore()
        recordDiagnostic(
            DiagnosticRecord(
                category = "application",
                eventName = DiagnosticEventNames.APPLICATION_BACKGROUNDED,
                currentState = "background"
            )
        )
        if (filePicker == null) applyRoomBackgroundPolicy()
        else Log.i(LOG_TAG, "file-picker retained session on Activity stop")
        smokeKit.value?.notifyAppBackgrounded()
    }

    private fun applyRoomBackgroundPolicy() {
        val room = kit ?: return
        Log.i(LOG_TAG, "room background policy: close active sessions")
        room.notifyAppBackgrounded()
    }

    private fun retireForegroundRestore() {
        foregroundRestoreCoordinator.backgrounded()
        foregroundRestoreJob?.cancel()
        foregroundRestoreJob = null
    }

    /**
     * The SDK's default background policy intentionally pauses advertising
     * and discovery, while its foreground notification intentionally does not
     * guess host intent. The sample retains each switch as user intent, waits
     * for the asynchronous background stop to settle, then explicitly
     * re-invokes only the requested feature. Waiting for a terminal feature
     * state prevents a rapid stop/start Activity transition from letting an
     * early idempotent start lose to the still-pending background stop.
     */
    private suspend fun restoreRequestedFeaturesAfterForeground(
        currentKit: P2pKit,
        foregroundLease: ForegroundRestoreCoordinator.Lease
    ) {
        advertisingToggleMutex.withLock {
            if (!isForegroundRestoreCurrent(currentKit, foregroundLease, _advertising.value)) {
                return@withLock
            }
            runCatchingNonCancel {
                // Observe denial before waiting for background cleanup, not only after it settles.
                requireLanPermission(currentKit)
                restoreRequestedFeatureAfterForeground(
                    isStillRequested = {
                        isForegroundRestoreCurrent(
                            currentKit,
                            foregroundLease,
                            _advertising.value
                        )
                    },
                    states = currentKit.advertisingState,
                    start = {
                        requireLanPermission(currentKit)
                        if (!isForegroundRestoreCurrent(currentKit, foregroundLease, _advertising.value)) {
                            throw CancellationException("Advertising foreground restore was retired")
                        }
                        currentKit.startAdvertising()
                    }
                )
            }
                .onSuccess { restored ->
                    if (restored) {
                        recordDiagnostic(
                            DiagnosticRecord(
                                category = "discovery",
                                eventName = DiagnosticEventNames.DISCOVERY_STARTED,
                                currentState = "advertising-restored-on-foreground"
                            )
                        )
                    }
                }
                .onFailure { error ->
                    _advertising.value = false
                    Log.w(LOG_TAG, "foreground advertising restore failed; errorType=${SampleConsole.failure(error)}")
                }
        }
        discoveryToggleMutex.withLock {
            if (!isForegroundRestoreCurrent(currentKit, foregroundLease, _discovering.value)) {
                return@withLock
            }
            runCatchingNonCancel {
                requireLanPermission(currentKit)
                restoreRequestedFeatureAfterForeground(
                    isStillRequested = {
                        isForegroundRestoreCurrent(
                            currentKit,
                            foregroundLease,
                            _discovering.value
                        )
                    },
                    states = currentKit.discoveryState,
                    start = {
                        requireLanPermission(currentKit)
                        if (!isForegroundRestoreCurrent(currentKit, foregroundLease, _discovering.value)) {
                            throw CancellationException("Discovery foreground restore was retired")
                        }
                        currentKit.startDiscovery()
                    }
                )
            }
                .onSuccess { restored ->
                    if (restored) {
                        recordDiagnostic(
                            DiagnosticRecord(
                                category = "discovery",
                                eventName = DiagnosticEventNames.DISCOVERY_STARTED,
                                currentState = "discovery-restored-on-foreground"
                            )
                        )
                    }
                }
                .onFailure { error ->
                    _discovering.value = false
                    Log.w(LOG_TAG, "foreground discovery restore failed; errorType=${SampleConsole.failure(error)}")
                }
        }
    }

    private fun isForegroundRestoreCurrent(
        expectedKit: P2pKit,
        lease: ForegroundRestoreCoordinator.Lease,
        featureRequested: Boolean
    ): Boolean =
        !viewModelCleared && kit === expectedKit && _isRunning.value && !_isStopping.value &&
            featureRequested &&
            foregroundRestoreCoordinator.isCurrent(lease)

    // --- helpers ----------------------------------------------------------

    private fun reconcileSessions(current: List<P2pSession>, scope: CoroutineScope) {
        val currentIds = current.map { it.id }.toSet()

        // Drop sessions that left the kit.
        val droppedIds = sessionJobs.keys.toList().filter { it !in currentIds }
        for (id in droppedIds) {
            // AUDIT-2026-06: A-G8-samples-android-13 — cancel every collector
            // of the dropped session (messages + state log + incoming files),
            // not just the message one.
            sessionJobs.remove(id)?.forEach { it.cancel() }
            val removed = connectedSessions.firstOrNull { it.id == id }
            if (removed != null) {
                val correlation = diagnostics.removeConnection(id)
                recordDiagnostic(
                    DiagnosticRecord(
                        peerId = removed.peer.id.value,
                        connectionId = correlation?.connectionId ?: connectionIds[id],
                        category = "connection",
                        eventName = DiagnosticEventNames.CONNECTION_DISCONNECTED,
                        previousState = removed.state.value.toString(),
                        currentState = "Closed"
                    )
                )
                connectionIds.remove(id)
                connectedSessions.remove(removed)
                targetedPeerIds.remove(removed.peer.id.value)
                appendSystemMessage("disconnected from ${removed.peer.name}")
                Log.i(LOG_TAG, "room: session removed ${removed.peer.consoleId}")
            }
        }

        // Add sessions that are new in the kit.
        for (session in current) {
            if (sessionJobs.containsKey(session.id)) continue
            val connectionId = diagnostics.registerConnection(
                session.id,
                session.peer.id.value
            )?.connectionId
            if (connectionId != null) connectionIds[session.id] = connectionId
            connectedSessions.add(session)
            appendSystemMessage("connected to ${session.peer.name}")
            Log.i(LOG_TAG, "room: session added ${session.peer.consoleId}")
            val incomingJob = scope.launch {
                session.incoming.collect { msg ->
                    val payloadSize = when (msg) {
                        is P2pMessage.Text -> msg.value.toByteArray().size.toLong()
                        is P2pMessage.Binary -> msg.bytes.size.toLong()
                    }
                    Log.i(LOG_TAG, SampleConsole.received(session.peer.id.value, msg is P2pMessage.Text, payloadSize))
                    recordDiagnostic(
                        DiagnosticRecord(
                            peerId = session.peer.id.value,
                            connectionId = connectionIds[session.id],
                            category = "metadata",
                            eventName = DiagnosticEventNames.METADATA_RECEIVED,
                            payloadSizeBytes = payloadSize,
                            direction = DiagnosticDirection.RECEIVED
                        )
                    )
                    recordDiagnostic(
                        DiagnosticRecord(
                            peerId = session.peer.id.value,
                            connectionId = connectionIds[session.id],
                            category = "metadata",
                            eventName = DiagnosticEventNames.METADATA_VALIDATED,
                            payloadSizeBytes = payloadSize,
                            direction = DiagnosticDirection.RECEIVED,
                            outcome = DiagnosticOutcome.SUCCESS,
                            details = mapOf("authenticated" to "true")
                        )
                    )
                    appendRoomMessage(
                        RoomMessage(
                            id = nextMessageId++,
                            senderName = session.peer.name,
                            body = msg.displayForTimeline(payloadSize),
                            timestamp = System.currentTimeMillis(),
                            direction = RoomMessage.Direction.Incoming
                        )
                    )
                }
            }
            // Log session state transitions (Connected / Reconnecting / Failed / Closed)
            // and keep the derived hasConnectedSession flag fresh.
            val stateJob = scope.launch {
                var previousState: ConnectionState? = null
                session.state.collect { st ->
                    Log.i(LOG_TAG, "session ${session.peer.consoleId} → $st")
                    recordDiagnostic(
                        DiagnosticRecord(
                            peerId = session.peer.id.value,
                            connectionId = connectionIds[session.id],
                            category = "connection",
                            eventName = DiagnosticEventNames.CONNECTION_STATE_CHANGED,
                            previousState = previousState?.toString(),
                            currentState = st.toString(),
                            outcome = when (st) {
                                ConnectionState.Connected -> DiagnosticOutcome.SUCCESS
                                ConnectionState.Reconnecting -> DiagnosticOutcome.INTERRUPTION
                                ConnectionState.Failed -> DiagnosticOutcome.FAILURE
                                ConnectionState.Closed -> DiagnosticOutcome.CANCELLATION
                                else -> null
                            }
                        )
                    )
                    if (st == ConnectionState.Connected) {
                        recordDiagnostic(
                            DiagnosticRecord(
                                peerId = session.peer.id.value,
                                connectionId = connectionIds[session.id],
                                category = "security",
                                eventName = DiagnosticEventNames.CONNECTION_AUTHENTICATED,
                                currentState = "authenticated",
                                outcome = DiagnosticOutcome.SUCCESS
                            )
                        )
                        recordDiagnostic(
                            secureV2ConnectionRecord(
                                peerId = session.peer.id.value,
                                connectionId = connectionIds[session.id]
                            )
                        )
                    }
                    previousState = st
                    recomputeHasConnectedSession()
                }
            }
            // Queue inbound file offers; the UI must explicitly accept or reject.
            val filesJob = wireIncomingFiles(session, scope)
            sessionJobs[session.id] = listOf(incomingJob, stateJob, filesJob)
        }
        recomputeHasConnectedSession()
    }

    private fun newKitLocalPeerId(): String =
        kit?.localPeerId?.value ?: _localPeerId.value.orEmpty()

    /** Main-thread only (called from runScope collectors / UI intents). */
    private fun recomputeHasConnectedSession() {
        _hasConnectedSession.value =
            connectedSessions.any { it.state.value == ConnectionState.Connected }
    }

    /**
     * AUDIT-2026-06: B-G8-samples-android-04 — single append path that keeps
     * [roomMessages] capped (oldest evicted first) so hours-long rooms don't
     * degrade recomposition.
     */
    private fun appendRoomMessage(message: RoomMessage) {
        roomMessages.add(message)
        while (roomMessages.size > ROOM_MESSAGE_CAPACITY || roomMessages.sumOf { it.body.toByteArray().size } > ROOM_MESSAGE_BYTE_CAPACITY) {
            roomMessages.removeAt(0)
        }
    }

    private fun appendSystemMessage(text: String) {
        appendRoomMessage(
            RoomMessage(
                id = nextMessageId++,
                senderName = "(system)",
                body = text,
                timestamp = System.currentTimeMillis(),
                direction = RoomMessage.Direction.System
            )
        )
    }

    internal fun recordLog(level: String, message: String) {
        // AUDIT-2026-06: ARCH-samples-11 — the SDK invokes the logger from its
        // own threads; marshal onto the main dispatcher so the UI-backing
        // SnapshotStateList is mutated (check-trim-add) from one thread only.
        viewModelScope.launch {
            if (logTail.size >= LOG_TAIL_CAPACITY) {
                logTail.removeAt(0)
            }
            logTail.add("$level  $message")
        }
    }

    private companion object {
        const val FILE_PICKER_WINDOW_MS = 120_000L
        const val APP_ID = "p2pkit-desktop-sample"
        const val LOG_TAG = "p2pkit"
        const val LOG_TAIL_CAPACITY = 30
        const val FILE_TRANSFER_HISTORY_CAPACITY = 24
        // AUDIT-2026-06: B-G8-samples-android-04 — roomMessages cap.
        const val ROOM_MESSAGE_CAPACITY = 500
        const val ROOM_MESSAGE_BYTE_CAPACITY = 256 * 1024
    }
}

/** The sample must require an explicit user action before auto-connecting. */
internal const val DEFAULT_AUTO_MESH_ENABLED: Boolean = false

private const val KMP_CLEANUP_UNRESOLVED =
    "KMP cleanup is unresolved. Retry KMP cleanup; a latched failure may require restarting the app."

/**
 * AUDIT-2026-06: C-G8-samples-android-18 — `runCatching` variant that rethrows
 * [CancellationException]. Plain runCatching around suspend SDK calls caught
 * the CE thrown when [P2pKitViewModel.stop] cancels the run scope, producing
 * ghost "failed …" system messages and letting cancelled coroutines keep
 * executing follow-up statements.
 */
private inline fun <T> runCatchingNonCancel(block: () -> T): Result<T> =
    try {
        Result.success(block())
    } catch (e: CancellationException) {
        throw e
    } catch (t: Throwable) {
        Result.failure(t)
    }

/** Terminal states of a file transfer (safe to evict / close resources). */
private fun FileTransferState.isTerminal(): Boolean =
    this is FileTransferState.Completed ||
        this is FileTransferState.Failed ||
        this is FileTransferState.Rejected ||
        this is FileTransferState.Cancelled

/** Direction of a file transfer row in the sample UI. */
enum class FileTransferDirection { Outgoing, Incoming }

/**
 * Sample-level snapshot of one file transfer for the Compose UI.
 *
 * Updated by the ViewModel as the underlying [P2pFileTransfer]'s
 * `state` / `bytesTransferred` flows emit. Holds the [P2pFileTransfer]
 * reference so the UI can call cancel on it.
 */
data class FileTransferRow(
    val sessionId: String,
    val id: String,
    val direction: FileTransferDirection,
    val name: String,
    val sizeBytes: Long,
    val peerName: String,
    val state: FileTransferState,
    val bytesTransferred: Long,
    /** Absolute path on disk for incoming transfers; null for outgoing. */
    val destinationPath: String?,
    /** Test-harness verification digest, populated after durable receive commit. */
    val sha256: String?,
    val transfer: P2pFileTransfer
) {
    val key: SessionTransferKey = SessionTransferKey(sessionId, id)
}

/** User-consent queue entry; holding the offer does not allocate a destination file. */
data class IncomingFileOffer(
    val sessionId: String,
    val id: String,
    val name: String,
    val sizeBytes: Long,
    val peerName: String,
    val offer: P2pFileOffer
) {
    val key: SessionTransferKey = SessionTransferKey(sessionId, id)
}

/**
 * Sample-level message envelope rendered in the room timeline.
 *
 * AUDIT-2026-06: B-G8-samples-android-08 — `senderPeerId` (write-only) removed;
 * `timestamp` is now rendered by `RoomLine`.
 */
data class RoomMessage(
    val id: Long,
    val senderName: String,
    /** Timeline text only; binary payload bytes are never retained in UI state. */
    val body: String,
    val timestamp: Long,
    val direction: Direction,
    val target: SendTarget = SendTarget.All
) {
    enum class Direction { Incoming, Outgoing, System }

    val displayBody: String get() = body
}

/** Converts an SDK message to bounded timeline text without retaining payload bytes. */
private fun P2pMessage.displayForTimeline(payloadSize: Long): String = when (this) {
    is P2pMessage.Text -> value
    is P2pMessage.Binary -> "<binary ${payloadSize}B>"
}

/** Targeting choice for an outgoing room send. */
sealed class SendTarget {
    data object All : SendTarget()
    data class Specific(val peerIds: Set<String>) : SendTarget()
}

/** User-facing reconnect policy choice on the Setup screen. */
sealed class ReconnectChoice {
    data object Disabled : ReconnectChoice()
    data class Enabled(val maxAttempts: Int, val retryDelayMillis: Long) : ReconnectChoice()
}

/**
 * Logger that mirrors output to logcat AND to the ViewModel's [P2pKitViewModel.logTail]
 * for in-app diagnostics.
 */
internal class TailLogger(
    recordLog: (String, String) -> Unit,
    logcat: (String, String) -> Unit = ::writeConsoleLine
) : P2pLogger by SampleConsoleLogger({ level, line ->
    logcat(level, line)
    recordLog(level, line)
})

private fun writeConsoleLine(level: String, line: String) {
    when (level) {
        "D" -> Log.d("p2pkit", line)
        "I" -> Log.i("p2pkit", line)
        "W" -> Log.w("p2pkit", line)
        "E" -> Log.e("p2pkit", line)
    }
}
