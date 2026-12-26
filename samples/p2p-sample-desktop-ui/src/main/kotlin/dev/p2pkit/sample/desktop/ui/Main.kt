package dev.p2pkit.sample.desktop.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import dev.p2pkit.core.AppId
import dev.p2pkit.sample.rpc.RpcApplicationSession
import dev.p2pkit.sample.rpc.desktop.DesktopRpcTerminalExit
import dev.p2pkit.sample.rpc.desktop.DesktopRpcCloseResult
import dev.p2pkit.sample.rpc.desktop.RpcDesktopPanel
import javax.swing.SwingUtilities
import dev.p2pkit.transport.lan.JvmLanDiag
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.ExplicitSecurityRisk
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.sample.diagnostics.SampleConsole
import dev.p2pkit.sample.diagnostics.LocalPairingInfo
import dev.p2pkit.sample.diagnostics.consoleId
import dev.p2pkit.sample.diagnostics.SampleConsoleLogger
import dev.p2pkit.sample.diagnostics.readSampleFileDiagnostic
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.P2pState
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.Platform
import dev.p2pkit.core.ReconnectPolicy
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.dsl.jvmSecureIdentityStore
import dev.p2pkit.core.provisioning.ManualConnectionInfo
import dev.p2pkit.core.transfer.FileTransferDestination
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import dev.p2pkit.core.transfer.sendFile
import dev.p2pkit.sample.diagnostics.DiagnosticDirection
import dev.p2pkit.sample.diagnostics.DiagnosticEventNames
import dev.p2pkit.sample.diagnostics.DiagnosticOutcome
import dev.p2pkit.sample.diagnostics.DiagnosticRecord
import dev.p2pkit.sample.diagnostics.DiagnosticSeverity
import dev.p2pkit.sample.diagnostics.SessionTransferKey
import dev.p2pkit.sample.diagnostics.SessionTransferList
import dev.p2pkit.sample.diagnostics.cleanupStaleTransferPartsOnce
import dev.p2pkit.sample.diagnostics.reservedFileDestination
import dev.p2pkit.provisioning.desktop.jvm
import dev.p2pkit.transport.lan.lan
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.awt.FileDialog
import java.awt.Frame
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.runBlocking

// =====================================================================
// Entry point
// =====================================================================

fun main(arguments: Array<String>) {
    var installedUiControl: WindowsInstalledUiControl? = null
    try {
        when (val action = desktopEntryAction(arguments)) {
            DesktopEntryAction.NativeReadback -> {
                println(dev.p2pkit.sample.rpc.desktop.RpcDesktopNativeReadback.run())
                return
            }
            DesktopEntryAction.WindowsRuntimeReadback -> {
                println(dev.p2pkit.sample.rpc.desktop.RpcDesktopWindowsRuntimeReadback.run())
                return
            }
            DesktopEntryAction.WindowsLoaderReadback -> {
                println(dev.p2pkit.sample.rpc.desktop.RpcDesktopWindowsRuntimeReadback.runPreviewAdapter())
                return
            }
            DesktopEntryAction.WindowsInstalledAdmission -> {
                try {
                    println(dev.p2pkit.sample.rpc.desktop.RpcDesktopWindowsRuntimeReadback.runInstalledAdmission())
                } catch (_: Throwable) {
                    // A sealed native attempt retains its original owners until process exit. This
                    // bounded failure is not a before-effects/refused-provider classification.
                    System.err.println("WINDOWS_INSTALLED_ADMISSION_REFUSED_OR_FAILED_NOT_QUALIFIED")
                    kotlin.system.exitProcess(1)
                }
                return
            }
            DesktopEntryAction.WindowsProfileCreate, DesktopEntryAction.WindowsProfileReopen -> {
                try {
                    val control = dev.p2pkit.sample.rpc.desktop.RpcDesktopWindowsProfileControl
                    println(if (action == DesktopEntryAction.WindowsProfileCreate) control.create() else control.reopen())
                } catch (_: Throwable) {
                    System.err.println("WINDOWS_INSTALLED_PROFILE_REFUSED_OR_FAILED_NOT_QUALIFIED")
                    kotlin.system.exitProcess(1)
                }
                return
            }
            DesktopEntryAction.WindowsPasswordRefusal -> {
                try {
                    println(dev.p2pkit.sample.rpc.desktop.RpcDesktopWindowsPasswordControl.run())
                } catch (_: Throwable) {
                    System.err.println("WINDOWS_INSTALLED_PASSWORD_REFUSED_OR_FAILED_NOT_QUALIFIED")
                    kotlin.system.exitProcess(1)
                }
                return
            }
            DesktopEntryAction.WindowsUiHostCycle -> installedUiControl = WindowsInstalledUiControl.prepare()
            DesktopEntryAction.UserInterface -> Unit
        }
    } catch (_: Exception) {
        System.err.println("Desktop command failed; native admission/cleanup is not qualified.")
        kotlin.system.exitProcess(1)
    } catch (_: LinkageError) {
        System.err.println("Desktop native diagnostic ABI is unavailable; not qualified.")
        kotlin.system.exitProcess(1)
    }
    // Keep the library's default-off LAN trace. Operators can explicitly opt
    // in with -Ddev.p2pkit.lan.trace=true; see docs/guides/samples.md.
    application {
        var closeRequested by remember { mutableStateOf(false) }
        var terminalRequested by remember { mutableStateOf(false) }
        val binding = remember { AtomicReference<DesktopTerminalBinding?>() }
        val windowsTerminal = remember { usesWindowsTerminalExit(System.getProperty("os.name")) }
        val terminal = remember {
            DesktopRpcTerminalExit(
                conceal = {
                    installedUiControl?.concealForApplicationExit()
                    terminalRequested = true
                    binding.get()?.conceal?.invoke()
                },
                retireAllOwners = {
                    val retired = runCatching {
                        checkNotNull(binding.get()) { "Application owners were not admitted" }.retire()
                    }
                    try { installedUiControl?.awaitRetirement() } catch (failure: Throwable) {
                        retired.exceptionOrNull()?.let { original ->
                            if (original !== failure) original.addSuppressed(failure)
                            throw original
                        }
                        throw failure
                    }
                    retired.getOrThrow()
                },
            )
        }
        Window(
            onCloseRequest = {
                if (windowsTerminal) terminal.requestApplicationExit() else closeRequested = true
            },
            visible = !terminalRequested,
            state = rememberWindowState(width = 980.dp, height = 760.dp),
            title = "P2pKit Test Harness (Desktop)"
        ) {
        DisposableEffect(window) {
            installedUiControl?.start(window)
            onDispose { }
        }
        MaterialTheme {
            Surface(modifier = Modifier.fillMaxSize()) {
                P2pKitSampleApp(window, closeRequested, binding) { closed ->
                    if (closed) exitApplication() else closeRequested = false
                }
            }
        }
        }
    }
}

@Composable
private fun P2pKitSampleApp(
    window: java.awt.Window,
    closeRequested: Boolean,
    terminalRegistration: AtomicReference<DesktopTerminalBinding?>,
    closeCompleted: (Boolean) -> Unit,
) {
    // Keep SDK ownership independent of Setup/Room composition lifetimes.
    // `rememberCoroutineScope()` is cancelled as soon as its composition is
    // disposed, which could cancel the in-flight kit.stop() operation launched
    // by the disposal hook itself.
    val compositionScope = rememberCoroutineScope()
    val appScope = remember {
        CoroutineScope(compositionScope.coroutineContext.minusKey(Job) + SupervisorJob())
    }
    val holder = remember { DesktopP2pState(appScope) }
    var navigationRevision by remember { mutableStateOf(0) }
    val navigation = remember { DesktopSampleNavigation { navigationRevision++ } }
    val rpcApplication = remember { RpcApplicationSession() }
    var rpcPanel by remember { mutableStateOf<RpcDesktopPanel?>(null) }
    var rpcReservation by remember { mutableStateOf<Any?>(null) }
    var rpcConstructionFailed by remember { mutableStateOf(false) }
    var frameCleanup by remember { mutableStateOf<DesktopOnceCleanup?>(null) }
    fun closeRpc(completed: (Boolean) -> Unit) {
        val panel = rpcPanel
        val reservation = rpcReservation
        if (panel == null) { completed(reservation == null); return }
        val close = {
            panel.requestClose { result ->
                val released = result == DesktopRpcCloseResult.Closed && rpcPanel === panel &&
                    reservation != null && holder.releaseRpcSection(reservation)
                if (released) {
                    rpcPanel = null
                    rpcReservation = null
                }
                completed(released)
            }
        }
        if (SwingUtilities.isEventDispatchThread()) close() else SwingUtilities.invokeLater(close)
    }
    fun back(): Boolean = navigation.back(::closeRpc)
    val terminalBinding = remember {
        val rpcRetired = CompletableFuture<Boolean>()
        val cleanup = DesktopTerminalCleanup { action -> SwingUtilities.invokeLater(action) }
        DesktopTerminalBinding(conceal = {
            check(SwingUtilities.isEventDispatchThread())
            navigation.sealForTerminalExit()
            holder.sealForTerminalExit()
            window.isVisible = false
            // Conceal only windows belonging to this application window; no global process/window sweep.
            fun concealChildren(parent: java.awt.Window) {
                parent.ownedWindows.forEach { child -> concealChildren(child); child.isVisible = false }
            }
            concealChildren(window)
            val panel = rpcPanel
            val reservation = rpcReservation
            if (panel == null) {
                rpcRetired.complete(reservation == null && !rpcConstructionFailed)
            } else {
                panel.requestTerminalClose { result ->
                    val closed = result == DesktopRpcCloseResult.Closed
                    val released = when {
                        !closed -> false
                        rpcPanel === panel && rpcReservation === reservation && reservation != null -> {
                            holder.releaseRpcSection(reservation).also { success ->
                                if (success) { rpcPanel = null; rpcReservation = null }
                            }
                        }
                        // An ordinary Back close may have already released these exact entry owners.
                        rpcPanel == null && rpcReservation == null -> true
                        else -> false
                    }
                    rpcRetired.complete(released)
                }
            }
        }, retire = {
            cleanup.retire(listOf(
                { done -> rpcRetired.whenComplete { clean, failure -> done(failure == null && clean == true) } },
                { done ->
                    val retirement = appScope.launch { done(holder.shutdownAndAwait()) }
                    retirement.invokeOnCompletion { failure -> if (failure != null) done(false) }
                },
                { done -> frameCleanup?.close(); done(true) },
                { done -> holder.retireDiagnostics(); done(true) },
                { done -> appScope.cancel(); done(true) },
            ), drainWorkers = {
                // Includes cancelled runScope/startup/collectors; joining stopJob alone is insufficient.
                runBlocking { checkNotNull(appScope.coroutineContext[Job]).join() }
            })
        })
    }
    DisposableEffect(terminalBinding) {
        check(terminalRegistration.compareAndSet(null, terminalBinding))
        onDispose { terminalRegistration.compareAndSet(terminalBinding, null) }
    }
    LaunchedEffect(closeRequested) {
        if (closeRequested) navigation.exit(close = { completed ->
            if (navigation.section == DesktopSampleNavigation.Section.Rpc) {
                closeRpc(completed)
            } else {
                appScope.launch { completed(holder.shutdownAndAwait()) }
            }
        }, completed = { closed ->
            if (closed) {
                frameCleanup?.close()
                holder.retireDiagnostics()
                appScope.cancel()
            }
            closeCompleted(closed)
        })
    }
    DisposableEffect(holder) {
        val frameTraceLease = installDesktopFrameTracing(holder.diagnostics::frame)
        val frameOwner = DesktopOnceCleanup { frameTraceLease?.release() }
        frameCleanup = frameOwner
        onDispose {
            frameOwner.close()
            holder.shutdownIfRunning()
            // The stop coroutine above is owned by appScope; cancellation is
            // intentionally deferred to process/window teardown by the host.
        }
    }

    // Reading the revision observes the UI-thread-confined policy without coupling its tests to Compose.
    @Suppress("UNUSED_VARIABLE") val observedNavigationRevision = navigationRevision
    Column(Modifier.fillMaxSize().onPreviewKeyEvent { event ->
        event.type == KeyEventType.KeyDown && event.key == Key.Escape && back()
    }) {
        if (navigation.cleanupFailed && navigation.section != DesktopSampleNavigation.Section.Rpc) {
            Text("Cleanup is still pending. Review the error and retry Stop before closing.",
                modifier = Modifier.padding(12.dp))
        }
        when (navigation.section) {
            DesktopSampleNavigation.Section.Diagnostics -> DesktopDiagnosticsScreen(
                diagnostics = holder.diagnostics,
                activeConnections = {
                    holder.connectedSessions.map { session ->
                        DesktopDiagnosticConnectionSnapshot(
                            sessionId = session.id,
                            peerId = session.peer.id.value,
                            state = session.state.value.toString()
                        )
                    }
                },
                revision = holder.diagnosticRevision,
                onBack = { back() },
            )
            DesktopSampleNavigation.Section.Rpc -> {
                if (rpcConstructionFailed) {
                    Text("RPC could not open. Its section reservation is retained because cleanup is unverified. " +
                        "No replacement session or automatic restart was attempted.",
                        modifier = Modifier.padding(12.dp))
                } else {
                    rpcPanel?.let { panel ->
                        DesktopRpcSection(panel, window, navigation.leaving, navigation.cleanupFailed)
                    }
                }
            }
            DesktopSampleNavigation.Section.Samples -> DesktopSampleScreen(
                holder, holder.isRunning,
                onOpenDiagnostics = { navigation.open(DesktopSampleNavigation.Section.Diagnostics) },
                onOpenRpc = {
                    val reservation = holder.reserveRpcSection()
                    if (reservation != null) {
                        if (navigation.open(DesktopSampleNavigation.Section.Rpc)) {
                            check(SwingUtilities.isEventDispatchThread())
                            rpcReservation = reservation
                            rpcConstructionFailed = false
                            try {
                                rpcPanel = RpcDesktopPanel(rpcApplication) { back() }
                            } catch (_: Exception) {
                                // A partial constructor has no safely closeable handle. Keep admission reserved.
                                // Do not print potentially private exception details or mask fatal JVM errors.
                                rpcConstructionFailed = true
                            }
                        } else {
                            holder.releaseRpcSection(reservation) // No RPC entry or resources were created.
                        }
                    }
                },
                navigationEnabled = !navigation.leaving,
                parentFrame = window as? Frame,
            )
        }
    }
}

/** The warning stays outside either screen's scrollable content and cannot be dismissed. */
@Composable
internal fun DesktopSampleScreen(
    state: DesktopP2pState,
    isRunning: Boolean,
    onOpenRpc: () -> Unit = {},
    navigationEnabled: Boolean = true,
    parentFrame: Frame? = null,
    onOpenDiagnostics: () -> Unit,
) {
    val isStarting by state.isStarting.collectAsState()
    val isStopping by state.isStopping.collectAsState()
    val cleanupPending by state.cleanupPending.collectAsState()
    val canOpenRpc = !isRunning && !isStarting && !isStopping && !cleanupPending && state.canOpenRpc
    Column(modifier = Modifier.fillMaxSize()) {
        Surface(
            color = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(Dimens.ItemGap),
                horizontalArrangement = Arrangement.spacedBy(Dimens.ItemGap),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "DEVELOPMENT MODE: any authenticated same-AppId peer can connect, " +
                        "even with Auto-mesh off. " +
                        "AppId is not a secret. Identity resets when the kit is recreated. " +
                        "Production apps must verify and pin peer fingerprints.",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f)
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(Dimens.ItemGap),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Button(onClick = onOpenDiagnostics, enabled = navigationEnabled) { Text("Diagnostics") }
                    Button(onClick = onOpenRpc, enabled = navigationEnabled && canOpenRpc) { Text("RPC") }
                }
            }
        }
        if (isRunning || !canOpenRpc) {
            Text(
                text = "Stop the room session before opening RPC.",
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier.padding(horizontal = Dimens.ScreenPadding, vertical = Dimens.LineGap)
            )
        }
        Box(modifier = Modifier.fillMaxWidth().weight(1f)) {
            if (isRunning) RoomScreen(state, parentFrame) else SetupScreen(state)
        }
    }
}

// =====================================================================
// State holder — desktop equivalent of P2pKitViewModel
// =====================================================================

/**
 * Owns the [P2pKit] instance and all room state for the desktop sample.
 *
 * Mirrors `P2pKitViewModel` in the Android sample but as a plain class
 * since desktop has no ViewModelStore. Teardown uses a dedicated [appScope]
 * that is not cancelled by a Setup/Room composition transition.
 *
 * No fixed cap on connected peers: broadcast sends to every entry in the
 * live [connectedSessions] snapshot; targeted sends use any subset of
 * peer ids in [targetedPeerIds].
 */
internal class DesktopP2pState(
    private val appScope: CoroutineScope,
    diagnosticHome: File = File(System.getProperty("user.home") ?: ".")
) {

    // --- identity / config -------------------------------------------------

    var deviceName: String by mutableStateOf("Desktop-${(1000..9999).random()}")
    var appIdInput: String by mutableStateOf(DEFAULT_APP_ID)
    var reconnectChoice: ReconnectChoice by mutableStateOf(ReconnectChoice.Disabled)

    private val _localPeerId = MutableStateFlow<String?>(null)
    val localPeerId: StateFlow<String?> = _localPeerId.asStateFlow()

    private val _localPairingInfo = MutableStateFlow<LocalPairingInfo?>(null)
    val localPairingInfo: StateFlow<LocalPairingInfo?> = _localPairingInfo.asStateFlow()

    // --- lifecycle flags ---------------------------------------------------

    var isRunning: Boolean by mutableStateOf(false)
        private set

    private val _kitState = MutableStateFlow<P2pState>(P2pState.Idle)
    val kitState: StateFlow<P2pState> = _kitState.asStateFlow()

    private val _advertising = MutableStateFlow(false)
    val advertising: StateFlow<Boolean> = _advertising.asStateFlow()

    private val _discovering = MutableStateFlow(false)
    val discovering: StateFlow<Boolean> = _discovering.asStateFlow()

    /**
     * Auto-mesh: when ON, auto-connects to every discovered peer using
     * a lexicographic tie-break (only initiate if our [localPeerId] is
     * less than the peer's) to avoid simultaneous sample-initiated connections.
     * Default OFF: enabling this initiates unpinned connections to unverified
     * same-AppId peers. This only controls outgoing initiation; the development
     * authorization policy still admits incoming same-AppId peers when OFF.
     */
    private val _autoMesh = MutableStateFlow(false)
    val autoMesh: StateFlow<Boolean> = _autoMesh.asStateFlow()

    private val _manualConnectionInfo = MutableStateFlow<ManualConnectionInfo?>(null)
    val manualConnectionInfo: StateFlow<ManualConnectionInfo?> = _manualConnectionInfo.asStateFlow()

    /** True for the brief duration of [start] (setting up flow collectors). */
    private val _isStarting = MutableStateFlow(false)
    val isStarting: StateFlow<Boolean> = _isStarting.asStateFlow()

    /** True from [stop] until the in-flight kit.stop() coroutine returns. */
    private val _isStopping = MutableStateFlow(false)
    val isStopping: StateFlow<Boolean> = _isStopping.asStateFlow()

    /** A failed start/stop still owns a kit that must be stopped before restart. */
    private val _cleanupPending = MutableStateFlow(false)
    val cleanupPending: StateFlow<Boolean> = _cleanupPending.asStateFlow()

    /** User-visible lifecycle failure; never silently discard kit ownership. */
    private val _lifecycleError = MutableStateFlow<String?>(null)
    val lifecycleError: StateFlow<String?> = _lifecycleError.asStateFlow()

    /** True while a [connectManual] call is in-flight. */
    private val _isManualDialing = MutableStateFlow(false)
    val isManualDialing: StateFlow<Boolean> = _isManualDialing.asStateFlow()

    /**
     * Peers whose [connect] coroutine is in-flight. Used to disable their
     * Connect button and show "Connecting…" while waiting on the SDK.
     */
    val pendingConnectPeerIds: SnapshotStateList<String> = mutableStateListOf()

    // --- room state --------------------------------------------------------

    private val _peers = MutableStateFlow<List<Peer>>(emptyList())
    val peers: StateFlow<List<Peer>> = _peers.asStateFlow()

    val connectedSessions: SnapshotStateList<P2pSession> = mutableStateListOf()
    private val authenticatedPeers = mutableStateMapOf<String, Peer>()
    fun authenticatedPeer(peerId: String): Peer? = authenticatedPeers[peerId]
    val roomMessages: SnapshotStateList<RoomMessage> = mutableStateListOf()
    val targetedPeerIds: SnapshotStateList<String> = mutableStateListOf()
    val logTail: SnapshotStateList<String> = mutableStateListOf()
    val fileTransfers: SnapshotStateList<FileTransferRow> = mutableStateListOf()
    /** Incoming offers stay pending until explicit user consent. */
    val pendingFileOffers: SnapshotStateList<IncomingFileOffer> = mutableStateListOf()
    private val _inFlightOfferDecisions = MutableStateFlow<Set<SessionTransferKey>>(emptySet())
    val inFlightOfferDecisions: StateFlow<Set<SessionTransferKey>> = _inFlightOfferDecisions.asStateFlow()
    private val transferRows = SessionTransferList(fileTransfers) { it.key }
    private val transferOffers = SessionTransferList(pendingFileOffers) { it.key }
    var diagnosticRevision: Long by mutableStateOf(0L)
        private set
    val diagnostics = DesktopDiagnosticHarness(diagnosticHome) { diagnosticRevision++ }
    private val diagnosticsCleanup = DesktopOnceCleanup { diagnostics.shutdown() }
    internal fun retireDiagnostics() = diagnosticsCleanup.close()
    internal fun sealForTerminalExit() {
        sectionAdmission.sealForTerminalExit()
        // Do not invoke cancellation handlers before concealing the window. stop() owns cancellation;
        // terminal retirement joins startup and the complete appScope child tree.
    }

    // --- internals ---------------------------------------------------------

    private val sectionAdmission = DesktopSampleRunAdmission()
    internal val canOpenRpc: Boolean
        get() = sectionAdmission.ordinaryAllowed && !isRunning && !_isStarting.value &&
            !_isStopping.value && !_cleanupPending.value && kit == null

    internal fun reserveRpcSection(): Any? = sectionAdmission.reserveRpc(canOpenRpc)
    internal fun releaseRpcSection(owner: Any): Boolean = sectionAdmission.releaseRpc(owner)

    private var stopJob: Job? = null
    private var startupJob: Job? = null
    private var kit: P2pKit? = null
    private var runScope: CoroutineScope? = null
    private val advertisingToggleMutex = Mutex()
    private val discoveryToggleMutex = Mutex()

    // AUDIT-2026-06 (A-G9-samples-desktop-ios-21): track ALL per-session collector
    // jobs (incoming messages, state, pendingFileOffers) so every one of them is
    // cancelled when the session leaves kit.sessions — previously only the
    // incoming-message job was tracked and the rest leaked until kit stop.
    private val sessionJobs: MutableMap<String, List<Job>> = mutableMapOf()

    private var nextMessageId: Long = 1L

    // AUDIT-2026-06 (A-G9-samples-desktop-ios-26): P2pLogger callbacks arrive on
    // arbitrary SDK threads (JmDNS listeners, socket coroutines). Funnel them
    // through a channel consumed on the UI scope so logTail is only ever mutated
    // — including the trim — on the UI dispatcher.
    private val logLines = Channel<String>(capacity = 256, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    init {
        appScope.launch {
            for (line in logLines) {
                if (logTail.size >= LOG_TAIL_CAPACITY) logTail.removeAt(0)
                logTail.add(line)
            }
        }
        appScope.launch {
            JvmLanDiag.events.collect { diagnostics.transport(it) }
        }
    }

    // --- intents -----------------------------------------------------------

    fun togglePeerTarget(peerId: String) {
        if (targetedPeerIds.contains(peerId)) targetedPeerIds.remove(peerId)
        else targetedPeerIds.add(peerId)
    }

    fun clearPeerTargets() {
        targetedPeerIds.clear()
    }

    fun toggleAutoMesh() {
        _autoMesh.value = !_autoMesh.value
        System.err.println("[p2pkit] auto-mesh = ${_autoMesh.value}")
    }

    @OptIn(ExplicitSecurityRisk::class)
    fun start() {
        if (!sectionAdmission.ordinaryAllowed) return
        if (isRunning || _isStarting.value || _isStopping.value) return  // idempotent + re-entry safe
        if (kit != null) {
            _lifecycleError.value = "cleanup is still pending; retrying kit stop before a new start"
            stop()
            return
        }
        val trimmedName = deviceName.trim()
        if (trimmedName.isEmpty()) {
            System.err.println("[p2pkit WARN] start aborted: deviceName is blank")
            return
        }
        deviceName = trimmedName
        _isStarting.value = true
        _lifecycleError.value = null
        val choice = reconnectChoice
        val effectiveAppId = appIdInput.trim().ifEmpty { DEFAULT_APP_ID }
        appIdInput = effectiveAppId
        val newKit = try {
            P2pKit.create {
                appId = AppId(effectiveAppId)
                this.deviceName = this@DesktopP2pState.deviceName
                // Test-only convenience: every new kit gets a new identity, and any
                // authenticated same-AppId peer is admitted (AppId is not a secret).
                // Production hosts need durable OS-backed storage and PinnedOnly
                // with independently verified fingerprints, not this opt-in policy.
                jvmSecureIdentityStore(DevelopmentOnlyInMemorySecureIdentityStore())
                security {
                    mode = SecurityMode.AuthenticatedV2(
                        PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
                    )
                }
                transports { lan() }
                networkProvisioning { jvm() }
                lifecycle {
                    reconnectPolicy = when (choice) {
                        ReconnectChoice.Disabled -> ReconnectPolicy.Disabled
                        is ReconnectChoice.Enabled -> ReconnectPolicy.Enabled(
                            maxAttempts = choice.maxAttempts,
                            retryDelayMillis = choice.retryDelayMillis
                        )
                    }
                }
                logger = diagnostics.logger(TailLogger(this@DesktopP2pState))
            }
        } catch (t: Throwable) {
            _isStarting.value = false
            _lifecycleError.value = "start failed: ${t.message ?: t::class.simpleName}"
            System.err.println("[p2pkit ERROR] lifecycle failed: ${SampleConsole.failure(t)}")
            return
        }
        kit = newKit
        _cleanupPending.value = false
        _localPeerId.value = newKit.localPeerId.value
        _localPairingInfo.value = LocalPairingInfo.from(newKit)
        diagnostics.localPeerId = newKit.localPeerId.value
        val startedLine =
            "[p2pkit] kit started: peerId=${SampleConsole.identifier(newKit.localPeerId.value)} " +
                "reconnect=${choice.describe()}"
        System.err.println(startedLine.sanitizedForTerminal())

        val supervisor = SupervisorJob(appScope.coroutineContext[Job])
        val scope = CoroutineScope(appScope.coroutineContext + supervisor)
        runScope = scope

        scope.launch { newKit.state.collect { _kitState.value = it } }
        scope.launch { newKit.peers.collect { _peers.value = it } }
        scope.launch { newKit.sessions.collect { reconcileSessions(it, scope) } }
        scope.launch {
            pollManualConnectionInfo(newKit.networkProvisioning::getManualConnectionInfo)
        }
        startupJob = scope.launch {
            // Treat advertise/discover as one startup transaction. Cancellation
            // belongs to teardown and must not be reported as a start failure.
            try {
                newKit.startAdvertising()
                _advertising.value = true
                newKit.startDiscovery()
                _discovering.value = true
                isRunning = true
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (t: Throwable) {
                _advertising.value = false
                _discovering.value = false
                _lifecycleError.value = "start failed: ${t.message ?: t::class.simpleName}"
                appendSystemMessage(_lifecycleError.value!!)
                runCatchingCancellable { newKit.stop() }
                    .onSuccess {
                        if (kit === newKit) {
                            kit = null
                            _localPairingInfo.value = null
                        }
                        _cleanupPending.value = false
                        diagnostics.localPeerId = null
                    }
                    .onFailure { cleanupError ->
                        _cleanupPending.value = true
                        _lifecycleError.value =
                            "startup cleanup failed; retry cleanup: " +
                                (cleanupError.message ?: cleanupError::class.simpleName)
                        appendSystemMessage(_lifecycleError.value!!)
                    }
                isRunning = false
                runScope = null
                this@DesktopP2pState._kitState.value = P2pState.Stopped
                cancel()
            } finally {
                _isStarting.value = false
            }
        }

        // Auto-mesh: route through [connect] (which holds the pendingConnect
        // guard) instead of calling `kit.connect` directly, so a manual
        // Connect tap during the in-flight window doesn't race onto a
        // second `kit.connect` invocation. See the Android sample's
        // equivalent block for the full rationale.
        // AUDIT-2026-06 (A-G9-samples-desktop-ios-25): kit.sessions is part of the
        // combine trigger so the mesh pass re-fires when a session drops while the
        // peer list stays stable (heartbeats do not churn the peers StateFlow).
        // Without it, a lost session with reconnect Disabled never self-heals
        // until a peer Lost/Found cycle or a manual Connect tap.
        scope.launch {
            combine(_autoMesh, newKit.peers, newKit.sessions) { enabled, peers, sessions ->
                Triple(enabled, peers, sessions)
            }.collect { (enabled, peers, sessions) ->
                if (!enabled || !isRunning) return@collect
                val myId = newKit.localPeerId.value
                val sessionPeerIds = sessions.map { it.peer.id.value }.toSet()
                for (peer in peers) {
                    if (peer.id.value in sessionPeerIds) continue
                    if (pendingConnectPeerIds.contains(peer.id.value)) continue
                    if (myId < peer.id.value) {
                        System.err.println("[p2pkit] auto-mesh: initiating connect to ${peer.consoleId}")
                        connect(peer)
                    }
                }
            }
        }

        // The startup coroutine owns the Running transition so a partial
        // advertise/discover startup never presents a usable room.
    }

    fun connect(peer: Peer) {
        val currentKit = kit ?: return
        val scope = runScope ?: return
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
        pendingConnectPeerIds.add(peerId)
        scope.launch {
            try {
                // AUDIT-2026-06 (A-G9-samples-desktop-ios-29): rethrows cancellation.
                runCatchingCancellable { currentKit.connect(peer) }.onFailure {
                    System.err.println(
                        "[p2pkit WARN] connect to ${peer.consoleId} failed: ${SampleConsole.failure(it)}"
                    )
                    appendSystemMessage("failed to connect to ${peer.name}: ${it.message ?: it::class.simpleName}")
                }
            } finally {
                pendingConnectPeerIds.remove(peerId)
            }
        }
    }

    /**
     * Manual-IP fallback: parses "host:port fingerprint" and dials it via the
     * provisioning module's [createManualPeer]. Used when mDNS is blocked.
     */
    @OptIn(ExperimentalP2pApi::class)
    fun connectManual(input: String) {
        val currentKit = kit ?: run {
            appendSystemMessage("manual: kit not started")
            return
        }
        val scope = runScope ?: return
        if (_isManualDialing.value) {
            appendSystemMessage("manual: dial already in progress")
            return
        }
        val manualParts = input.trim().split(MANUAL_WHITESPACE_REGEX, limit = 2)
        val endpoint = manualParts.getOrNull(0).orEmpty()
        val fingerprint = manualParts.getOrNull(1)?.let(PeerFingerprint::parseOrNull)
        if (fingerprint == null) {
            appendSystemMessage("manual: expected host:port followed by a full p2f1 fingerprint")
            return
        }
        val parsed = parseManualEndpoint(endpoint)
        if (parsed is ManualEndpointResult.Invalid) {
            appendSystemMessage("manual: ${parsed.reason}")
            return
        }
        parsed as ManualEndpointResult.Valid
        val (host, port) = parsed.endpoint
        _isManualDialing.value = true
        scope.launch {
            try {
                val synthetic = runCatchingCancellable {
                    currentKit.networkProvisioning.createManualPeer(host, port, fingerprint)
                }.getOrElse {
                    System.err.println(
                        "[p2pkit WARN] manual createManualPeer failed: ${SampleConsole.failure(it)}"
                    )
                    appendSystemMessage("manual: createManualPeer failed: ${it.message ?: it::class.simpleName}")
                    return@launch
                }
                runCatchingCancellable { currentKit.connect(synthetic) }.onFailure {
                    System.err.println(
                        "[p2pkit WARN] manual connect failed: ${SampleConsole.failure(it)}"
                    )
                    appendSystemMessage("manual: connect to $host:$port failed: ${it.message ?: it::class.simpleName}")
                }
            } finally {
                _isManualDialing.value = false
            }
        }
    }

    fun closeSession(peerId: String) {
        val scope = runScope ?: return
        val target = connectedSessions.firstOrNull { it.peer.id.value == peerId }
        if (target == null) {
            appendSystemMessage("close failed: peer not in session list")
            return
        }
        scope.launch {
            runCatchingCancellable { target.close() }.onFailure {
                System.err.println(
                    "[p2pkit WARN] close session to ${target.peer.consoleId} failed: ${SampleConsole.failure(it)}"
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
        // Reconnecting / Closing / Closed all silently drop at the SDK
        // level. Filter here so the UI accurately reports who got the send.
        val recipients = when (target) {
            SendTarget.All -> sessionsSnapshot.filter { it.state.value == ConnectionState.Connected }
            is SendTarget.Specific -> sessionsSnapshot.filter {
                it.peer.id.value in target.peerIds && it.state.value == ConnectionState.Connected
            }
        }
        if (recipients.isEmpty()) {
            val why = if (sessionsSnapshot.isEmpty()) "no sessions"
            else "no peers are Connected (have ${sessionsSnapshot.size} session(s) in non-Connected states)"
            appendSystemMessage("nothing sent — $why")
            return
        }
        val skipped = sessionsSnapshot - recipients.toSet()
        for (s in skipped) {
            val inTarget = target is SendTarget.Specific && s.peer.id.value in target.peerIds
            val isTargeted = target is SendTarget.All || inTarget
            if (isTargeted) {
                appendSystemMessage("skipped ${s.peer.name} (state=${s.state.value})")
            }
        }

        val body = P2pMessage.Text(trimmed)
        appendRoomMessage(
            RoomMessage(
                id = nextMessageId++,
                senderPeerId = null,
                senderName = "(me)",
                body = trimmed,
                timestamp = System.currentTimeMillis(),
                direction = RoomMessage.Direction.Outgoing,
                target = target
            )
        )
        System.err.println(SampleConsole.sendingText(recipients.size, trimmed.toByteArray().size.toLong()))

        for (session in recipients) {
            val connectionId = diagnostics.connectionIdFor(session.peer.id.value)
            val payloadSize = trimmed.toByteArray().size.toLong()
            diagnostics.recorder.record(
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
                runCatchingCancellable { session.send(body) }
                    .onSuccess {
                        diagnostics.recorder.record(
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
                        diagnostics.recorder.record(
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
                        System.err.println(
                            "[p2pkit WARN] send to ${session.peer.consoleId} failed: ${SampleConsole.failure(it)}"
                        )
                        appendSystemMessage("send to ${session.peer.name} failed: ${it.message ?: it::class.simpleName}")
                    }
            }
        }
    }

    fun toggleAdvertising() {
        val currentKit = kit ?: return
        val scope = runScope ?: return
        scope.launch {
            advertisingToggleMutex.withLock {
                if (_advertising.value) {
                    runCatchingCancellable { currentKit.stopAdvertising() }
                        .onSuccess { _advertising.value = false }
                        .onFailure {
                            System.err.println(
                                "[p2pkit WARN] stopAdvertising failed: ${SampleConsole.failure(it)}"
                            )
                        }
                } else {
                    runCatchingCancellable { currentKit.startAdvertising() }
                        .onSuccess { _advertising.value = true }
                        .onFailure {
                            System.err.println(
                                "[p2pkit WARN] startAdvertising failed: ${SampleConsole.failure(it)}"
                            )
                        }
                }
            }
        }
    }

    fun toggleDiscovery() {
        val currentKit = kit ?: return
        val scope = runScope ?: return
        scope.launch {
            discoveryToggleMutex.withLock {
                if (_discovering.value) {
                    runCatchingCancellable { currentKit.stopDiscovery() }
                        .onSuccess { _discovering.value = false }
                        .onFailure {
                            System.err.println(
                                "[p2pkit WARN] stopDiscovery failed: ${SampleConsole.failure(it)}"
                            )
                        }
                } else {
                    runCatchingCancellable { currentKit.startDiscovery() }
                        .onSuccess { _discovering.value = true }
                        .onFailure {
                            System.err.println(
                                "[p2pkit WARN] startDiscovery failed: ${SampleConsole.failure(it)}"
                            )
                        }
                }
            }
        }
    }

    /** Refresh for the lifetime of the run scope, including listener port changes. */
    internal suspend fun pollManualConnectionInfo(
        getInfo: suspend () -> ManualConnectionInfo?,
        awaitNextPoll: suspend (Long) -> Unit = { delay(it) }
    ) {
        var failureReported = false
        while (currentCoroutineContext().isActive) {
            _manualConnectionInfo.value = runCatchingCancellable { getInfo() }
                .onSuccess { failureReported = false }
                .onFailure { error ->
                    if (!failureReported) {
                        appendSystemMessage("Manual connection info unavailable: ${SampleConsole.failure(error)}")
                        failureReported = true
                    }
                }.getOrNull()
            awaitNextPoll(MANUAL_CONNECTION_REFRESH_MILLIS)
        }
    }

    fun stop() {
        val toStop = kit ?: return
        if (_isStopping.value) return
        diagnostics.recorder.record(
            DiagnosticRecord(
                category = "application",
                eventName = DiagnosticEventNames.APPLICATION_SHUTDOWN,
                currentState = "stopping"
            )
        )
        _isStopping.value = true
        _cleanupPending.value = true
        isRunning = false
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
        authenticatedPeers.clear()
        fileTransfers.clear()
        val offersToReject = pendingFileOffers.toList()
        pendingFileOffers.clear()
        _inFlightOfferDecisions.value = emptySet()
        _localPeerId.value = null
        _localPairingInfo.value = null
        _manualConnectionInfo.value = null
        _isManualDialing.value = false
        // appScope (not runScope) so the stop coroutine survives our
        // runScope.cancel() above.
        stopJob = appScope.launch {
            try {
                offersToReject.forEach { pending ->
                    runCatchingCancellable { pending.offer.reject("sample stopped before consent") }
                }
                val stopped = runCatchingCancellable { toStop.stop() }
                stopped.onFailure {
                    // Keep ownership so a failed stop can be retried; report it
                    // visibly without claiming Running after all collectors
                    // and feature state were already torn down.
                    _cleanupPending.value = true
                    _lifecycleError.value = "stop failed: ${it.message ?: it::class.simpleName}"
                    appendSystemMessage(_lifecycleError.value!!)
                    System.err.println("[p2pkit ERROR] stop failed: ${SampleConsole.failure(it)}")
                }.onSuccess {
                    if (kit === toStop) kit = null
                    _cleanupPending.value = false
                    diagnostics.localPeerId = null
                    _lifecycleError.value = null
                }
            } finally {
                _isStopping.value = false
            }
        }
    }

    // --- file transfer (v0.2.2) -------------------------------------------

    fun sendFile(peerId: String, file: File) {
        val scope = runScope ?: return
        val session = connectedSessions.firstOrNull { it.peer.id.value == peerId }
        if (session == null) {
            appendSystemMessage("send file '${file.name}' failed: peer not in session list")
            return
        }
        if (session.state.value != ConnectionState.Connected) {
            appendSystemMessage(
                "send file to ${session.peer.name} failed: session not Connected (state=${session.state.value})"
            )
            return
        }
        if (!file.exists() || !file.isFile) {
            appendSystemMessage("send file failed: '${file.absolutePath}' is missing or not a regular file")
            return
        }
        if (!file.canRead()) {
            appendSystemMessage("send file failed: '${file.absolutePath}' is not readable (check permissions)")
            return
        }
        if (file.length() == 0L) {
            appendSystemMessage("send file failed: '${file.name}' is empty (0 bytes)")
            return
        }
        scope.launch { sendSelectedFile(session, file, scope) }
    }

    /** File-picker prechecks cannot guarantee a later diagnostic read succeeds. */
    internal suspend fun sendSelectedFile(session: P2pSession, file: File, scope: CoroutineScope) {
        val sourceDigest = readSampleFileDiagnostic { testFileSha256(file) }.getOrElse {
            System.err.println("[p2pkit WARN] sendFile preparation failed: ${SampleConsole.failure(it)}")
            appendSystemMessage("send file '${file.name}' failed: ${it.message ?: it::class.simpleName}")
            return
        }
        diagnostics.recorder.record(
            DiagnosticRecord(
                peerId = session.peer.id.value,
                connectionId = diagnostics.connectionIdFor(session.peer.id.value),
                category = "file",
                eventName = DiagnosticEventNames.FILE_SELECTED,
                payloadSizeBytes = file.length(),
                details = mapOf("filename" to file.name, "mimeType" to "test-fixture")
            )
        )
        appendSystemMessage("prepared ${file.name} sha256=$sourceDigest")
        val transfer = runCatchingCancellable { session.sendFile(file) }
            .getOrElse {
                System.err.println(
                    "[p2pkit WARN] sendFile failed: ${SampleConsole.failure(it)}"
                )
                appendSystemMessage("send file '${file.name}' failed: ${it.message ?: it::class.simpleName}")
                return
            }
        diagnostics.transfer(
            peerId = session.peer.id.value,
            transferId = transfer.id,
            sessionId = session.id,
            eventName = DiagnosticEventNames.TRANSFER_PREPARED,
            state = transfer.state.value.toString(),
            size = transfer.sizeBytes,
            direction = DiagnosticDirection.SENT
        )
        diagnostics.hash(
            session.peer.id.value,
            transfer.id,
            file.length(),
            sourceDigest,
            receiver = false,
            sessionId = session.id
        )
        registerOutgoingTransfer(transfer, session.id, session.peer.name, scope)
    }

    /**
     * Called by the UI when the native file picker is dismissed without a
     * selection. Surfaces a system-message line so the user knows the
     * "Send file…" path silently terminated.
     */
    fun notifyFilePickerCancelled(peerId: String) {
        val peerName = connectedSessions.firstOrNull { it.peer.id.value == peerId }?.peer?.name
            ?: peerId.take(8)
        appendSystemMessage("file send to $peerName cancelled (no file chosen)")
    }

    fun cancelFileTransfer(key: SessionTransferKey) {
        val row = transferRows[key] ?: return
        val scope = runScope ?: return
        diagnostics.transfer(
            peerId = row.transfer.peer.id.value,
            transferId = row.id,
            sessionId = row.sessionId,
            eventName = DiagnosticEventNames.TRANSFER_CANCELLED,
            state = "Cancelling",
            outcome = DiagnosticOutcome.CANCELLATION
        )
        scope.launch { runCatchingCancellable { row.transfer.cancel("user cancelled") } }
    }

    fun rejectFileOffer(key: SessionTransferKey) {
        if (key in _inFlightOfferDecisions.value) return
        val pending = transferOffers.take(key) ?: return
        _inFlightOfferDecisions.update { it + key }
        appendSystemMessage("rejected file '${pending.name}' from ${pending.peerName}")
        diagnostics.transfer(
            peerId = pending.offer.peer.id.value,
            transferId = pending.id,
            sessionId = pending.sessionId,
            eventName = DiagnosticEventNames.TRANSFER_OFFER_REJECTED,
            state = "Rejected",
            size = pending.sizeBytes,
            direction = DiagnosticDirection.RECEIVED,
            outcome = DiagnosticOutcome.CANCELLATION,
            details = mapOf("reason" to "operator rejected")
        )
        val released = AtomicBoolean(false)
        fun releaseDecision() {
            if (released.compareAndSet(false, true)) {
                _inFlightOfferDecisions.update { it - key }
            }
        }
        appScope.launch {
            try {
                runCatchingCancellable { pending.offer.reject("rejected by user") }
            } finally {
                releaseDecision()
            }
        }.invokeOnCompletion { releaseDecision() }
    }

    fun acceptFileOffer(key: SessionTransferKey) {
        val scope = runScope?.takeIf { it.isActive } ?: return
        if (key in _inFlightOfferDecisions.value) return
        val pending = transferOffers.take(key) ?: return
        _inFlightOfferDecisions.update { it + key }
        diagnostics.transfer(
            peerId = pending.offer.peer.id.value,
            transferId = pending.id,
            sessionId = pending.sessionId,
            eventName = DiagnosticEventNames.TRANSFER_OFFER_ACCEPTED,
            state = "Accepted",
            size = pending.sizeBytes,
            direction = DiagnosticDirection.RECEIVED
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

    // AUDIT-2026-06 (A-G9-samples-desktop-ios-21): returns the collector Job so
    // reconcileSessions can track and cancel it with the session.
    private fun wireIncomingFiles(session: P2pSession, scope: CoroutineScope): Job =
        scope.launch {
            var previousIds: Set<String> = emptySet()
            try {
                session.pendingFileOffers.collect { offers ->
                    val currentIds = offers.mapTo(mutableSetOf()) { it.id }
                    transferOffers.remove(session.id, previousIds - currentIds)
                    for (offer in offers) {
                        val key = SessionTransferKey(session.id, offer.id)
                        if (key in _inFlightOfferDecisions.value || transferRows[key] != null) continue
                        if (pendingFileOffers.none { it.sessionId == session.id && it.id == offer.id }) {
                            pendingFileOffers += IncomingFileOffer(
                                sessionId = session.id,
                                id = offer.id,
                                name = offer.name,
                                sizeBytes = offer.sizeBytes,
                                peerName = session.peer.name,
                                offer = offer
                            )
                            appendSystemMessage(
                                "incoming file '${offer.name}' from ${session.peer.name} — awaiting consent"
                            )
                            diagnostics.transfer(
                                peerId = session.peer.id.value,
                                transferId = offer.id,
                                sessionId = session.id,
                                eventName = DiagnosticEventNames.TRANSFER_OFFER_RECEIVED,
                                state = "Offered",
                                size = offer.sizeBytes,
                                direction = DiagnosticDirection.RECEIVED
                            )
                        }
                    }
                    previousIds = currentIds
                }
            } finally {
                transferOffers.remove(session.id, previousIds)
            }
        }

    private suspend fun acceptIncomingFile(pending: IncomingFileOffer, scope: CoroutineScope) {
        val maxBytes = 50L * 1024 * 1024
        if (pending.sizeBytes !in 0..maxBytes) {
            runCatchingCancellable { pending.offer.reject("receiver quota exceeded") }
            appendSystemMessage("rejected '${pending.name}': exceeds 50 MiB sample quota")
            return
        }
        var claimedFile: File? = null
        var ownedDestination: FileTransferDestination? = null
        suspend fun abortPreparedDestination() {
            withContext(NonCancellable) {
                withContext(Dispatchers.IO) {
                    val destination = ownedDestination
                    if (destination != null) runCatching { destination.abort(null) }
                    else runCatching { claimedFile?.delete() }
                }
            }
        }
        val prepared = try {
            withContext(Dispatchers.IO) {
                val baseDir = File(System.getProperty("user.home") ?: ".", ".p2pkit/incoming")
                val saveDir = File(baseDir, sanitize(pending.peerName)).also { it.mkdirs() }
                try {
                    cleanupStaleTransferPartsOnce(saveDir)
                } catch (error: Throwable) {
                    if (error is CancellationException) throw error
                    throw IncomingPreparationFailure(
                        rejectReason = "cannot clean stale destination parts",
                        uiMessage = error.message ?: "stale-part cleanup failed",
                        cause = error
                    )
                }
                if (saveDir.usableSpace < pending.sizeBytes + 1L * 1024 * 1024) {
                    throw IncomingPreparationFailure(
                        rejectReason = "receiver free space is insufficient",
                        uiMessage = "insufficient free space"
                    )
                }
                val claimed = try {
                    uniqueSaveFile(saveDir, sanitize(pending.name))
                } catch (error: Throwable) {
                    if (error is CancellationException) throw error
                    throw IncomingPreparationFailure(
                        rejectReason = "cannot claim destination",
                        uiMessage = error.message ?: "cannot claim destination",
                        cause = error
                    )
                }
                claimedFile = claimed
                val destination = try {
                    reservedFileDestination(claimed)
                } catch (error: Throwable) {
                    if (error is CancellationException) throw error
                    throw IncomingPreparationFailure(
                        rejectReason = "cannot open destination",
                        uiMessage = error.message ?: "cannot open destination",
                        cause = error
                    )
                }
                ownedDestination = destination
                claimed to destination
            }
        } catch (cancelled: CancellationException) {
            abortPreparedDestination()
            throw cancelled
        } catch (failure: IncomingPreparationFailure) {
            abortPreparedDestination()
            runCatchingCancellable { pending.offer.reject(failure.rejectReason) }
            appendSystemMessage("rejected '${pending.name}': ${failure.uiMessage}")
            return
        } catch (error: Throwable) {
            abortPreparedDestination()
            runCatchingCancellable { pending.offer.reject("cannot open destination") }
            appendSystemMessage("rejected '${pending.name}': ${error.message ?: "cannot open destination"}")
            return
        }
        val (saveFile, destination) = prepared
        recordTemporaryFileEvent(
            peerId = pending.offer.peer.id.value,
            sessionId = pending.sessionId,
            transferId = pending.id,
            eventName = DiagnosticEventNames.TEMP_FILE_CREATED,
            state = "prepared"
        )
        val incoming = try {
            pending.offer.accept(destination)
        } catch (cancelled: CancellationException) {
            val cleanup = withContext(NonCancellable) {
                // Cleanup is best effort and must not replace the caller's
                // original cancellation if a broken callback throws its own
                // CancellationException.
                withContext(Dispatchers.IO) { runCatching { destination.abort(null) } }
            }
            recordTemporaryFileEvent(
                peerId = pending.offer.peer.id.value,
                sessionId = pending.sessionId,
                transferId = pending.id,
                eventName = DiagnosticEventNames.TEMP_FILE_CLEANED,
                state = if (cleanup.isSuccess) "aborted" else "cleanup-failed",
                outcome = if (cleanup.isSuccess) DiagnosticOutcome.SUCCESS else DiagnosticOutcome.FAILURE,
                error = cleanup.exceptionOrNull()
            )
            throw cancelled
        } catch (e: Throwable) {
            val cleanup = withContext(NonCancellable) {
                val result = withContext(Dispatchers.IO) { runCatching { destination.abort(null) } }
                runCatching { pending.offer.reject("accept failed on receiver") }
                result
            }
            recordTemporaryFileEvent(
                peerId = pending.offer.peer.id.value,
                sessionId = pending.sessionId,
                transferId = pending.id,
                eventName = DiagnosticEventNames.TEMP_FILE_CLEANED,
                state = if (cleanup.isSuccess) "aborted" else "cleanup-failed",
                outcome = if (cleanup.isSuccess) DiagnosticOutcome.SUCCESS else DiagnosticOutcome.FAILURE,
                error = cleanup.exceptionOrNull()
            )
            appendSystemMessage("receive '${pending.name}' failed: ${e.message ?: e::class.simpleName}")
            return
        }
        registerIncomingTransfer(incoming, pending.sessionId, pending.peerName, saveFile.absolutePath, scope)
    }

    private fun registerOutgoingTransfer(
        transfer: P2pFileTransfer,
        sessionId: String,
        peerName: String,
        scope: CoroutineScope
    ) {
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
        diagnostics.transfer(
            peerId = transfer.peer.id.value,
            transferId = transfer.id,
            sessionId = sessionId,
            eventName = DiagnosticEventNames.TRANSFER_STARTED,
            state = transfer.state.value.toString(),
            size = transfer.sizeBytes,
            direction = DiagnosticDirection.SENT
        )
        appendSystemMessage("sending file '${transfer.name}' (${transfer.sizeBytes}B) to $peerName")
        watchTransfer(transfer, sessionId, scope)
    }

    internal fun registerIncomingTransfer(
        transfer: P2pFileTransfer,
        sessionId: String,
        peerName: String,
        destinationPath: String,
        scope: CoroutineScope
    ): Job {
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
        diagnostics.transfer(
            peerId = transfer.peer.id.value,
            transferId = transfer.id,
            sessionId = sessionId,
            eventName = DiagnosticEventNames.TRANSFER_STARTED,
            state = transfer.state.value.toString(),
            size = transfer.sizeBytes,
            direction = DiagnosticDirection.RECEIVED
        )
        appendSystemMessage("receiving file '${transfer.name}' from $peerName → $destinationPath")
        // The transactional destination is owned by the SDK and is committed
        // or aborted even if this UI collector is cancelled. Never delete its
        // target here: a failed durability barrier can follow publication.
        return watchTransfer(transfer, sessionId, scope) { completed ->
            if (completed) {
                recordTemporaryFileEvent(
                    peerId = transfer.peer.id.value,
                    sessionId = sessionId,
                    transferId = transfer.id,
                    eventName = DiagnosticEventNames.TEMP_FILE_CLEANED,
                    state = "promoted",
                    outcome = DiagnosticOutcome.SUCCESS
                )
                diagnostics.transfer(
                    peerId = transfer.peer.id.value,
                    transferId = transfer.id,
                    sessionId = sessionId,
                    eventName = DiagnosticEventNames.TRANSFER_DURABLE_COMMITTED,
                    state = "Completed",
                    size = transfer.sizeBytes,
                    direction = DiagnosticDirection.RECEIVED,
                    outcome = DiagnosticOutcome.SUCCESS,
                    details = mapOf("durable" to "true")
                )
                // The protocol commit already succeeded. A diagnostic reread
                // cannot change Completed or authorize deleting the destination.
                val digest = readSampleFileDiagnostic { testFileSha256(File(destinationPath)) }.getOrElse {
                    System.err.println("[p2pkit WARN] committed file hash unavailable: ${SampleConsole.failure(it)}")
                    appendSystemMessage(
                        "received ${transfer.name}; diagnostic hash unavailable: ${it.message ?: it::class.simpleName}"
                    )
                    null
                }
                updateRowDigest(SessionTransferKey(sessionId, transfer.id), digest)
                if (digest != null) {
                    diagnostics.hash(
                        transfer.peer.id.value,
                        transfer.id,
                        transfer.sizeBytes,
                        digest,
                        receiver = true,
                        sessionId = sessionId
                    )
                    appendSystemMessage("received ${transfer.name} sha256=$digest")
                }
            }
        }
    }

    /**
     * Collects a transfer's state/bytes into its history row, stopping once the
     * transfer reaches a terminal state so per-transfer collectors don't pile up
     * over long runs. [onFinally] runs when collection ends for any reason
     * (terminal state or run-scope cancellation).
     */
    private fun watchTransfer(
        transfer: P2pFileTransfer,
        sessionId: String,
        scope: CoroutineScope,
        onFinally: (suspend (completed: Boolean) -> Unit)? = null
    ): Job = scope.launch {
        var completed = false
        val key = SessionTransferKey(sessionId, transfer.id)
        val bytesJob = launch {
            transfer.bytesTransferred.collect { b -> updateRowBytes(key, b) }
        }
        try {
            transfer.state.first { st ->
                updateRowState(key, st)
                diagnostics.transfer(
                    peerId = transfer.peer.id.value,
                    transferId = transfer.id,
                    sessionId = sessionId,
                    eventName = when (st) {
                        is FileTransferState.Completed -> DiagnosticEventNames.TRANSFER_COMPLETED
                        is FileTransferState.Failed -> DiagnosticEventNames.TRANSFER_FAILED
                        is FileTransferState.Cancelled -> DiagnosticEventNames.TRANSFER_CANCELLED
                        is FileTransferState.Rejected -> DiagnosticEventNames.TRANSFER_OFFER_REJECTED
                        else -> DiagnosticEventNames.TRANSFER_PROGRESS
                    },
                    state = st.toString(),
                    size = transfer.bytesTransferred.value,
                    direction = if (transferRows[key]?.direction ==
                        FileTransferDirection.Outgoing
                    ) {
                        DiagnosticDirection.SENT
                    } else {
                        DiagnosticDirection.RECEIVED
                    },
                    outcome = when (st) {
                        is FileTransferState.Completed -> DiagnosticOutcome.SUCCESS
                        is FileTransferState.Failed -> DiagnosticOutcome.FAILURE
                        is FileTransferState.Cancelled -> DiagnosticOutcome.CANCELLATION
                        is FileTransferState.Rejected -> DiagnosticOutcome.CANCELLATION
                        else -> null
                    },
                    error = (st as? FileTransferState.Failed)?.error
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
                // Snap the byte counter to its final value after the collector stops.
                updateRowBytes(key, transfer.bytesTransferred.value)
                onFinally?.invoke(completed)
            }
        }
    }

    private fun addRow(row: FileTransferRow) {
        fileTransfers.add(0, row)
        // AUDIT-2026-06 (A-G9-samples-desktop-ios-24): evict only TERMINAL rows
        // (oldest first). An active transfer keeps its progress row and Cancel
        // button even when the history is over capacity.
        var idx = fileTransfers.size - 1
        while (fileTransfers.size > FILE_TRANSFER_HISTORY_CAPACITY && idx > 0) {
            if (fileTransfers[idx].state.isTerminal()) fileTransfers.removeAt(idx)
            idx--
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

    private fun recordTemporaryFileEvent(
        peerId: String,
        sessionId: String,
        transferId: String,
        eventName: String,
        state: String,
        outcome: DiagnosticOutcome? = null,
        error: Throwable? = null
    ) {
        diagnostics.recorder.record(
            DiagnosticRecord(
                peerId = peerId,
                connectionId = diagnostics.transferConnectionId(peerId, sessionId, transferId),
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
                details = mapOf("location" to "app-private", "contentsExported" to "false")
            )
        )
    }

    private fun sanitize(raw: String): String {
        val cleaned = raw.filterNot { it.isISOControl() }
            .replace(INVALID_FILENAME_CHARS_REGEX, "_")
            .trim()
        return cleaned.takeUnless { it.isEmpty() || it == "." || it == ".." } ?: "untitled"
    }

    /** Window close awaits the exact owned stop; failures retain ownership and the visible application. */
    internal suspend fun shutdownAndAwait(): Boolean {
        stop()
        stopJob?.join()
        // stop may return before the cancelled startup finishes its finally/owned cleanup.
        startupJob?.join()
        return (kit == null && !_isStarting.value && !_cleanupPending.value).also { closed ->
            if (closed) retireDiagnostics()
        }
    }

    /** Called when the whole UI composable disposes, including during startup. */
    fun shutdownIfRunning() {
        retireDiagnostics()
        if (kit != null) stop()
    }

    // --- helpers -----------------------------------------------------------

    internal fun reconcileSessions(current: List<P2pSession>, scope: CoroutineScope) {
        val currentIds = current.map { it.id }.toSet()

        val droppedIds = sessionJobs.keys.toList().filter { it !in currentIds }
        for (id in droppedIds) {
            // AUDIT-2026-06 (A-G9-samples-desktop-ios-21): cancel every collector
            // launched for this session, not just the incoming-message job.
            sessionJobs.remove(id)?.forEach { it.cancel() }
            val removed = connectedSessions.firstOrNull { it.id == id }
            if (removed != null) {
                diagnostics.connection(
                    removed.id,
                    removed.peer.id.value,
                    "Closed",
                    removed.state.value.toString()
                )
                connectedSessions.remove(removed)
                targetedPeerIds.remove(removed.peer.id.value)
                appendSystemMessage("disconnected from ${removed.peer.name}")
                System.err.println("[p2pkit] room: session removed ${removed.peer.consoleId}")
            }
        }

        for (session in current) {
            if (sessionJobs.containsKey(session.id)) continue
            diagnostics.registerConnection(
                session.id,
                session.peer.id.value,
                session.state.value.toString()
            )
            connectedSessions.add(session)
            authenticatedPeers[session.peer.id.value] = session.peer
            appendSystemMessage("connected to ${session.peer.name}")
            System.err.println("[p2pkit] room: session added ${session.peer.consoleId}")
            val jobs = mutableListOf<Job>()
            jobs += scope.launch {
                session.incoming.collect { msg ->
                    // AUDIT-2026-06 (B-G9-samples-desktop-ios-18): keep a size-only
                    // summary of Binary payloads instead of retaining the bytes in
                    // history.
                    val payloadSize = when (msg) {
                        is P2pMessage.Text -> msg.value.toByteArray().size.toLong()
                        is P2pMessage.Binary -> msg.bytes.size.toLong()
                    }
                    val storedBody = when (msg) {
                        is P2pMessage.Text -> msg.value
                        is P2pMessage.Binary -> "<binary ${payloadSize}B>"
                    }
                    System.err.println(
                        SampleConsole.received(session.peer.id.value, msg is P2pMessage.Text, payloadSize)
                    )
                    diagnostics.recorder.record(
                        DiagnosticRecord(
                            peerId = session.peer.id.value,
                            connectionId = diagnostics.connectionIdFor(session.peer.id.value),
                            category = "metadata",
                            eventName = DiagnosticEventNames.METADATA_RECEIVED,
                            payloadSizeBytes = payloadSize,
                            direction = DiagnosticDirection.RECEIVED
                        )
                    )
                    diagnostics.recorder.record(
                        DiagnosticRecord(
                            peerId = session.peer.id.value,
                            connectionId = diagnostics.connectionIdFor(session.peer.id.value),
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
                            senderPeerId = session.peer.id.value,
                            senderName = session.peer.name,
                            body = storedBody,
                            timestamp = System.currentTimeMillis(),
                            direction = RoomMessage.Direction.Incoming
                        )
                    )
                }
            }
            jobs += scope.launch {
                var previous: String? = null
                session.state.collect { st ->
                    System.err.println("[p2pkit] session ${session.peer.consoleId} -> $st")
                    diagnostics.connection(
                        session.id,
                        session.peer.id.value,
                        st.toString(),
                        previous
                    )
                    previous = st.toString()
                }
            }
            jobs += wireIncomingFiles(session, scope)
            sessionJobs[session.id] = jobs
        }
    }

    // AUDIT-2026-06 (B-G9-samples-desktop-ios-18): bound the timeline like every
    // other history in this sample (logTail, fileTransfers) — trim oldest first.
    private fun appendRoomMessage(message: RoomMessage) {
        roomMessages.add(message)
        while (
            roomMessages.size > ROOM_MESSAGE_CAPACITY ||
            roomMessages.sumOf { it.body.toByteArray().size } > ROOM_MESSAGE_BYTE_CAPACITY
        ) {
            roomMessages.removeAt(0)
        }
    }

    private fun appendSystemMessage(text: String) {
        appendRoomMessage(
            RoomMessage(
                id = nextMessageId++,
                senderPeerId = null,
                senderName = "(system)",
                body = text,
                timestamp = System.currentTimeMillis(),
                direction = RoomMessage.Direction.System
            )
        )
    }

    internal fun recordLog(level: String, message: String) {
        // AUDIT-2026-06 (A-G9-samples-desktop-ios-26): thread-safe handoff — the
        // SnapshotStateList is only touched by the channel consumer on appScope.
        logLines.trySend("$level  ${message.sanitizedForTerminal()}")
    }

    companion object {
        private const val MANUAL_CONNECTION_REFRESH_MILLIS = 5_000L
        const val DEFAULT_APP_ID = "p2pkit-desktop-sample"
        const val LOG_TAIL_CAPACITY = 30
        const val FILE_TRANSFER_HISTORY_CAPACITY = 24

        // AUDIT-2026-06 (B-G9-samples-desktop-ios-18): timeline history cap.
        const val ROOM_MESSAGE_CAPACITY = 500
        const val ROOM_MESSAGE_BYTE_CAPACITY = 256 * 1024
    }
}

enum class FileTransferDirection { Outgoing, Incoming }

data class FileTransferRow(
    val sessionId: String,
    val id: String,
    val direction: FileTransferDirection,
    val name: String,
    val sizeBytes: Long,
    val peerName: String,
    val state: FileTransferState,
    val bytesTransferred: Long,
    val destinationPath: String?,
    val sha256: String?,
    val transfer: P2pFileTransfer
) {
    val key: SessionTransferKey = SessionTransferKey(sessionId, id)
}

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

private class IncomingPreparationFailure(
    val rejectReason: String,
    val uiMessage: String,
    cause: Throwable? = null
) : RuntimeException(uiMessage, cause)

private fun pickFile(parentFrame: Frame? = null): File? {
    val owner = parentFrame
        ?: Frame.getFrames().firstOrNull { it.isShowing && it.isActive }
        ?: Frame.getFrames().firstOrNull { it.isShowing }
    val dialog = FileDialog(owner, "Select file to send", FileDialog.LOAD)
    return try {
        dialog.isVisible = true
        val name = dialog.file ?: return null
        val dir = dialog.directory ?: return null
        File(dir, name)
    } finally {
        dialog.dispose()
    }
}

// AUDIT-2026-06 (A-G9-samples-desktop-ios-24): a transfer is terminal once it can
// no longer make progress. Only terminal rows may be evicted from history, and
// only non-terminal rows show a Cancel button.
private fun FileTransferState.isTerminal(): Boolean = when (this) {
    is FileTransferState.Completed,
    is FileTransferState.Rejected,
    is FileTransferState.Cancelled,
    is FileTransferState.Failed -> true
    is FileTransferState.Offered,
    is FileTransferState.Accepted,
    is FileTransferState.Sending -> false
}

/**
 * AUDIT-2026-06 (A-G9-samples-desktop-ios-29): [runCatching] variant that rethrows
 * [CancellationException], so a coroutine cancelled mid-suspend-call (Stop / window
 * close) propagates cancellation promptly instead of logging a spurious failure
 * and completing normally.
 */
private inline fun <T> runCatchingCancellable(block: () -> T): Result<T> = try {
    Result.success(block())
} catch (e: CancellationException) {
    throw e
} catch (t: Throwable) {
    Result.failure(t)
}

// =====================================================================
// Shared UI tokens
// =====================================================================

// AUDIT-2026-06 (C-G9-samples-desktop-ios-29): single source of truth for spacing
// and panel shape so screens and cards stay visually consistent instead of
// drifting per call site.
private object Dimens {
    val ScreenPadding = 16.dp
    val SectionGap = 12.dp
    val ItemGap = 8.dp
    val LabelGap = 4.dp
    val LineGap = 2.dp
    val CardPadding = 10.dp
    val PanelPadding = 8.dp
    val PanelShape = RoundedCornerShape(8.dp)
}

// AUDIT-2026-06 (C-G9-samples-desktop-ios-22): one shared default pair for the
// reconnect preset — used by the radio preset AND as the blank-field fallback.
private const val DEFAULT_RECONNECT_MAX_ATTEMPTS = 5
private const val DEFAULT_RECONNECT_RETRY_DELAY_MS = 1_000L

// =====================================================================
// Sample-level types — identical shape to the Android sample
// =====================================================================

data class RoomMessage(
    val id: Long,
    val senderPeerId: String?,
    val senderName: String,
    /** Timeline text only; binary payload bytes never enter Compose state. */
    val body: String,
    val timestamp: Long,
    val direction: Direction,
    val target: SendTarget = SendTarget.All
) {
    enum class Direction { Incoming, Outgoing, System }

    val displayBody: String get() = body
}

sealed class SendTarget {
    data object All : SendTarget()
    data class Specific(val peerIds: Set<String>) : SendTarget()
}

sealed class ReconnectChoice {
    data object Disabled : ReconnectChoice()
    data class Enabled(val maxAttempts: Int, val retryDelayMillis: Long) : ReconnectChoice()
}

private fun ReconnectChoice.describe(): String = when (this) {
    is ReconnectChoice.Disabled -> "Disabled"
    is ReconnectChoice.Enabled -> "Enabled(maxAttempts=$maxAttempts, retryDelayMillis=$retryDelayMillis)"
}

/**
 * Logger that mirrors output to stderr AND to the sample's in-app log strip
 * for visual diagnostics.
 */
internal class TailLogger(state: DesktopP2pState) : P2pLogger by SampleConsoleLogger({ level, line ->
    if (level != "D") System.err.println("[p2pkit $level] $line")
    state.recordLog(level, line)
})

// =====================================================================
// Setup screen
// =====================================================================

@Composable
private fun SetupScreen(state: DesktopP2pState) {
    val isStarting by state.isStarting.collectAsState()
    val isStopping by state.isStopping.collectAsState()
    val cleanupPending by state.cleanupPending.collectAsState()
    val lifecycleError by state.lifecycleError.collectAsState()
    Column(
        // AUDIT-2026-06 (C-G9-samples-desktop-ios-29): same screen padding as RoomScreen.
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(Dimens.ScreenPadding),
        verticalArrangement = Arrangement.spacedBy(Dimens.SectionGap)
    ) {
        Text(
            text = "P2pKit Test Harness",
            style = MaterialTheme.typography.headlineSmall
        )
        Text(
            text = "Discover devices on your Wi-Fi and chat with all of them in a room. " +
                "Configure reconnect policy and identity before tapping Start.",
            style = MaterialTheme.typography.bodyMedium
        )
        if (lifecycleError != null) {
            Text(
                text = lifecycleError!!,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall
            )
        }
        OutlinedTextField(
            value = state.deviceName,
            onValueChange = { state.deviceName = it },
            label = { Text("Device name") },
            singleLine = true,
            enabled = !isStarting && !isStopping,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = state.appIdInput,
            onValueChange = { state.appIdInput = it },
            label = { Text("App ID (must match on every device)") },
            singleLine = true,
            enabled = !isStarting && !isStopping,
            modifier = Modifier.fillMaxWidth()
        )
        Text(text = "Reconnect policy", style = MaterialTheme.typography.titleSmall)
        ReconnectChoicePicker(state)
        Button(
            onClick = state::start,
            enabled = state.deviceName.trim().isNotEmpty() &&
                state.appIdInput.trim().isNotEmpty() &&
                !isStarting && !isStopping,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(
                when {
                    isStopping -> "Stopping…"
                    isStarting -> "Starting…"
                    cleanupPending -> "Retry cleanup"
                    else -> "Start"
                }
            )
        }
    }
}

@Composable
private fun ReconnectChoicePicker(state: DesktopP2pState) {
    var maxAttemptsText by remember {
        mutableStateOf(
            (state.reconnectChoice as? ReconnectChoice.Enabled)?.maxAttempts?.toString()
                ?: DEFAULT_RECONNECT_MAX_ATTEMPTS.toString()
        )
    }
    var retryDelayText by remember {
        mutableStateOf(
            (state.reconnectChoice as? ReconnectChoice.Enabled)?.retryDelayMillis?.toString()
                ?: DEFAULT_RECONNECT_RETRY_DELAY_MS.toString()
        )
    }
    val choice = state.reconnectChoice
    val attemptsValid = (maxAttemptsText.toIntOrNull() ?: 0) >= 1
    val delayValid = retryDelayText.toLongOrNull() != null

    // AUDIT-2026-06 (C-G9-samples-desktop-ios-22): never commit a policy from
    // blank/invalid fields — keep the last valid policy and flag the field with
    // isError instead of silently coercing to Enabled(1, 0).
    fun commitIfValid() {
        val attempts = maxAttemptsText.toIntOrNull()?.takeIf { it >= 1 } ?: return
        val delay = retryDelayText.toLongOrNull()?.takeIf { it >= 0L } ?: return
        state.reconnectChoice = ReconnectChoice.Enabled(attempts, delay)
    }

    // AUDIT-2026-06 (D-G9-samples-desktop-ios-18): selectable rows with
    // Role.RadioButton inside a selectableGroup, so labels are clickable and
    // screen readers announce one named radio per row.
    Column(
        verticalArrangement = Arrangement.spacedBy(Dimens.LabelGap),
        modifier = Modifier.selectableGroup()
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.selectable(
                selected = choice is ReconnectChoice.Disabled,
                role = Role.RadioButton,
                onClick = { state.reconnectChoice = ReconnectChoice.Disabled }
            )
        ) {
            RadioButton(selected = choice is ReconnectChoice.Disabled, onClick = null)
            Text("Disabled")
        }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.selectable(
                selected = choice is ReconnectChoice.Enabled,
                role = Role.RadioButton,
                onClick = {
                    val attempts = maxAttemptsText.toIntOrNull()?.coerceAtLeast(1)
                        ?: DEFAULT_RECONNECT_MAX_ATTEMPTS
                    val delay = retryDelayText.toLongOrNull()?.coerceAtLeast(0L)
                        ?: DEFAULT_RECONNECT_RETRY_DELAY_MS
                    // Keep the fields in sync with what is actually committed.
                    maxAttemptsText = attempts.toString()
                    retryDelayText = delay.toString()
                    state.reconnectChoice = ReconnectChoice.Enabled(attempts, delay)
                }
            )
        ) {
            RadioButton(selected = choice is ReconnectChoice.Enabled, onClick = null)
            Text("Enabled")
        }
        if (choice is ReconnectChoice.Enabled) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(Dimens.ItemGap),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = maxAttemptsText,
                    onValueChange = { txt ->
                        maxAttemptsText = txt.filter { it.isDigit() }.take(4)
                        commitIfValid()
                    },
                    label = { Text("maxAttempts") },
                    isError = !attemptsValid,
                    supportingText = if (!attemptsValid) {
                        { Text("must be ≥ 1 — last valid value (${choice.maxAttempts}) still applies") }
                    } else null,
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                OutlinedTextField(
                    value = retryDelayText,
                    onValueChange = { txt ->
                        retryDelayText = txt.filter { it.isDigit() }.take(6)
                        commitIfValid()
                    },
                    label = { Text("retryDelayMillis") },
                    isError = !delayValid,
                    supportingText = if (!delayValid) {
                        { Text("must be ≥ 0 — last valid value (${choice.retryDelayMillis}) still applies") }
                    } else null,
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }
}

// =====================================================================
// Room screen
// =====================================================================

@Composable
private fun RoomScreen(state: DesktopP2pState, parentFrame: Frame? = null) {
    val peers by state.peers.collectAsState()
    val kitState by state.kitState.collectAsState()
    val advertising by state.advertising.collectAsState()
    val discovering by state.discovering.collectAsState()
    val autoMesh by state.autoMesh.collectAsState()
    val localPeerId by state.localPeerId.collectAsState()
    val localPairingInfo by state.localPairingInfo.collectAsState()
    val manualInfo by state.manualConnectionInfo.collectAsState()
    val isStopping by state.isStopping.collectAsState()
    val isManualDialing by state.isManualDialing.collectAsState()
    val lifecycleError by state.lifecycleError.collectAsState()
    val inFlightOfferDecisions by state.inFlightOfferDecisions.collectAsState()
    var draft by remember { mutableStateOf("") }

    Row(modifier = Modifier.fillMaxSize().padding(Dimens.ScreenPadding)) {
        // ---- Left column: header + peers + connected chips + logs ----
        Column(modifier = Modifier.width(360.dp).fillMaxHeight().verticalScroll(rememberScrollState())) {
            StatusHeader(
                appId = state.appIdInput.ifBlank { DesktopP2pState.DEFAULT_APP_ID },
                deviceName = state.deviceName,
                peerId = localPeerId,
                kitState = kitState,
                advertising = advertising,
                discovering = discovering,
                autoMesh = autoMesh,
                isStopping = isStopping,
                onToggleAdvertising = state::toggleAdvertising,
                onToggleDiscovery = state::toggleDiscovery,
                onToggleAutoMesh = state::toggleAutoMesh,
                onStop = state::stop
            )
            if (lifecycleError != null) {
                Text(
                    text = lifecycleError!!,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall
                )
            }
            HorizontalDivider(modifier = Modifier.padding(vertical = Dimens.ItemGap))

            localPairingInfo?.let { LocalPairingSection(it) }

            Text(
                text = "Discovered peers (${peers.size})",
                style = MaterialTheme.typography.titleSmall
            )
            Spacer(Modifier.height(Dimens.LabelGap))
            if (peers.isEmpty()) {
                // AUDIT-2026-06 (D-G9-samples-desktop-ios-12): don't claim an
                // active search while discovery is toggled off.
                Text(
                    text = if (discovering) {
                        "Searching… open another sample on the same Wi-Fi."
                    } else {
                        "Discovery is off — toggle Discover to search for peers."
                    },
                    style = MaterialTheme.typography.bodySmall
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().heightIn(max = 220.dp),
                    verticalArrangement = Arrangement.spacedBy(Dimens.ItemGap)
                ) {
                    items(peers, key = { it.id.value }) { peer ->
                        // AUDIT-2026-06 (D-G9-samples-desktop-ios-09): pass the live
                        // session state so the card distinguishes Connected from
                        // Connecting/Handshaking/Reconnecting.
                        val session = state.connectedSessions
                            .firstOrNull { it.peer.id.value == peer.id.value }
                        val sessionState = if (session != null) session.state.collectAsState().value else null
                        val resolvedPeer = session?.peer ?: state.authenticatedPeer(peer.id.value)
                        val displayPeer = if (resolvedPeer != null && peer.name.startsWith("manual:")) {
                            peer.copy(
                                name = resolvedPeer.name,
                                platform = if (peer.platform == Platform.UNKNOWN) {
                                    resolvedPeer.platform
                                } else {
                                    peer.platform
                                }
                            )
                        } else {
                            peer
                        }
                        PeerCard(
                            peer = displayPeer,
                            sessionState = sessionState,
                            isConnecting = state.pendingConnectPeerIds.contains(peer.id.value),
                            onConnect = { state.connect(peer) }
                        )
                    }
                }
            }

            Spacer(Modifier.height(Dimens.SectionGap))
            ManualPeerSection(
                manualInfo = manualInfo,
                isManualDialing = isManualDialing,
                onConnectManual = state::connectManual
            )

            Spacer(Modifier.height(Dimens.SectionGap))
            Text(
                text = "Logs (last ${state.logTail.size})",
                style = MaterialTheme.typography.labelMedium
            )
            Spacer(Modifier.height(Dimens.LabelGap))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(160.dp)
                    .clip(Dimens.PanelShape)
                    .background(MaterialTheme.colorScheme.surfaceVariant)
                    .padding(Dimens.PanelPadding)
            ) {
                // AUDIT-2026-06 (D-G9-samples-desktop-ios-10): pin the log strip
                // to the newest line on append.
                val logListState = rememberLazyListState()
                val logSnapshot = state.logTail.toList()
                LaunchedEffect(logSnapshot.size, logSnapshot.lastOrNull()) {
                    if (logSnapshot.isNotEmpty()) {
                        logListState.scrollToItem(logSnapshot.size - 1)
                    }
                }
                LazyColumn(state = logListState) {
                    items(logSnapshot) { line ->
                        Text(
                            text = line,
                            style = MaterialTheme.typography.labelSmall,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        Spacer(Modifier.width(Dimens.ScreenPadding))

        // ---- Right column: room chips + timeline + input ----
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val compactHeight = maxHeight < 420.dp
            val rightColumnModifier = if (compactHeight) {
                Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            } else {
                Modifier.fillMaxSize()
            }
            Column(modifier = rightColumnModifier) {
                val connected = state.connectedSessions.toList()
                // AUDIT-2026-06 (A-G9-samples-desktop-ios-27): collect each session's
                // state exactly once, keyed by session id, instead of calling
                // collectAsState inside a short-circuiting any{} — subscription count
                // and positions stay stable across recompositions.
                val sessionStates = connected.map { session ->
                    key(session.id) { session.state.collectAsState().value }
                }
                // AUDIT-2026-06 (D-G9-samples-desktop-ios-09): only sessions actually
                // in ConnectionState.Connected count as connected.
                val connectedCount = sessionStates.count { it == ConnectionState.Connected }
                if (connected.isNotEmpty()) {
                    Text(
                        text = "Room ($connectedCount of ${connected.size} connected)",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Spacer(Modifier.height(Dimens.LabelGap))
                    LazyRow(horizontalArrangement = Arrangement.spacedBy(Dimens.ItemGap)) {
                        items(connected, key = { it.id }) { session ->
                            ConnectedPeerChip(
                                session = session,
                                isTargeted = state.targetedPeerIds.contains(session.peer.id.value),
                                onToggleTarget = { state.togglePeerTarget(session.peer.id.value) },
                                onCloseSession = { state.closeSession(session.peer.id.value) },
                                onSendFile = {
                                    val file = pickFile(parentFrame)
                                    if (file != null) state.sendFile(session.peer.id.value, file)
                                    else state.notifyFilePickerCancelled(session.peer.id.value)
                                }
                            )
                        }
                        item {
                            if (state.targetedPeerIds.isNotEmpty()) {
                                AssistChip(
                                    onClick = state::clearPeerTargets,
                                    label = { Text("Clear targets") },
                                    colors = AssistChipDefaults.assistChipColors()
                                )
                            }
                        }
                    }
                } else {
                    Text(
                        text = "Tap Connect on a peer to start a room.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }

                if (state.pendingFileOffers.isNotEmpty()) {
                    Spacer(Modifier.height(Dimens.ItemGap))
                    Text(
                        text = "Incoming file offers (${state.pendingFileOffers.size})",
                        style = MaterialTheme.typography.titleSmall
                    )
                    Spacer(Modifier.height(Dimens.LabelGap))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 120.dp)
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(Dimens.LabelGap)
                    ) {
                        state.pendingFileOffers.toList().forEach { offer ->
                            val decisionInFlight = offer.key in inFlightOfferDecisions
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        "${offer.name} from ${offer.peerName}",
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        "${offer.sizeBytes} bytes — consent required",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                                TextButton(
                                    onClick = { state.acceptFileOffer(offer.key) },
                                    enabled = !decisionInFlight
                                ) { Text("Accept") }
                                TextButton(
                                    onClick = { state.rejectFileOffer(offer.key) },
                                    enabled = !decisionInFlight
                                ) { Text("Reject") }
                            }
                        }
                    }
                }

                if (state.fileTransfers.isNotEmpty()) {
                    Spacer(Modifier.height(Dimens.ItemGap))
                    Text(
                        text = "File transfers (${state.fileTransfers.size})",
                        style = MaterialTheme.typography.titleSmall
                    )
                    Spacer(Modifier.height(Dimens.LabelGap))
                    val transfersListState = rememberLazyListState()
                    val transferSnapshot = state.fileTransfers.toList()
                    LaunchedEffect(transferSnapshot.firstOrNull()?.key) {
                        if (transferSnapshot.isNotEmpty()) {
                            transfersListState.scrollToItem(0)
                        }
                    }
                    LazyColumn(
                        state = transfersListState,
                        modifier = Modifier.fillMaxWidth().heightIn(max = 150.dp),
                        verticalArrangement = Arrangement.spacedBy(Dimens.LabelGap)
                    ) {
                        items(transferSnapshot, key = { it.key.stableId }) { row ->
                            FileTransferRowView(row = row, onCancel = { state.cancelFileTransfer(row.key) })
                        }
                    }
                }

                Spacer(Modifier.height(Dimens.ItemGap))

                Text(text = "Timeline", style = MaterialTheme.typography.titleSmall)
                Spacer(Modifier.height(Dimens.LabelGap))
                // AUDIT-2026-06 (D-G9-samples-desktop-ios-10): auto-scroll to the
                // newest entry on every append (message ids are monotonic).
                val timelineListState = rememberLazyListState()
                LaunchedEffect(state.roomMessages.lastOrNull()?.id) {
                    if (state.roomMessages.isNotEmpty()) {
                        timelineListState.animateScrollToItem(state.roomMessages.size - 1)
                    }
                }
                val timelineModifier = if (compactHeight) {
                    Modifier.fillMaxWidth().height(160.dp)
                } else {
                    Modifier.fillMaxWidth().weight(1f)
                }
                LazyColumn(
                    state = timelineListState,
                    modifier = timelineModifier
                        .clip(Dimens.PanelShape)
                        // AUDIT-2026-06 (C-G9-samples-desktop-ios-29): same panel role
                        // as the log strip (surface blended into the window background).
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(Dimens.PanelPadding),
                    verticalArrangement = Arrangement.spacedBy(Dimens.LineGap)
                ) {
                    items(state.roomMessages.toList(), key = { it.id }) { line ->
                        RoomLine(line)
                    }
                }

                Spacer(Modifier.height(Dimens.ItemGap))

                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it },
                    label = { Text("Message") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(Dimens.ItemGap))
                val targetCount = state.targetedPeerIds.size
                val sendLabel = when {
                    connectedCount == 0 -> "No peers connected"
                    targetCount == 0 -> "Broadcast ($connectedCount)"
                    else -> "Send to $targetCount"
                }
                // Only enable Send when at least one session is actually in
                // ConnectionState.Connected — Connecting/Reconnecting peers
                // would silently drop the send at the SDK level.
                // AUDIT-2026-06 (A-G9-samples-desktop-ios-27): derived from the stable
                // per-session snapshots collected above, not collectAsState-in-any{}.
                val hasConnectedSession = connectedCount > 0
                Button(
                    onClick = {
                        val text = draft.trim()
                        if (text.isEmpty()) return@Button
                        draft = ""
                        state.sendRoomMessage(text)
                    },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = hasConnectedSession && draft.trim().isNotEmpty() && !isStopping
                ) {
                    Text(sendLabel)
                }
            }
        }
    }
}

// =====================================================================
// Pieces
// =====================================================================

@Composable
private fun StatusHeader(
    appId: String,
    deviceName: String,
    peerId: String?,
    kitState: P2pState,
    advertising: Boolean,
    discovering: Boolean,
    autoMesh: Boolean,
    isStopping: Boolean,
    onToggleAdvertising: () -> Unit,
    onToggleDiscovery: () -> Unit,
    onToggleAutoMesh: () -> Unit,
    onStop: () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(Dimens.LineGap)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(text = deviceName, fontWeight = FontWeight.SemiBold)
            OverflowMenu(onStop = onStop, isStopping = isStopping)
        }
        Text(text = "appId: $appId", style = MaterialTheme.typography.bodySmall)
        Text(
            text = "peerId: ${peerId?.take(8) ?: "—"}…",
            style = MaterialTheme.typography.bodySmall
        )
        Text(
            text = "state: ${kitState::class.simpleName}",
            style = MaterialTheme.typography.bodySmall
        )
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(Dimens.SectionGap),
            verticalArrangement = Arrangement.spacedBy(Dimens.LabelGap),
            itemVerticalAlignment = Alignment.CenterVertically
        ) {
            LabelledSwitch(label = "Advertise", checked = advertising, onToggle = onToggleAdvertising)
            LabelledSwitch(label = "Discover", checked = discovering, onToggle = onToggleDiscovery)
            LabelledSwitch(label = "Auto-mesh", checked = autoMesh, onToggle = onToggleAutoMesh)
        }
    }
}

/**
 * AUDIT-2026-06 (D-G9-samples-desktop-ios-18): label + switch merged into one
 * toggleable row (Role.Switch), so the label is clickable and screen readers
 * announce a single named switch.
 */
@Composable
private fun LabelledSwitch(label: String, checked: Boolean, onToggle: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.toggleable(
            value = checked,
            role = Role.Switch,
            onValueChange = { onToggle() }
        )
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall)
        Spacer(Modifier.width(Dimens.LabelGap))
        Switch(checked = checked, onCheckedChange = null)
    }
}

@Composable
private fun OverflowMenu(onStop: () -> Unit, isStopping: Boolean) {
    var expanded by remember { mutableStateOf(false) }
    Box {
        IconButton(onClick = { expanded = true }) {
            Icon(Icons.Default.MoreVert, contentDescription = "More")
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            DropdownMenuItem(
                text = { Text(if (isStopping) "Stopping…" else "Stop kit") },
                enabled = !isStopping,
                onClick = {
                    expanded = false
                    onStop()
                }
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ConnectedPeerChip(
    session: P2pSession,
    isTargeted: Boolean,
    onToggleTarget: () -> Unit,
    onCloseSession: () -> Unit,
    onSendFile: () -> Unit
) {
    val state by session.state.collectAsState()
    var menuExpanded by remember { mutableStateOf(false) }
    Box {
        FilterChip(
            selected = isTargeted,
            onClick = onToggleTarget,
            label = {
                Text("${session.peer.name} · ${state.name.lowercase()}")
            },
            trailingIcon = {
                IconButton(
                    onClick = { menuExpanded = true },
                    modifier = Modifier.size(24.dp)
                ) {
                    Icon(
                        Icons.Default.MoreVert,
                        contentDescription = "Session actions",
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        )
        DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
            DropdownMenuItem(
                text = { Text("Send file…") },
                enabled = state == ConnectionState.Connected,
                onClick = {
                    menuExpanded = false
                    onSendFile()
                }
            )
            DropdownMenuItem(
                text = { Text("Close session") },
                enabled = state == ConnectionState.Connected || state == ConnectionState.Reconnecting,
                onClick = {
                    menuExpanded = false
                    onCloseSession()
                }
            )
        }
    }
}

@Composable
private fun FileTransferRowView(row: FileTransferRow, onCancel: () -> Unit) {
    val state = row.state
    val isActive = !state.isTerminal()
    val arrow = if (row.direction == FileTransferDirection.Outgoing) "↑" else "↓"
    val sizeKb = row.sizeBytes / 1024
    val sentKb = row.bytesTransferred / 1024
    val pct = if (row.sizeBytes > 0) {
        ((row.bytesTransferred * 100) / row.sizeBytes).toInt()
    } else if (state is FileTransferState.Completed) {
        100
    } else {
        0
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        // AUDIT-2026-06 (C-G9-samples-desktop-ios-29): same card padding as PeerCard.
        Column(modifier = Modifier.padding(Dimens.CardPadding)) {
            Text(
                text = "$arrow ${row.name}",
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "${row.peerName} · ${state.label(row.direction)}",
                style = MaterialTheme.typography.labelSmall,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "$sentKb / $sizeKb KiB ($pct%)",
                style = MaterialTheme.typography.labelSmall
            )
            if (state is FileTransferState.Completed && row.destinationPath != null) {
                Text(
                    text = "saved to ${row.destinationPath}",
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (row.sha256 != null) {
                Text(
                    text = "sha256 ${row.sha256}",
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (isActive) {
                Spacer(Modifier.height(Dimens.LabelGap))
                TextButton(onClick = onCancel) { Text("Cancel") }
            }
        }
    }
}

private fun FileTransferState.label(direction: FileTransferDirection): String = when (this) {
    is FileTransferState.Offered -> "offered"
    is FileTransferState.Accepted -> "accepted"
    is FileTransferState.Sending -> {
        val verb = if (direction == FileTransferDirection.Outgoing) "sending" else "receiving"
        "$verb ${"%.0f".format(progress * 100)}%"
    }
    is FileTransferState.Completed -> "completed"
    is FileTransferState.Rejected -> "rejected" + (reason?.let { " — ${it.take(200)}" } ?: "")
    is FileTransferState.Cancelled -> "cancelled" + (reason?.let { " — ${it.take(200)}" } ?: "")
    is FileTransferState.Failed -> "failed — ${(error.message ?: error::class.simpleName.toString()).take(200)}"
}

@Composable
private fun RoomLine(message: RoomMessage) {
    val style = MaterialTheme.typography.bodyMedium
    val prefix = when (message.direction) {
        RoomMessage.Direction.Incoming -> "${message.senderName} → "
        RoomMessage.Direction.Outgoing -> {
            val tgt = message.target
            val tag = when (tgt) {
                SendTarget.All -> "broadcast"
                is SendTarget.Specific -> "→ ${tgt.peerIds.size} peer(s)"
            }
            "me [$tag]: "
        }
        RoomMessage.Direction.System -> "[system] "
    }
    Text(
        text = "$prefix${message.displayBody}",
        style = style,
        maxLines = 3,
        overflow = TextOverflow.Ellipsis
    )
}

@Composable
private fun ManualPeerSection(
    manualInfo: ManualConnectionInfo?,
    isManualDialing: Boolean,
    onConnectManual: (String) -> Unit
) {
    Text(text = "Manual peer (mDNS fallback)", style = MaterialTheme.typography.titleSmall)
    Spacer(Modifier.height(Dimens.LabelGap))
    if (manualInfo != null) {
        val endpoints = manualInfo.hostAddresses.joinToString(", ") { addr ->
            if (':' in addr && !addr.startsWith('[')) "[$addr]:${manualInfo.port}"
            else "$addr:${manualInfo.port}"
        }
        Text(
            text = "Local: $endpoints",
            style = MaterialTheme.typography.bodySmall,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    } else {
        Text(
            text = "Local: (no LAN port bound yet)",
            style = MaterialTheme.typography.bodySmall
        )
    }
    Spacer(Modifier.height(Dimens.LabelGap))
    var input by remember { mutableStateOf("") }
    Row(verticalAlignment = Alignment.CenterVertically) {
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            label = {
                Text(
                    text = "Connect host:port",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            },
            placeholder = {
                Text(
                    text = "192.168.1.5:49152 p2f1-…",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            },
            singleLine = true,
            enabled = !isManualDialing,
            modifier = Modifier.weight(1f).padding(end = Dimens.ItemGap)
        )
        Button(
            onClick = {
                val typed = input.trim()
                if (typed.isEmpty()) return@Button
                input = ""
                onConnectManual(typed)
            },
            enabled = input.trim().isNotEmpty() && !isManualDialing
        ) {
            Text(if (isManualDialing) "Dialing…" else "Connect by IP")
        }
    }
}

@Composable
private fun PeerCard(
    peer: Peer,
    sessionState: ConnectionState?,
    isConnecting: Boolean,
    onConnect: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(Dimens.CardPadding),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = Dimens.ItemGap)) {
                Text(
                    text = peer.name,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${peer.platform} · ${peer.id.value.take(8)}…",
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            // AUDIT-2026-06 (D-G9-samples-desktop-ios-09): "Connected" only when the
            // session really is Connected; other live states show their actual name
            // instead of hiding the truth behind a blanket "Connected".
            when {
                sessionState == ConnectionState.Connected ->
                    Text(text = "Connected", style = MaterialTheme.typography.labelSmall)
                sessionState != null ->
                    Text(text = sessionState.name.lowercase(), style = MaterialTheme.typography.labelSmall)
                isConnecting ->
                    Text(text = "Connecting…", style = MaterialTheme.typography.labelSmall)
                else -> TextButton(onClick = onConnect) { Text("Connect") }
            }
        }
    }
}

private val MANUAL_WHITESPACE_REGEX: Regex = Regex("\\s+")
private val INVALID_FILENAME_CHARS_REGEX: Regex = Regex("""[\\/:*?"<>|]""")
