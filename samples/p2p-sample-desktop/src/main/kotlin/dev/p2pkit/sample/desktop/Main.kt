package dev.p2pkit.sample.desktop

import dev.p2pkit.core.AppId
import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.ExplicitSecurityRisk
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.ReconnectPolicy
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.dsl.jvmSecureIdentityStore
import dev.p2pkit.core.transfer.FileTransferDestination
import dev.p2pkit.core.transfer.FileTransferState
import dev.p2pkit.core.transfer.P2pFileOffer
import dev.p2pkit.core.transfer.P2pFileTransfer
import dev.p2pkit.core.transfer.sendFile
import dev.p2pkit.core.protocol.FrameTrace
import dev.p2pkit.sample.diagnostics.DiagnosticEventNames
import dev.p2pkit.sample.diagnostics.DiagnosticOutcome
import dev.p2pkit.sample.diagnostics.DiagnosticRecord
import dev.p2pkit.sample.diagnostics.SampleConsole
import dev.p2pkit.sample.diagnostics.consoleId
import dev.p2pkit.sample.diagnostics.SampleConsoleLogger
import dev.p2pkit.sample.diagnostics.SessionTransferKey
import dev.p2pkit.sample.diagnostics.cleanupStaleTransferPartsOnce
import dev.p2pkit.sample.diagnostics.reservedFileDestination
import dev.p2pkit.sample.diagnostics.readSampleFileDiagnostic
import dev.p2pkit.provisioning.desktop.jvm
import dev.p2pkit.transport.lan.JvmLanDiag
import dev.p2pkit.transport.lan.lan
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * P2pKit JVM Desktop CLI — the official desktop test harness for v0.2.
 *
 * Usage:
 * ```
 * gradlew :p2p-sample-desktop:run --args="<deviceName> [<appId>] [reconnect=<n>,<delayMs>]"
 * ```
 *
 * All args are optional; `appId` defaults to `p2pkit-desktop-sample` so the
 * sample interops with the Android sample by default. `reconnect=` configures
 * [ReconnectPolicy.Enabled] (locked at kit-construction time per spec §9);
 * without it, reconnect is `Disabled`.
 *
 * Commands at the `>` prompt:
 *
 * - `peers`                       — list currently discovered peers
 * - `sessions`                    — list active sessions with their state
 * - `info` / `state`              — local identity + kit/advertise/discover/mesh state + counts
 * - `adv on | adv off`            — toggle advertising
 * - `disc on | disc off`          — toggle discovery
 * - `mesh on | mesh off`          — toggle auto-mesh (auto-connect to all discovered peers,
 *                                   using a lexicographic tie-break so two peers never race
 *                                   into duplicate sessions)
 * - `connect <id-or-name>`        — open a session
 * - `pairing`                     — display the full local fingerprint and AppId-bound QR
 * - `connect-pinned <alias> <QR>` — require an out-of-band QR when dialing a discovered peer
 * - `send <text>`                 — broadcast to every active session
 * - `to <id-or-name> <text>`      — targeted send to one peer
 * - `close <id-or-name>`          — close one session
 * - `manual <host>:<port> <full-p2f1-fingerprint>` — connect by IP without mDNS;
 *                                   uses the JVM provisioning module to register
 *                                   a synthetic peer and then dials it
 * - `sendfile <id-or-name> <path>` — stream a file from disk to one peer
 * - `offers`                      — list incoming file offers awaiting consent
 * - `accept <offer-id-prefix-or-selector>` — accept an offer if it meets local storage limits
 * - `reject <offer-id-prefix-or-selector>` — reject an incoming offer
 * - `help`                        — print this list
 * - `quit` / `exit`               — stop the kit and exit
 *
 * Incoming file offers remain pending until the operator explicitly accepts
 * or rejects them. Accepted files are subject to a 50 MiB per-file limit and
 * a 1 MiB free-space reserve, and are saved under
 * `<user.home>/.p2pkit/incoming/<sender-name>/<filename>`. If the destination
 * name is already taken the file lands in `<name> (n).<ext>` instead of
 * overwriting. State transitions print as `[file …]` lines.
 */
@OptIn(ExplicitSecurityRisk::class)
fun main(args: Array<String>) {
    val launch = when (val parsed = parseCliOptions(args)) {
        CliParseResult.Help -> {
            println(CLI_USAGE)
            return
        }
        is CliParseResult.Error -> {
            System.err.println("[p2pkit ERROR] ${parsed.message}")
            println(CLI_USAGE)
            return
        }
        is CliParseResult.Success -> parsed.options
    }
    // Named options are parsed before assigning positional identity fields,
    // so an option token can never become a device name or AppId.
    val rawName = launch.deviceName.orEmpty()
    val deviceName = rawName.ifEmpty { "Desktop-${System.currentTimeMillis() % 10_000}" }
    val rawAppId = launch.appId?.takeUnless { it.isEmpty() }
        ?: "p2pkit-desktop-sample"
    val appId = AppId(rawAppId)
    val reconnect = parseReconnect(launch.reconnectArg)
    runCliWithShutdownHook {
        // Install the shutdown owner before acquiring any application resources.
        // Final export and tracing release belong to the same lexical cleanup
        // path on EOF, quit, failure and catchable JVM termination.
        try {
            CliDiagnostics.configure(launch)
            CliTracingLease.acquire(launch.traceMode, CliDiagnostics::frame).use {
                runCli(appId, deviceName, reconnect)
            }
        } finally {
            CliDiagnostics.close()
        }
    }
}

@OptIn(ExplicitSecurityRisk::class)
private suspend fun runCli(appId: AppId, deviceName: String, reconnect: ReconnectPolicy) {
    println("[P2pKit CLI] app=${SampleConsole.identifier(appId.value)} reconnect=${reconnect.describe()}")
    println(
        "[P2pKit CLI] trace: lan(interfaces/conn)=${JvmLanDiag.enabled} " +
            "frameTypes=${FrameTrace.enabled} bytes=${JvmLanDiag.traceFrames} " +
            "(opt in with trace=on / trace=frames; trace=off leaves other owners unchanged)"
    )
    System.err.println(
        "[P2pKit CLI] DEVELOPMENT SECURITY: accepting any authenticated same-AppId peer; " +
            "identity storage is process-local and must be replaced in production."
    )

    val p2p = P2pKit.create {
        this.appId = appId
        this.deviceName = deviceName
        jvmSecureIdentityStore(DevelopmentOnlyInMemorySecureIdentityStore())
        security {
            mode = SecurityMode.AuthenticatedV2(
                PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp
            )
        }
        transports { lan() }
        lifecycle { reconnectPolicy = reconnect }
        networkProvisioning { jvm() }
        logger = CliDiagnostics.logger()
    }
    CliDiagnostics.localPeerId = p2p.localPeerId.value
    val advertising = StateLatch()
    val discovering = StateLatch()
    val autoMesh = MutableStateFlow(true)

    val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
    val sessions = ConcurrentHashMap<String, P2pSession>()
    // Peers with an in-flight `kit.connect` initiated by either auto-mesh
    // or a user command. Unpinned requests consult this set to suppress
    // duplicate output. Explicitly pinned requests must still reach the SDK
    // to join/verify an existing attempt against that caller's required pin.
    val pendingConnects = CliPendingConnects()
    val pendingFileOffers = ConcurrentHashMap<SessionTransferKey, P2pFileOffer>()
    val inFlightOfferDecisions: MutableSet<SessionTransferKey> = ConcurrentHashMap.newKeySet()
    // AUDIT-2026-06 (B-G9-samples-desktop-ios-10): session ids whose collectors
    // are already wired. p2p.connect() is idempotent and can return the SAME
    // P2pSession instance (e.g. `connect` typed while that session is still
    // Connecting/Reconnecting); without this guard the CLI wired a second set
    // of incoming/state collectors onto the instance and every message and
    // state change printed twice for the rest of the run. See registerSession.
    val wiredSessionIds: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    scope.launch {
        JvmLanDiag.events.collect { line -> CliDiagnostics.transport(line) }
    }

    var knownPeerIds = emptySet<String>()
    p2p.peers
        .onEach { peers ->
            println("[peers] ${peers.size}: ${peers.joinToString { "${it.consoleId}" }}")
            val current = peers.map { it.id.value }.toSet()
            peers.filter { it.id.value !in knownPeerIds }.forEach {
                CliDiagnostics.recorder.record(
                    DiagnosticRecord(
                        peerId = it.id.value,
                        category = "discovery",
                        eventName = DiagnosticEventNames.PEER_DISCOVERED,
                        currentState = "available",
                        details = mapOf("peerName" to it.name)
                    )
                )
            }
            knownPeerIds.filter { it !in current }.forEach {
                CliDiagnostics.recorder.record(
                    DiagnosticRecord(
                        peerId = it,
                        category = "discovery",
                        eventName = DiagnosticEventNames.PEER_LOST,
                        currentState = "unavailable",
                        previousState = "available"
                    )
                )
            }
            knownPeerIds = current
        }
        .launchIn(scope)

    p2p.incomingSessions
        .onEach { session ->
            println("[incoming] from ${session.peer.consoleId}")
            registerSession(
                session,
                scope,
                sessions,
                wiredSessionIds,
                pendingFileOffers,
                inFlightOfferDecisions
            )
        }
        .launchIn(scope)

    // Stable discovery does not imply a live session: session removal must also
    // trigger the designated owner's mesh pass, as in the Android/Desktop UI samples.
    launchCliAutoMesh(scope, autoMesh, p2p.peers, p2p.sessions, p2p.localPeerId.value, pendingConnects) { peer ->
        System.err.println("[p2pkit] auto-mesh: initiating connect to ${peer.consoleId}")
        var admittedSession: P2pSession? = null
        try {
            CliDiagnostics.recorder.record(
                DiagnosticRecord(
                    peerId = peer.id.value,
                    connectionId = CliDiagnostics.connectionIdFor(peer.id.value),
                    category = "connection",
                    eventName = DiagnosticEventNames.CONNECTION_ATTEMPTED,
                    currentState = "connecting"
                )
            )
            val session = p2p.connect(peer)
            admittedSession = session
            registerSession(
                session,
                scope,
                sessions,
                wiredSessionIds,
                pendingFileOffers,
                inFlightOfferDecisions
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Throwable) {
            System.err.println(
                "[p2pkit WARN] auto-mesh connect to ${peer.consoleId} failed: ${SampleConsole.failure(failure)}"
            )
        }
        admittedSession
    }

    try {
        p2p.startAdvertising(); advertising.set(true)
        CliDiagnostics.recorder.record(
            DiagnosticRecord(
                category = "discovery",
                eventName = DiagnosticEventNames.DISCOVERY_STARTED,
                currentState = "advertising-active"
            )
        )
        p2p.startDiscovery();   discovering.set(true)
        println("Ready. Type 'help' for commands.")
        CliConsoleInput(System.`in`.bufferedReader()).use { reader ->
            repl(
                p2p,
                scope,
                sessions,
                pendingConnects,
                wiredSessionIds,
                pendingFileOffers,
                inFlightOfferDecisions,
                advertising,
                discovering,
                autoMesh,
                reader
            )
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Throwable) {
        System.err.println("CLI failed: ${SampleConsole.failure(e)}")
    } finally {
        // The shutdown hook cancels this coroutine; its finally still has to
        // await the existing collector/kit owner before final diagnostics close.
        withContext(NonCancellable) {
            println("Stopping…")
            rejectPendingOffers(pendingFileOffers, "receiver stopped")
            // Quiesce application collectors before stopping the kit so no
            // collector can race teardown and reopen resources (SAMPLE-38).
            scope.cancel()
            scope.coroutineContext[Job]?.join()
            inFlightOfferDecisions.clear()
            runCatchingCancellable { p2p.stop() }.onFailure {
                System.err.println("kit.stop() failed: ${SampleConsole.failure(it)}")
            }
            if (CliDiagnostics.recorder.summary().finalOutcome == null) {
                CliDiagnostics.complete(DiagnosticOutcome.CANCELLATION, "CLI terminated by operator")
            }
        }
    }
}

/** The CLI's mesh collector; the SDK session flow, not the asynchronous display map, owns liveness. */
@OptIn(DelicateCoroutinesApi::class)
internal fun launchCliAutoMesh(
    scope: CoroutineScope,
    autoMesh: StateFlow<Boolean>,
    peers: StateFlow<List<Peer>>,
    sessions: StateFlow<List<P2pSession>>,
    localPeerId: String,
    pendingConnects: CliPendingConnects,
    connect: suspend (Peer) -> P2pSession?
): Job = scope.launch {
    var previousInputs: Triple<Boolean, List<Peer>, List<P2pSession>>? = null
    var previousSessionPeerIds = emptySet<String>()
    val deferredSessionLosses = mutableSetOf<String>()
    combine(autoMesh, peers, sessions, pendingConnects.completions) { enabled, available, active, _ ->
        Triple(enabled, available, active)
    }
        .collect { inputs ->
            val (enabled, available, active) = inputs
            val inputsChanged = inputs != previousInputs
            previousInputs = inputs
            val sessionPeerIds = active.mapTo(mutableSetOf()) { it.peer.id.value }
            deferredSessionLosses += previousSessionPeerIds - sessionPeerIds
            deferredSessionLosses += pendingConnects.takeCompletedAdmissions()
            previousSessionPeerIds = sessionPeerIds
            deferredSessionLosses.retainAll(available.map { it.id.value })
            deferredSessionLosses.removeAll(sessionPeerIds)
            if (!enabled) return@collect
            for (peer in available) {
                if (peer.id.value in sessionPeerIds || localPeerId >= peer.id.value) continue
                // Completion alone never retries a failed dial. Only an SDK loss
                // deferred behind a shared pending owner needs that extra wakeup.
                if (!inputsChanged && peer.id.value !in deferredSessionLosses) continue
                if (sessions.value.any { it.peer.id == peer.id }) continue
                if (!pendingConnects.add(peer.id.value)) continue
                deferredSessionLosses.remove(peer.id.value)
                var admittedSession: P2pSession? = null
                val completed = AtomicBoolean(false)
                fun completeOnce() {
                    if (completed.compareAndSet(false, true)) {
                        pendingConnects.complete(peer.id.value, ownsMarker = true, admittedSession)
                    }
                }
                scope.launch(start = CoroutineStart.ATOMIC) {
                    try {
                        currentCoroutineContext().ensureActive()
                        // An operator toggle or SDK admission can win while this child is queued.
                        if (
                            autoMesh.value && peers.value.any { it.id == peer.id } &&
                            sessions.value.none { it.peer.id == peer.id }
                        ) {
                            admittedSession = connect(peer)
                        }
                    } finally {
                        completeOnce()
                    }
                }.invokeOnCompletion {
                    // Fallback in case dispatcher rejects dispatch before the atomic body starts.
                    completeOnce()
                }
            }
        }
}

private fun parseReconnect(arg: String?): ReconnectPolicy {
    if (arg == null) return ReconnectPolicy.Disabled
    val payload = arg.removePrefix("reconnect=")
    val parts = payload.split(',')
    if (parts.size != 2) {
        System.err.println("[p2pkit WARN] malformed reconnect argument: expected reconnect=<n>,<delayMs>")
        return ReconnectPolicy.Disabled
    }
    val attempts = parts[0].toIntOrNull()?.takeIf { it >= 1 }
    val delay = parts[1].toLongOrNull()?.takeIf { it >= 0L }
    if (attempts == null || delay == null) {
        System.err.println(
            "[p2pkit WARN] malformed reconnect argument: n must be positive; delayMs must be non-negative"
        )
        return ReconnectPolicy.Disabled
    }
    return ReconnectPolicy.Enabled(maxAttempts = attempts, retryDelayMillis = delay)
}

private fun ReconnectPolicy.describe(): String = when (this) {
    is ReconnectPolicy.Disabled -> "Disabled"
    is ReconnectPolicy.Enabled -> "Enabled(maxAttempts=$maxAttempts, retryDelayMillis=$retryDelayMillis)"
}

private suspend fun repl(
    p2p: P2pKit,
    scope: CoroutineScope,
    sessions: ConcurrentHashMap<String, P2pSession>,
    // Shared with the auto-mesh loop in main() so both paths consult the
    // same in-flight-connect set. Explicit pins bypass the output-dedup guard,
    // never the SDK's authentication check.
    pendingConnects: CliPendingConnects,
    // AUDIT-2026-06 (B-G9-samples-desktop-ios-10): shared wired-collector set,
    // see registerSession.
    wiredSessionIds: MutableSet<String>,
    pendingFileOffers: ConcurrentHashMap<SessionTransferKey, P2pFileOffer>,
    inFlightOfferDecisions: MutableSet<SessionTransferKey>,
    advertising: StateLatch,
    discovering: StateLatch,
    autoMesh: MutableStateFlow<Boolean>,
    reader: CliConsoleInput
) {
    val connectCommands = CliConnectCommands(
        kit = p2p,
        scope = scope,
        sessions = sessions,
        pendingConnects = pendingConnects,
        onAttempt = { peer ->
            CliDiagnostics.recorder.record(
                DiagnosticRecord(
                    peerId = peer.id.value,
                    connectionId = CliDiagnostics.connectionIdFor(peer.id.value),
                    category = "connection",
                    eventName = DiagnosticEventNames.CONNECTION_ATTEMPTED,
                    currentState = "connecting"
                )
            )
        },
        onConnected = { session ->
            registerSession(
                session,
                scope,
                sessions,
                wiredSessionIds,
                pendingFileOffers,
                inFlightOfferDecisions
            )
        }
    )
    while (true) {
        print("> ")
        System.out.flush()
        val rawLine = try {
            reader.readLine()
        } catch (_: CliInputTooLongException) {
            println("command rejected: maximum $CLI_MAX_INPUT_CHARS characters (input omitted)")
            continue
        }
        if (rawLine == null) {
            // EOF — Ctrl+D, pipe closed, or stdin redirected from a finished
            // file. Treat as graceful exit so the kit teardown still runs.
            println()
            println("(stdin closed — exiting)")
            return
        }
        val line = rawLine.trim()
        if (line.isEmpty()) continue

        val (cmd, arg) = line.split(' ', limit = 2).let {
            it[0] to (it.getOrNull(1)?.trim().orEmpty())
        }

        when (cmd) {
            "help" -> printHelp()

            "diag" -> {
                val parts = arg.split(Regex("\\s+")).filter { it.isNotBlank() }
                when (parts.firstOrNull()) {
                    null, "status" -> {
                        val summary = CliDiagnostics.recorder.summary(
                            selectedTransferId = CliDiagnostics.latestTransferId
                        )
                        println(
                            "diagnostics test=${summary.testId} session=${summary.testSessionId} " +
                                "role=${summary.role} events=${summary.eventCount} " +
                                "connection=${summary.connectionIds.lastOrNull() ?: "—"} " +
                                "transfer=${summary.transferIds.lastOrNull()?.let(SampleConsole::identifier) ?: "—"} " +
                                "state=${SampleConsole.stateLabel(summary.finalState)} " +
                                "outcome=${summary.finalOutcome ?: "pending"}"
                        )
                    }
                    "start" -> {
                        val testId = parts.getOrNull(1) ?: "PS-T05"
                        val session = parts.getOrNull(2)
                        val role = parts.getOrNull(3) ?: "both"
                        runCatching {
                            CliDiagnostics.startSession(testId, role, session) {
                                sessions.values.map { active ->
                                    CliDiagnosticConnectionSnapshot(
                                        sessionId = active.id,
                                        peerId = active.peer.id.value,
                                        state = active.state.value.toString()
                                    )
                                }
                            }
                            CliDiagnostics.recorder.record(
                                DiagnosticRecord(
                                    category = "test",
                                    eventName = DiagnosticEventNames.TEST_MODE_ACTIVATED,
                                    currentState = "enabled",
                                    details = mapOf("operatorCommand" to "diag start")
                                )
                            )
                            println("diagnostics started: session=${CliDiagnostics.recorder.activeSessionId}")
                        }.onFailure { println("diagnostics start failed: ${SampleConsole.failure(it)}") }
                    }
                    "export" -> {
                        runCatching { CliDiagnostics.export() }
                            .onSuccess { println("evidence exported: ${it.absolutePath}".sanitizedForTerminal()) }
                            .onFailure { println("evidence export failed: ${SampleConsole.failure(it)}") }
                    }
                    "fault" -> {
                        val faultType = parts.getOrNull(1)
                        if (faultType == null) {
                            println("usage: diag fault <type> [expected-effect]")
                        } else {
                            val expectedEffect = parts.drop(2).joinToString(" ").ifBlank { "unspecified" }
                            CliDiagnostics.recorder.record(
                                DiagnosticRecord(
                                    category = "fault",
                                    eventName = DiagnosticEventNames.FAULT_INJECTED,
                                    severity = dev.p2pkit.sample.diagnostics.DiagnosticSeverity.WARNING,
                                    currentState = "externally-injected",
                                    outcome = DiagnosticOutcome.INTERRUPTION,
                                    details = mapOf(
                                        "faultType" to faultType,
                                        "expectedEffect" to expectedEffect,
                                        "operatorDeclared" to "true",
                                        "productionBehaviorChanged" to "false"
                                    )
                                )
                            )
                            println("recorded external fault action: <recorded>")
                        }
                    }
                    "complete" -> {
                        val outcome = when (parts.getOrNull(1)?.lowercase()) {
                            "success" -> DiagnosticOutcome.SUCCESS
                            "failure" -> DiagnosticOutcome.FAILURE
                            "cancelled", "canceled" -> DiagnosticOutcome.CANCELLATION
                            "timeout" -> DiagnosticOutcome.TIMEOUT
                            "interrupted" -> DiagnosticOutcome.INTERRUPTION
                            "recovered" -> DiagnosticOutcome.RECOVERY
                            else -> null
                        }
                        if (outcome == null) {
                            println("usage: diag complete success|failure|cancelled|timeout|interrupted|recovered")
                        } else {
                            CliDiagnostics.complete(outcome, parts.drop(2).joinToString(" ").ifBlank { outcome.name })
                            println("diagnostics completed: ${outcome.name}")
                        }
                    }
                    "clear" -> CliDiagnostics.clearCommand(::println)
                    else -> println(CliDiagnostics.helpLine())
                }
            }

            "peers" -> {
                val peers = p2p.peers.value
                if (peers.isEmpty()) println("(no peers yet)") else peers.forEach(::printPeer)
            }

            "sessions" -> {
                if (sessions.isEmpty()) {
                    println("(no active sessions)")
                } else {
                    sessions.values.forEach {
                        println("  ${it.peer.consoleId}  state=${it.state.value}")
                    }
                }
            }

            "info", "state" -> printInfo(p2p, sessions, advertising, discovering, autoMesh)

            "pairing" -> printPairingInfo(p2p)

            "manual" -> {
                val manualParts = arg.trim().split(Regex("\\s+"), limit = 2)
                val endpoint = manualParts.getOrNull(0).orEmpty()
                val fingerprintText = manualParts.getOrNull(1).orEmpty()
                val expectedFingerprint = PeerFingerprint.parseOrNull(fingerprintText)
                if (expectedFingerprint == null) {
                    println("usage: manual <host>:<port> <full-p2f1-fingerprint>")
                    continue
                }
                // AUDIT-2026-06 (A-G9-samples-desktop-ios-18): the input used to
                // be split at the FIRST colon, which truncated IPv6 literals
                // (e.g. `fe80::1:9000`) at their first colon even though the
                // host check below claims IPv6 support. Split at the LAST colon
                // instead, and accept the unambiguous `[v6-literal]:port`
                // bracket form too.
                val sep = endpoint.lastIndexOf(':')
                val host = (if (sep >= 0) endpoint.substring(0, sep) else endpoint)
                    .trim()
                    .removeSurrounding("[", "]")
                val portToken = if (sep >= 0) endpoint.substring(sep + 1).trim() else null
                val port = portToken?.toIntOrNull()
                if (host.isEmpty()) {
                    println("usage: manual <host>:<port> <full-p2f1-fingerprint>  (host is empty)")
                    continue
                }
                if (port == null || port !in 1..65_535) {
                    println("usage: manual <host>:<port> <full-p2f1-fingerprint>  (port must be 1..65535)")
                    continue
                }
                // Light host-form sanity check — reject obvious garbage so the
                // user sees a useful message instead of waiting on a connect
                // timeout. Allows IPv4/IPv6 numerics and DNS hostnames.
                if (!host.all { it.isLetterOrDigit() || it in ".:_-%" }) {
                    println("manual: host contains invalid characters: <host omitted>")
                    continue
                }
                scope.launch {
                    @OptIn(ExperimentalP2pApi::class)
                    val synthetic = runCatchingCancellable {
                        p2p.networkProvisioning.createManualPeer(
                            host,
                            port,
                            expectedFingerprint
                        )
                    }
                        .getOrElse {
                            System.err.println("manual createManualPeer failed: ${SampleConsole.failure(it)}")
                            return@launch
                        }
                    runCatchingCancellable {
                        val session = p2p.connect(synthetic)
                        registerSession(
                            session,
                            scope,
                            sessions,
                            wiredSessionIds,
                            pendingFileOffers,
                            inFlightOfferDecisions
                        )
                        println("connected manual peer ${session.peer.consoleId}")
                    }.onFailure {
                        System.err.println("manual connect failed: ${SampleConsole.failure(it)}")
                    }
                }
            }

            "mesh" -> {
                when (arg) {
                    "on" -> {
                        autoMesh.value = true
                        println("auto-mesh on")
                    }
                    "off" -> {
                        autoMesh.value = false
                        println("auto-mesh off")
                    }
                    else -> println("usage: mesh on|off  (current: ${if (autoMesh.value) "on" else "off"})")
                }
            }

            "adv" -> {
                when (arg) {
                    "on"  -> scope.launch {
                        runCatchingCancellable { p2p.startAdvertising() }
                            .onSuccess { advertising.set(true); println("advertising on") }
                            .onFailure {
                                System.err.println("startAdvertising failed: ${SampleConsole.failure(it)}")
                            }
                    }
                    "off" -> scope.launch {
                        runCatchingCancellable { p2p.stopAdvertising() }
                            .onSuccess { advertising.set(false); println("advertising off") }
                            .onFailure {
                                System.err.println("stopAdvertising failed: ${SampleConsole.failure(it)}")
                            }
                    }
                    else  -> println("usage: adv on|off")
                }
            }

            "disc" -> {
                when (arg) {
                    "on"  -> scope.launch {
                        runCatchingCancellable { p2p.startDiscovery() }
                            .onSuccess { discovering.set(true); println("discovery on") }
                            .onFailure {
                                System.err.println("startDiscovery failed: ${SampleConsole.failure(it)}")
                            }
                    }
                    "off" -> scope.launch {
                        runCatchingCancellable { p2p.stopDiscovery() }
                            .onSuccess { discovering.set(false); println("discovery off") }
                            .onFailure {
                                System.err.println("stopDiscovery failed: ${SampleConsole.failure(it)}")
                            }
                    }
                    else  -> println("usage: disc on|off")
                }
            }

            "connect", "connect-pinned" -> connectCommands.execute(cmd, arg)

            "send" -> {
                if (arg.isEmpty()) {
                    println("usage: send <text>  (broadcasts to every active session)")
                    continue
                }
                val snapshot = sessions.values.toList()
                if (snapshot.isEmpty()) {
                    println("no active session; run `connect` first")
                    continue
                }
                val live = snapshot.filter { it.state.value == ConnectionState.Connected }
                if (live.isEmpty()) {
                    println("no Connected sessions (have ${snapshot.size} session(s) in " +
                        "non-Connected states: ${snapshot.joinToString { "${it.peer.consoleId}=${it.state.value}" }})")
                    continue
                }
                val skipped = snapshot - live.toSet()
                if (skipped.isNotEmpty()) {
                    val skippedPeers = skipped.joinToString { "${it.peer.consoleId}(${it.state.value})" }
                    println("skipping non-Connected: $skippedPeers")
                }
                val msg = P2pMessage.Text(arg)
                println(SampleConsole.sendingText(live.size, arg.toByteArray().size.toLong()))
                for (session in live) {
                    scope.launch {
                        CliDiagnostics.recorder.record(
                            DiagnosticRecord(
                                peerId = session.peer.id.value,
                                connectionId = CliDiagnostics.connectionIdFor(session.peer.id.value),
                                category = "metadata",
                                eventName = DiagnosticEventNames.METADATA_CREATED,
                                direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.SENT,
                                payloadSizeBytes = arg.toByteArray().size.toLong(),
                                details = mapOf("metadataKeys" to "")
                            )
                        )
                        runCatchingCancellable { session.send(msg) }
                            .onSuccess {
                                CliDiagnostics.recorder.record(
                                    DiagnosticRecord(
                                        peerId = session.peer.id.value,
                                        connectionId = CliDiagnostics.connectionIdFor(session.peer.id.value),
                                        category = "metadata",
                                        eventName = DiagnosticEventNames.METADATA_SENT,
                                        direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.SENT,
                                        payloadSizeBytes = arg.toByteArray().size.toLong(),
                                        outcome = DiagnosticOutcome.SUCCESS
                                    )
                                )
                            }
                            .onFailure {
                                CliDiagnostics.recorder.record(
                                    DiagnosticRecord(
                                        peerId = session.peer.id.value,
                                        connectionId = CliDiagnostics.connectionIdFor(session.peer.id.value),
                                        category = "metadata",
                                        eventName = DiagnosticEventNames.METADATA_REJECTED,
                                        severity = dev.p2pkit.sample.diagnostics.DiagnosticSeverity.ERROR,
                                        direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.SENT,
                                        payloadSizeBytes = arg.toByteArray().size.toLong(),
                                        outcome = DiagnosticOutcome.FAILURE,
                                        errorCode = it::class.simpleName,
                                        errorDescription = it.message
                                    )
                                )
                                System.err.println(
                                    "send to ${session.peer.consoleId} failed: ${SampleConsole.failure(it)}"
                                )
                            }
                    }
                }
            }

            "to" -> {
                val space = arg.indexOf(' ')
                if (space <= 0 || space == arg.length - 1) {
                    println("usage: to <peer-id-prefix-or-name> <text>")
                    continue
                }
                val target = arg.substring(0, space).trim()
                val text = arg.substring(space + 1).trim()
                if (text.isEmpty()) {
                    println("usage: to <peer-id-prefix-or-name> <text>")
                    continue
                }
                val sessionMatches = matchingSessions(sessions, target)
                if (sessionMatches.isEmpty()) {
                    println("no active session matching <selector omitted>")
                    continue
                }
                if (sessionMatches.size > 1) {
                    println("ambiguous session: ${sessionMatches.joinToString { it.peer.consoleId }}")
                    continue
                }
                val session = sessionMatches.single()
                if (session.state.value != ConnectionState.Connected) {
                    println(
                        "session with ${session.peer.consoleId} is not Connected " +
                            "(state=${session.state.value}) — send skipped"
                    )
                    continue
                }
                println(SampleConsole.sendingText(1, text.toByteArray().size.toLong()))
                CliDiagnostics.recorder.record(
                    DiagnosticRecord(
                        peerId = session.peer.id.value,
                        connectionId = CliDiagnostics.connectionIdFor(session.peer.id.value),
                        category = "metadata",
                        eventName = DiagnosticEventNames.METADATA_CREATED,
                        direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.SENT,
                        payloadSizeBytes = text.toByteArray().size.toLong(),
                        details = mapOf("metadataKeys" to "")
                    )
                )
                scope.launch {
                    runCatchingCancellable { session.send(P2pMessage.Text(text)) }
                        .onSuccess {
                            CliDiagnostics.recorder.record(
                                DiagnosticRecord(
                                    peerId = session.peer.id.value,
                                    connectionId = CliDiagnostics.connectionIdFor(session.peer.id.value),
                                    category = "metadata",
                                    eventName = DiagnosticEventNames.METADATA_SENT,
                                    direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.SENT,
                                    payloadSizeBytes = text.toByteArray().size.toLong(),
                                    outcome = DiagnosticOutcome.SUCCESS
                                )
                            )
                        }
                        .onFailure {
                            CliDiagnostics.recorder.record(
                                DiagnosticRecord(
                                    peerId = session.peer.id.value,
                                    connectionId = CliDiagnostics.connectionIdFor(session.peer.id.value),
                                    category = "metadata",
                                    eventName = DiagnosticEventNames.METADATA_REJECTED,
                                    severity = dev.p2pkit.sample.diagnostics.DiagnosticSeverity.ERROR,
                                    direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.SENT,
                                    payloadSizeBytes = text.toByteArray().size.toLong(),
                                    outcome = DiagnosticOutcome.FAILURE,
                                    errorCode = it::class.simpleName,
                                    errorDescription = it.message
                                )
                            )
                            System.err.println(
                                "send to ${session.peer.consoleId} failed: ${SampleConsole.failure(it)}"
                            )
                        }
                }
            }

            "close" -> {
                if (arg.isEmpty()) {
                    println("usage: close <peer-id-prefix-or-name>")
                    continue
                }
                val sessionMatches = matchingSessions(sessions, arg)
                if (sessionMatches.isEmpty()) {
                    println("no active session matching <input omitted>")
                    continue
                }
                if (sessionMatches.size > 1) {
                    println("ambiguous session <input omitted>: ${sessionMatches.joinToString { it.peer.consoleId }}")
                    continue
                }
                val session = sessionMatches.single()
                scope.launch {
                    runCatchingCancellable { session.close() }
                        .onSuccess {
                            sessions.remove(session.peer.id.value, session)
                            println("closed session with ${session.peer.consoleId}")
                        }
                        .onFailure {
                            System.err.println(
                                "close ${session.peer.consoleId} failed: ${SampleConsole.failure(it)}"
                            )
                        }
                }
            }

            "sendfile" -> {
                val space = arg.indexOf(' ')
                if (space <= 0 || space == arg.length - 1) {
                    println("usage: sendfile <peer-id-prefix-or-name> <path>")
                    continue
                }
                val target = arg.substring(0, space).trim()
                val rawPath = arg.substring(space + 1).trim().trim('"')
                if (rawPath.isEmpty()) {
                    println("usage: sendfile <peer-id-prefix-or-name> <path>")
                    continue
                }
                val file = File(rawPath)
                if (!file.exists() || !file.isFile) {
                    println("file not found or not a regular file: <selected file>")
                    continue
                }
                if (!file.canRead()) {
                    println("file is not readable (check permissions): <selected file>")
                    continue
                }
                if (file.length() == 0L) {
                    println("file is empty (0 bytes), nothing to send: <selected file>")
                    continue
                }
                val sessionMatches = matchingSessions(sessions, target)
                if (sessionMatches.isEmpty()) {
                    println("no active session matching <selector omitted>")
                    continue
                }
                if (sessionMatches.size > 1) {
                    println("ambiguous session: ${sessionMatches.joinToString { it.peer.consoleId }}")
                    continue
                }
                val session = sessionMatches.single()
                if (session.state.value != ConnectionState.Connected) {
                    println(
                        "session with ${session.peer.consoleId} is not Connected " +
                            "(state=${session.state.value}) — sendfile skipped"
                    )
                    continue
                }
                println("[file -> ${session.peer.consoleId}] sending <selected file> (${file.length()}B)")
                scope.launch { sendSelectedFile(session, file, scope) }
            }

            "offers" -> {
                val offers = pendingFileOffers.entries.sortedBy { it.key.stableId }
                if (offers.isEmpty()) {
                    println("(no pending file offers)")
                } else {
                    // Explicit consent UI, not an automatic log: operators need the offered filename.
                    offers.forEach { (key, offer) ->
                        println(
                            "  ${SampleConsole.identifier(offer.id)}  ${offer.name.sanitizedForTerminal()} " +
                                "(${offer.sizeBytes}B) from ${offer.peer.consoleId} " +
                                "selector=${key.consoleSelector}"
                        )
                    }
                }
            }

            "accept", "reject" -> {
                if (arg.isEmpty()) {
                    println("usage: $cmd <offer-id-prefix-or-selector>")
                    continue
                }
                val matches = matchingOfferKeys(pendingFileOffers.keys, arg)
                if (matches.isEmpty()) {
                    println("no pending file offer matching <input omitted>")
                    continue
                }
                if (matches.size > 1) {
                    println("ambiguous offer id <input omitted>; use a full selector from `offers`: " +
                        matches.joinToString { it.consoleSelector })
                    continue
                }
                val key = matches.single()
                if (!inFlightOfferDecisions.add(key)) {
                    println("decision already in flight for offer ${SampleConsole.identifier(key.transferId)}")
                    continue
                }
                val offer = pendingFileOffers[key]
                if (offer == null || !pendingFileOffers.remove(key, offer)) {
                    inFlightOfferDecisions.remove(key)
                    println("offer ${SampleConsole.identifier(key.transferId)} is no longer pending")
                    continue
                }
                val released = AtomicBoolean(false)
                fun releaseDecision() {
                    if (released.compareAndSet(false, true)) {
                        inFlightOfferDecisions.remove(key)
                    }
                }
                scope.launch {
                    try {
                        if (cmd == "accept") {
                            acceptIncomingFile(offer, key.sessionId)
                        } else {
                            runCatchingCancellable { offer.reject("rejected by receiver") }
                                .onSuccess {
                                    CliDiagnostics.transfer(
                                        peerId = offer.peer.id.value,
                                        transferId = offer.id,
                                        sessionId = key.sessionId,
                                        eventName = DiagnosticEventNames.TRANSFER_OFFER_REJECTED,
                                        state = "Rejected",
                                        size = offer.sizeBytes,
                                        direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED,
                                        outcome = DiagnosticOutcome.CANCELLATION,
                                        details = mapOf("reason" to "operator rejected")
                                    )
                                    println(
                                        "[file <- ${offer.peer.consoleId}] " +
                                            "rejected <file>"
                                    )
                                }
                                .onFailure {
                                    System.err.println(
                                        "[file <- ${offer.peer.consoleId}] " +
                                            "reject failed: ${SampleConsole.failure(it)}"
                                    )
                                }
                        }
                    } finally {
                        releaseDecision()
                    }
                }.invokeOnCompletion { releaseDecision() }
            }

            "quit", "exit" -> return

            else -> println("unknown command <input omitted> — type `help`")
        }
    }
}

private suspend fun printInfo(
    p2p: P2pKit,
    sessions: ConcurrentHashMap<String, P2pSession>,
    advertising: StateLatch,
    discovering: StateLatch,
    autoMesh: MutableStateFlow<Boolean>
) {
    println("---")
    println("appId            ${SampleConsole.identifier(p2p.appId.value)}")
    println("deviceName       <omitted>")
    println("localPeerId      ${SampleConsole.identifier(p2p.localPeerId.value)}")
    println("kit state        ${p2p.state.value::class.simpleName}")
    println("advertising      ${advertising.value()}")
    println("discovering      ${discovering.value()}")
    println("auto-mesh        ${autoMesh.value}")
    println("peers known      ${p2p.peers.value.size}")
    println("active sessions  ${sessions.size}")
    printPairingInfo(p2p)
    // Explicit operator UI: `info` intentionally reveals local endpoints for manual dialing.
    // Do not copy this output into shared diagnostics; automatic logs omit addresses.
    // printInfo is suspend and called from the suspend repl(); calling the
    // suspend API directly avoids a runBlocking nested inside the REPL's
    // outer runBlocking (AUDIT-2026-06 fix).
    val info = p2p.networkProvisioning.getManualConnectionInfo()
    if (info != null) {
        println("manual host(s)   ${info.hostAddresses.joinToString(", ")}".sanitizedForTerminal())
        println("manual port      ${info.port}")
    } else {
        println("manual info      (none — provisioning not configured or no LAN port)")
    }
    println("---")
}

private fun printHelp() {
    println(
        """
        Commands:
          peers                              — list discovered peers
          sessions                           — list active sessions
          info | state                       — local identity + kit/adv/disc/mesh state + counts
          adv on | adv off                   — toggle advertising
          disc on | disc off                 — toggle discovery
          mesh on | mesh off                 — toggle auto-mesh (auto-connect to discovered peers)
          connect <id-or-name>               — open a session
          pairing                            — display local pairing QR and full fingerprint
          connect-pinned <peer-alias> <QR>   — pin a discovered peer with its trusted full QR
          send <text>                        — broadcast to every active session (room)
          to <id-or-name> <text>             — send to one peer
          manual <host>:<port> <full-p2f1-fingerprint>
                                             — connect by IP with an out-of-band pin, no mDNS needed
          sendfile <id-or-name> <path>       — stream a file from disk to one peer
          offers                              — list incoming file offers awaiting consent
          accept <offer-id-prefix-or-selector>            — accept an offer within local storage limits
          reject <offer-id-prefix-or-selector>            — reject an incoming offer
          close <id-or-name>                 — close a session
          diag                               — diagnostic status
          diag start <TEST-ID> [session] [role]
                                             — start/correlate a test session
          diag export                        — write JSONL/text/summary evidence ZIP
          diag fault <type> [expected-effect]
                                             — timestamp an externally injected fault
          diag complete <outcome>             — record final test result
          diag clear                          — clear only the active session
          help                               — show this list
          quit | exit                        — stop and exit

        Incoming file offers require an explicit accept or reject command.
        Commands are limited to $CLI_MAX_INPUT_CHARS characters; oversized lines are discarded in full.
        Accepted files are limited to 50 MiB, preserve 1 MiB of free space,
        and are saved below ~/.p2pkit/incoming/<sender-name>/.
        A " (n)" suffix is appended when the name is already taken.
        """.trimIndent()
    )
}

private fun printPeer(peer: Peer) {
    println("  ${peer.consoleId}  [${peer.platform}]")
}

private fun matchingSessions(
    sessions: ConcurrentHashMap<String, P2pSession>,
    query: String
): List<P2pSession> = sessions.values.filter { matches(it.peer, query) }

internal fun matches(peer: Peer, query: String): Boolean =
    peer.id.value.startsWith(query) || peer.name.equals(query, ignoreCase = true) ||
        peer.consoleId.startsWith(query)

/**
 * Single registration path for every session the CLI obtains (incoming,
 * auto-mesh, `connect`, `manual`): stores it in the local map, wires the
 * message/file collectors once, and watches state until terminal.
 *
 * AUDIT-2026-06 (B-G9-samples-desktop-ios-10): `p2p.connect()` is idempotent
 * and returns the SAME session instance while one is already in flight
 * (Connecting/Handshaking/Reconnecting). Wiring collectors a second time on
 * that instance made every subsequent message and state change print twice
 * for the rest of the run; [wiredSessionIds] makes wiring once-per-session-id
 * (ids are unique per session instance, so a replacement session for the same
 * peer still gets wired).
 *
 * AUDIT-2026-06 (A-G9-samples-desktop-ios-14): entries used to leave the
 * sessions map only via the user `close` command, so a session that reached
 * Closed/Failed (peer restart, network drop, reconnect exhausted) stayed in
 * the map forever — auto-mesh's containsKey guard then skipped the peer for
 * good and `sessions`/`send` kept reporting the dead session. The state
 * watcher below prunes the entry on terminal state. The two-arg remove is
 * identity-checked so a newer session already stored for the same peer is
 * never evicted. A registration owns both hot-flow collectors as children;
 * terminal state or outer cancellation retires the entire registration,
 * including the file-offer collector's session-key cleanup.
 */
internal fun registerSession(
    session: P2pSession,
    scope: CoroutineScope,
    sessions: ConcurrentHashMap<String, P2pSession>,
    wiredSessionIds: MutableSet<String>,
    pendingFileOffers: ConcurrentHashMap<SessionTransferKey, P2pFileOffer>,
    inFlightOfferDecisions: MutableSet<SessionTransferKey> = ConcurrentHashMap.newKeySet(),
) {
    // Publish the snapshot source and its diagnostic owner atomically with `diag start`.
    synchronized(CliDiagnostics) {
        if (!scope.isActive) return
        val initialState = session.state.value
        if (initialState == ConnectionState.Closed || initialState == ConnectionState.Failed) {
            // A late acquisition must not republish a retired session over its replacement.
            CliDiagnostics.connection(session.id, session.peer.id.value, initialState.toString())
            return
        }
        if (!wiredSessionIds.add(session.id)) return // do not republish an older duplicate either
        sessions[session.peer.id.value] = session
        CliDiagnostics.registerConnection(
            sessionId = session.id,
            peerId = session.peer.id.value,
            state = initialState.toString()
        )
    }
    // Enter finally before dispatch: cancellation after publication must not strand its marker.
    // This adds no dispatch hop before wireIncoming schedules the receive subscriptions.
    scope.launch(start = CoroutineStart.UNDISPATCHED) {
        try {
            supervisorScope {
                try {
                    wireIncoming(session, this, pendingFileOffers, inFlightOfferDecisions)
                    var previous: String? = session.state.value.toString()
                    session.state.first { st ->
                        println("[state] ${session.peer.consoleId} -> $st")
                        CliDiagnostics.connection(
                            sessionId = session.id,
                            peerId = session.peer.id.value,
                            state = st.toString(),
                            previous = previous
                        )
                        previous = st.toString()
                        st == ConnectionState.Closed || st == ConnectionState.Failed
                    }
                } finally {
                    coroutineContext.cancelChildren()
                }
            }
        } finally {
            // The supervised collectors have finished, so their offer cleanup cannot race rewiring.
            synchronized(CliDiagnostics) {
                sessions.remove(session.peer.id.value, session)
                wiredSessionIds.remove(session.id)
            }
        }
    }
}

internal fun wireIncoming(
    session: P2pSession,
    scope: CoroutineScope,
    pendingFileOffers: ConcurrentHashMap<SessionTransferKey, P2pFileOffer>,
    inFlightOfferDecisions: MutableSet<SessionTransferKey> = ConcurrentHashMap.newKeySet(),
) {
    session.incoming
        .onEach { msg ->
            val payloadSize = when (msg) {
                is P2pMessage.Text -> msg.value.toByteArray().size.toLong()
                is P2pMessage.Binary -> msg.bytes.size.toLong()
            }
            val metadataKeys = when (msg) {
                is P2pMessage.Text -> msg.metadata.keys
                is P2pMessage.Binary -> msg.metadata.keys
            }.sorted().joinToString(",")
            CliDiagnostics.recorder.record(
                DiagnosticRecord(
                    peerId = session.peer.id.value,
                    connectionId = CliDiagnostics.connectionIdFor(session.peer.id.value),
                    category = "metadata",
                    eventName = DiagnosticEventNames.METADATA_RECEIVED,
                    direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED,
                    payloadSizeBytes = payloadSize,
                    details = mapOf("metadataKeys" to metadataKeys)
                )
            )
            CliDiagnostics.recorder.record(
                DiagnosticRecord(
                    peerId = session.peer.id.value,
                    connectionId = CliDiagnostics.connectionIdFor(session.peer.id.value),
                    category = "metadata",
                    eventName = DiagnosticEventNames.METADATA_VALIDATED,
                    direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED,
                    payloadSizeBytes = payloadSize,
                    outcome = DiagnosticOutcome.SUCCESS,
                    details = mapOf("authenticated" to "true", "metadataKeys" to metadataKeys)
                )
            )
            println(SampleConsole.received(session.peer.id.value, msg is P2pMessage.Text, payloadSize))
        }
        .launchIn(scope)
    scope.launch {
        var previousKeys: Set<SessionTransferKey> = emptySet()
        try {
            session.pendingFileOffers.collect { offers ->
                val currentKeys = offers.mapTo(mutableSetOf()) { SessionTransferKey(session.id, it.id) }
                (previousKeys - currentKeys).forEach(pendingFileOffers::remove)
                for (offer in offers) {
                    val key = SessionTransferKey(session.id, offer.id)
                    if (key in inFlightOfferDecisions) continue
                    if (pendingFileOffers.putIfAbsent(key, offer) == null) {
                        if (key in inFlightOfferDecisions) {
                            pendingFileOffers.remove(key, offer)
                            continue
                        }
                        CliDiagnostics.transfer(
                            peerId = session.peer.id.value,
                            transferId = offer.id,
                            sessionId = session.id,
                            eventName = DiagnosticEventNames.TRANSFER_OFFER_RECEIVED,
                            state = "Offered",
                            size = offer.sizeBytes,
                            direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED
                        )
                        println(
                            "[file <- ${session.peer.consoleId}] offered " +
                                "<file> (${offer.sizeBytes}B), " +
                                "id=${SampleConsole.identifier(offer.id)}…; use `accept ${key.consoleSelector}` or " +
                                "`reject ${key.consoleSelector}`"
                        )
                    }
                }
                previousKeys = currentKeys
            }
        } finally {
            previousKeys.forEach(pendingFileOffers::remove)
        }
    }
}

/** Handle the selected file after REPL validation; later open/read races still need a handled failure. */
internal suspend fun sendSelectedFile(session: P2pSession, file: File, scope: CoroutineScope) {
    val sourceDigest = readSampleFileDiagnostic { testFileSha256(file) }.getOrElse {
        System.err.println("sendfile preparation failed: ${SampleConsole.failure(it)}")
        return
    }
    CliDiagnostics.recorder.record(
        DiagnosticRecord(
            peerId = session.peer.id.value,
            connectionId = CliDiagnostics.connectionIdFor(session.peer.id.value),
            category = "file",
            eventName = DiagnosticEventNames.FILE_SELECTED,
            payloadSizeBytes = file.length(),
            details = mapOf("filename" to file.name, "mimeType" to "test-fixture")
        )
    )
    println("[file -> ${session.peer.consoleId}] sha256=$sourceDigest")
    runCatchingCancellable { session.sendFile(file) }
        .onSuccess { transfer ->
            CliDiagnostics.transfer(
                peerId = session.peer.id.value,
                transferId = transfer.id,
                sessionId = session.id,
                eventName = DiagnosticEventNames.TRANSFER_PREPARED,
                state = transfer.state.value.toString(),
                size = transfer.sizeBytes,
                direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.SENT
            )
            CliDiagnostics.fileHash(
                session.peer.id.value,
                transfer.id,
                file.length(),
                sourceDigest,
                receiver = false,
                sessionId = session.id
            )
            scope.launch {
                transfer.state.first { st ->
                    // Peer rejection/error text belongs in neither console nor scrollback.
                    println("[file -> ${session.peer.consoleId}] ${SampleConsole.transferState(st)}")
                    CliDiagnostics.transfer(
                        peerId = session.peer.id.value,
                        transferId = transfer.id,
                        sessionId = session.id,
                        eventName = when (st) {
                            is FileTransferState.Completed -> DiagnosticEventNames.TRANSFER_COMPLETED
                            is FileTransferState.Failed -> DiagnosticEventNames.TRANSFER_FAILED
                            is FileTransferState.Cancelled -> DiagnosticEventNames.TRANSFER_CANCELLED
                            is FileTransferState.Rejected -> DiagnosticEventNames.TRANSFER_OFFER_REJECTED
                            else -> DiagnosticEventNames.TRANSFER_PROGRESS
                        },
                        state = st.toString(),
                        size = transfer.bytesTransferred.value,
                        outcome = when (st) {
                            is FileTransferState.Completed -> DiagnosticOutcome.SUCCESS
                            is FileTransferState.Failed -> DiagnosticOutcome.FAILURE
                            is FileTransferState.Cancelled -> DiagnosticOutcome.CANCELLATION
                            is FileTransferState.Rejected -> DiagnosticOutcome.CANCELLATION
                            else -> null
                        },
                        error = (st as? FileTransferState.Failed)?.error
                    )
                    st is FileTransferState.Completed ||
                        st is FileTransferState.Failed ||
                        st is FileTransferState.Cancelled ||
                        st is FileTransferState.Rejected
                }
            }
        }
        .onFailure {
            System.err.println("sendfile failed: ${SampleConsole.failure(it)}")
        }
}

private const val MAX_INCOMING_FILE_BYTES: Long = 50L * 1024L * 1024L
private const val REQUIRED_FREE_SPACE_RESERVE_BYTES: Long = 1024L * 1024L

internal suspend fun acceptIncomingFile(
    offer: P2pFileOffer,
    sessionId: String,
    homeDir: File = File(System.getProperty("user.home") ?: "."),
    prepareDestination: (File) -> FileTransferDestination = ::reservedFileDestination
) {
    val peerName = offer.peer.consoleId
    val fileName = SampleConsole.identifier(offer.id)
    if (offer.sizeBytes < 0L || offer.sizeBytes > MAX_INCOMING_FILE_BYTES) {
        runCatchingCancellable { offer.reject("file exceeds receiver limit") }
        CliDiagnostics.transfer(
            peerId = offer.peer.id.value,
            transferId = offer.id,
            sessionId = sessionId,
            eventName = DiagnosticEventNames.TRANSFER_OFFER_REJECTED,
            state = "Rejected",
            size = offer.sizeBytes,
            direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED,
            outcome = DiagnosticOutcome.CANCELLATION,
            details = mapOf("reason" to "receiver quota")
        )
        System.err.println(
            "[file <- $peerName] rejected $fileName: size ${offer.sizeBytes}B is outside " +
                "the 0..$MAX_INCOMING_FILE_BYTES byte limit"
        )
        return
    }

    val requiredBytes = offer.sizeBytes + REQUIRED_FREE_SPACE_RESERVE_BYTES
    if (homeDir.usableSpace < requiredBytes) {
        runCatchingCancellable { offer.reject("insufficient receiver storage") }
        CliDiagnostics.transfer(
            peerId = offer.peer.id.value,
            transferId = offer.id,
            sessionId = sessionId,
            eventName = DiagnosticEventNames.TRANSFER_OFFER_REJECTED,
            state = "Rejected",
            size = offer.sizeBytes,
            direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED,
            outcome = DiagnosticOutcome.CANCELLATION,
            details = mapOf("reason" to "storage")
        )
        System.err.println(
            "[file <- $peerName] rejected $fileName: ${homeDir.usableSpace}B usable, " +
                "$requiredBytes B required"
        )
        return
    }

    val saveDir = File(File(homeDir, ".p2pkit"), "incoming/${sanitizeName(offer.peer.name)}")
    if (!saveDir.isDirectory && !saveDir.mkdirs()) {
        runCatchingCancellable { offer.reject("cannot create destination directory") }
        System.err.println("[file <- $peerName] cannot create <app-private directory>")
        return
    }
    runCatching { cleanupStaleTransferPartsOnce(saveDir) }.getOrElse { error ->
        runCatchingCancellable { offer.reject("cannot clean stale destination parts") }
        System.err.println(
            "[file <- $peerName] stale-part cleanup failed: ${SampleConsole.failure(error)}"
        )
        return
    }

    // AUDIT-2026-06 (A-G9-samples-desktop-ios-19): atomically claim a unique
    // destination only after the operator consents and storage checks pass.
    val saveFile = runCatching { uniqueSaveFile(saveDir, sanitizeName(offer.name)) }
        .getOrElse { error ->
            runCatchingCancellable { offer.reject("cannot claim destination") }
            System.err.println(
                "[file <- $peerName] destination claim failed: ${SampleConsole.failure(error)}"
            )
            return
        }
    val destination = runCatching { prepareDestination(saveFile) }.getOrElse { error ->
        runCatching { saveFile.delete() }
        runCatchingCancellable { offer.reject("cannot prepare destination") }
        System.err.println("[file <- $peerName] destination failed: ${SampleConsole.failure(error)}")
        return
    }
    recordTemporaryFileEvent(
        peerId = offer.peer.id.value,
        transferId = offer.id,
        sessionId = sessionId,
        eventName = DiagnosticEventNames.TEMP_FILE_CREATED,
        state = "prepared"
    )
    val transfer = try {
        offer.accept(destination)
    } catch (cancelled: CancellationException) {
        val cleanup = withContext(NonCancellable) { runCatching { destination.abort(null) } }
        recordTemporaryFileEvent(
            peerId = offer.peer.id.value,
            transferId = offer.id,
            sessionId = sessionId,
            eventName = DiagnosticEventNames.TEMP_FILE_CLEANED,
            state = if (cleanup.isSuccess) "aborted" else "cleanup-failed",
            outcome = if (cleanup.isSuccess) DiagnosticOutcome.SUCCESS else DiagnosticOutcome.FAILURE,
            error = cleanup.exceptionOrNull()
        )
        throw cancelled
    } catch (error: Throwable) {
        val cleanup = withContext(NonCancellable) {
            val result = runCatching { destination.abort(null) }
            runCatching { offer.reject("accept failed on receiver") }
            result
        }
        recordTemporaryFileEvent(
            peerId = offer.peer.id.value,
            transferId = offer.id,
            sessionId = sessionId,
            eventName = DiagnosticEventNames.TEMP_FILE_CLEANED,
            state = if (cleanup.isSuccess) "aborted" else "cleanup-failed",
            outcome = if (cleanup.isSuccess) DiagnosticOutcome.SUCCESS else DiagnosticOutcome.FAILURE,
            error = cleanup.exceptionOrNull()
        )
        System.err.println("[file <- $peerName] accept failed: ${SampleConsole.failure(error)}")
        return
    }
    CliDiagnostics.transfer(
        peerId = offer.peer.id.value,
        transferId = transfer.id,
        sessionId = sessionId,
        eventName = DiagnosticEventNames.TRANSFER_OFFER_ACCEPTED,
        state = "Accepted",
        size = transfer.sizeBytes,
        direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED
    )
    println("[file <- $peerName] accepting $fileName (${offer.sizeBytes}B) -> <app-private destination>")
    var completed = false
    try {
        transfer.state.first { state ->
            println("[file <- $peerName $fileName] ${SampleConsole.transferState(state)}")
            when (state) {
                is FileTransferState.Completed -> {
                    completed = true
                    reportCommittedFile(transfer, sessionId, saveFile)
                    true
                }
                is FileTransferState.Failed,
                is FileTransferState.Cancelled,
                is FileTransferState.Rejected -> {
                    CliDiagnostics.transfer(
                        peerId = offer.peer.id.value,
                        transferId = transfer.id,
                        sessionId = sessionId,
                        eventName = when (state) {
                            is FileTransferState.Failed -> DiagnosticEventNames.TRANSFER_FAILED
                            is FileTransferState.Cancelled -> DiagnosticEventNames.TRANSFER_CANCELLED
                            else -> DiagnosticEventNames.TRANSFER_OFFER_REJECTED
                        },
                        state = state.toString(),
                        size = transfer.bytesTransferred.value,
                        direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED,
                        outcome = when (state) {
                            is FileTransferState.Failed -> DiagnosticOutcome.FAILURE
                            is FileTransferState.Cancelled -> DiagnosticOutcome.CANCELLATION
                            else -> DiagnosticOutcome.CANCELLATION
                        },
                        error = (state as? FileTransferState.Failed)?.error
                    )
                    true
                }
                else -> false
            }
        }
    } finally {
        withContext(NonCancellable) {
            if (completed) {
                recordTemporaryFileEvent(
                    peerId = offer.peer.id.value,
                    transferId = transfer.id,
                    sessionId = sessionId,
                    eventName = DiagnosticEventNames.TEMP_FILE_CLEANED,
                    state = "promoted",
                    outcome = DiagnosticOutcome.SUCCESS
                )
            }
        }
    }
}

/** Optional post-commit evidence; never owns or deletes the already-published destination. */
internal suspend fun reportCommittedFile(transfer: P2pFileTransfer, sessionId: String, saveFile: File) {
    val peerName = transfer.peer.consoleId
    val fileName = SampleConsole.identifier(transfer.id)
    CliDiagnostics.transfer(
        peerId = transfer.peer.id.value,
        transferId = transfer.id,
        sessionId = sessionId,
        eventName = DiagnosticEventNames.TRANSFER_DURABLE_COMMITTED,
        state = "Completed",
        size = transfer.sizeBytes,
        direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED,
        outcome = DiagnosticOutcome.SUCCESS,
        details = mapOf("durable" to "true")
    )
    // The SDK's commit is authoritative; this optional diagnostic
    // reread can fail after publication without invalidating it.
    val digest = readSampleFileDiagnostic { testFileSha256(saveFile) }.getOrElse {
        System.err.println(
            "[file <- $peerName $fileName] committed; diagnostic hash unavailable: " +
                SampleConsole.failure(it)
        )
        null
    }
    if (digest != null) {
        CliDiagnostics.fileHash(
            transfer.peer.id.value,
            transfer.id,
            transfer.sizeBytes,
            digest,
            receiver = true,
            sessionId = sessionId
        )
        println("[file <- $peerName $fileName] durable sha256=$digest")
    }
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
    CliDiagnostics.recorder.record(
        DiagnosticRecord(
            peerId = peerId,
            connectionId = CliDiagnostics.transferConnectionId(peerId, sessionId, transferId),
            sdkSessionId = sessionId,
            transferId = transferId,
            category = "storage",
            eventName = eventName,
            severity = if (error == null) {
                dev.p2pkit.sample.diagnostics.DiagnosticSeverity.INFO
            } else {
                dev.p2pkit.sample.diagnostics.DiagnosticSeverity.ERROR
            },
            currentState = state,
            direction = dev.p2pkit.sample.diagnostics.DiagnosticDirection.RECEIVED,
            outcome = outcome,
            errorCode = error?.let { it::class.simpleName },
            errorDescription = error?.message,
            details = mapOf("location" to "app-private", "contentsExported" to "false")
        )
    )
}

private suspend fun rejectPendingOffers(
    pendingFileOffers: ConcurrentHashMap<SessionTransferKey, P2pFileOffer>,
    reason: String,
) {
    pendingFileOffers.entries.toList().forEach { (key, offer) ->
        if (pendingFileOffers.remove(key, offer)) {
            runCatchingCancellable { offer.reject(reason) }
        }
    }
}

internal inline fun <T> runCatchingCancellable(block: () -> T): Result<T> = try {
    Result.success(block())
} catch (e: CancellationException) {
    throw e
} catch (t: Throwable) {
    Result.failure(t)
}

private fun sanitizeName(raw: String): String {
    // Strip path separators and the few characters that are illegal on
    // Windows; everything else (spaces, unicode, dots) is fine for the sample.
    // AUDIT-2026-06 (B-G9-samples-desktop-ios-11): also drop ISO control
    // characters so a remote-supplied name can't smuggle terminal escape
    // sequences into the saved filename (and into the printed save path).
    val cleaned = raw.filterNot { it.isISOControl() }
        .replace(Regex("""[\\/:*?"<>|]"""), "_")
        .trim()
    return cleaned.takeUnless { it.isEmpty() || it == "." || it == ".." } ?: "untitled"
}

// AUDIT-2026-06 (B-G9-samples-desktop-ios-11): peer names (from mDNS TXT /
// HELLO, unvalidated by the SDK) and filenames are remote-controlled.
// Printing them verbatim let a hostile LAN peer embed ANSI/OSC escape
// sequences that rewrite, hide, or spoof lines on the operator's terminal
// (e.g. a fake "[file …] Completed" line). Strip ISO control characters
// before any remote-controlled string reaches stdout/stderr.
// Injection defence only: this does NOT redact private content.
internal fun String.sanitizedForTerminal(): String = filterNot { it.isISOControl() }

// AUDIT-2026-06 (A-G9-samples-desktop-ios-19): pick a destination no other
// transfer is writing to. createNewFile() atomically claims the name, so a
// repeated offer with the same name lands in "<base> (n)<ext>" instead of
// truncating the previous copy, and two concurrent same-named offers can
// never open two transfers onto the same path. The reserved destination
// wrapper removes this sample-owned placeholder if the transfer aborts.
private fun uniqueSaveFile(dir: File, sanitizedName: String): File {
    val safeName = sanitizedName
        .filterNot { it.isISOControl() }
        .replace(Regex("""[\\/:*?"<>|]"""), "_")
        .trim()
        .takeUnless { it.isEmpty() || it == "." || it == ".." }
        ?: "untitled"
    val dot = safeName.lastIndexOf('.')
    val base = if (dot > 0) safeName.substring(0, dot) else safeName
    val ext = if (dot > 0) safeName.substring(dot) else ""
    for (n in 0..10_000) {
        val candidate = if (n == 0) File(dir, safeName) else File(dir, "$base ($n)$ext")
        try {
            if (candidate.createNewFile()) return candidate
        } catch (error: Exception) {
            throw java.io.IOException("cannot claim destination ${candidate.absolutePath}", error)
        }
    }
    throw java.io.IOException("destination namespace exhausted for '$safeName'")
}

internal object StdErrLogger : P2pLogger by SampleConsoleLogger({ level, line ->
    if (level != "D") System.err.println("[p2pkit $level] $line")
})

/**
 * Simple atomic flag used to mirror the user's start/stop intent for
 * advertising and discovery, since the SDK doesn't expose those flags
 * directly (start/stop are commands, not observable state).
 */
private class StateLatch {
    @Volatile private var on = false
    fun set(value: Boolean) { on = value }
    fun value(): Boolean = on
}
