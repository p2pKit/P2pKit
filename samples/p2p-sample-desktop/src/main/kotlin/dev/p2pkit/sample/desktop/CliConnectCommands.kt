package dev.p2pkit.sample.desktop

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.Peer
import dev.p2pkit.sample.diagnostics.SampleConsole
import dev.p2pkit.sample.diagnostics.consoleId
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch

/** The REPL's discovery-connect route, including its local duplicate-attempt guards. */
internal class CliConnectCommands(
    private val kit: P2pKit,
    private val scope: CoroutineScope,
    private val sessions: Map<String, P2pSession>,
    private val pendingConnects: CliPendingConnects,
    private val onAttempt: (Peer) -> Unit,
    private val onConnected: (P2pSession) -> Unit,
    private val output: (String) -> Unit = ::println,
    private val error: (String) -> Unit = { System.err.println(it) }
) {
    @OptIn(DelicateCoroutinesApi::class)
    fun execute(command: String, input: String): Job? {
        require(command == "connect" || command == "connect-pinned")
        val pin = if (command == "connect-pinned") parsePinnedConnect(kit, input) else null
        if (command == "connect-pinned" && pin == null) {
            output(PINNED_CONNECT_USAGE)
            output("QR must be canonical and for this AppId; obtain it from the intended peer, not discovery.")
            return null
        }
        if (input.isEmpty()) {
            output("usage: connect <peer-id-prefix-or-name>")
            return null
        }
        val peerMatches = kit.peers.value.filter { matches(it, pin?.selector ?: input) }
        if (peerMatches.isEmpty()) {
            output("no peer matching <input omitted>")
            return null
        }
        if (peerMatches.size > 1) {
            output("ambiguous peer <input omitted>: ${peerMatches.joinToString { it.consoleId }}")
            return null
        }
        val peer = peerMatches.single()
        val peerId = peer.id.value
        val existing = sessions[peerId]
        if (pin == null && existing != null && existing.state.value == ConnectionState.Connected) {
            output("already connected to ${peer.consoleId}")
            return null
        }
        val ownsPendingMarker = pendingConnects.add(peerId)
        if (pin == null && !ownsPendingMarker) {
            output("already connecting to ${peer.consoleId}")
            return null
        }
        // An explicit pin must reach the SDK even when an unpinned auto-mesh/user
        // attempt is pending. The SDK joins that attempt and checks this caller's
        // pin (or retries a differently-authorized failure); a UI guard cannot.
        var admittedSession: P2pSession? = null
        val completed = AtomicBoolean(false)
        fun completeOnce() {
            if (completed.compareAndSet(false, true)) {
                pendingConnects.complete(peerId, ownsPendingMarker, admittedSession)
            }
        }
        // CoroutineStart.ATOMIC guarantees finally releases our marker strictly before
        // Job completion (and therefore before any Job.join() can return), even on a
        // pre-cancelled scope on Dispatchers.Default.
        return scope.launch(start = CoroutineStart.ATOMIC) {
            try {
                currentCoroutineContext().ensureActive()
                onAttempt(peer)
                val session = if (pin != null) connectPinnedPeer(kit, peer, pin) else kit.connect(peer)
                admittedSession = session
                // The caller registers collectors once per SDK session, including
                // when both a pending owner and a pinned waiter obtain that session.
                onConnected(session)
                output("connected to ${session.peer.consoleId}")
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Throwable) {
                error("connect failed: ${SampleConsole.failure(failure)}")
            } finally {
                completeOnce()
            }
        }.also { job ->
            // Fallback in case dispatcher rejects dispatch before the atomic body starts.
            job.invokeOnCompletion { completeOnce() }
        }
    }
}
