package dev.p2pkit.core.internal

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.KeepAliveConfig
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.internal.security.SecureTerminalFailureSource
import dev.p2pkit.core.protocol.P2pProtocol
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Per-session keep-alive, PONG deadline, secure-failure, and raw-state monitors
 * launched for each connection epoch of [P2pSessionImpl].
 */
internal class SessionKeepAlive(
    private val sessionId: String,
    private val scope: CoroutineScope,
    private val state: StateFlow<ConnectionState>,
    private val protocol: P2pProtocol,
    private val sendMutex: Mutex,
    private val keepAlive: KeepAliveConfig,
    private val monotonicClock: () -> Long,
    private val logger: P2pLogger,
    private val onConnectionLost: suspend (String, ConnectionEpoch?) -> Unit,
    private val onSecureTerminalFailure: suspend (P2pError, ConnectionEpoch) -> Unit
) {
    private val lastPongAt = MutableStateFlow(monotonicClock())

    internal fun resetForNewEpoch() {
        lastPongAt.value = monotonicClock()
    }

    internal fun recordPong() {
        lastPongAt.value = monotonicClock()
    }

    internal fun launchForEpoch(epochScope: CoroutineScope, epoch: ConnectionEpoch) {
        val epochConnection = epoch.connection
        epochScope.launch { keepAliveLoop(epochConnection, epoch) }
        // Keep liveness enforcement independent of outbound writes. A peer
        // that stops draining its socket can park another holder of
        // sendMutex; the PONG deadline must still be evaluated while that
        // writer is suspended.
        epochScope.launch { pongDeadlineWatchdog(epoch) }
        epochScope.launch { observeSecureTerminalFailure(epochConnection, epoch) }
        epochScope.launch { observeRawState(epochConnection, epoch) }
    }

    internal suspend fun watchReconnectEpisode(
        token: Any,
        cause: String,
        isStillReconnecting: suspend (Any) -> Boolean
    ) {
        delay(STUCK_RECONNECTING_THRESHOLD_MS)
        // The diagnostic describes the checked boundary. A later transition
        // must not wait for a potentially slow host logger under the lock.
        if (isStillReconnecting(token)) {
            logger.warn(
                "Session $sessionId: STUCK in Reconnecting for >${STUCK_RECONNECTING_THRESHOLD_MS}ms " +
                    "(cause=$cause). Investigate: stale internalPeer, lost path signal, " +
                    "or deadlocked SessionReconnectHandler."
            )
        }
    }

    private suspend fun observeSecureTerminalFailure(
        epochConnection: RawConnection,
        epoch: ConnectionEpoch
    ) {
        val source = epochConnection as? SecureTerminalFailureSource ?: return
        val failure = source.terminalFailure.first { it != null } ?: return
        onSecureTerminalFailure(failure, epoch)
    }

    /**
     * Watches the underlying [RawConnection.state] and triggers
     * [onConnectionLost] the moment it transitions to `Closed` or `Failed`
     * while our session is still `Connected`. Before this loop existed the
     * session's authoritative source for "connection died" was either:
     *   (a) the read flow ending (which fires from `routeEvents` when the
     *       protocol's event channel closes — depends on the OS surfacing
     *       a receive error, which can lag a real outage), or
     *   (b) the keep-alive PING send failing or PONG timing out (worst
     *       case one full `pingIntervalMillis` after the break).
     *
     * On iOS specifically, an `nw_connection_send` error sets `closed=true`
     * + `_state = Closed` synchronously in the send completion handler.
     * Without this observer, `session.state` would still report Connected
     * for up to a ping interval; users see "messages sent successfully" in
     * the UI logic but the bytes never reach the wire.
     *
     * Once raw goes to a terminal state we only act if our own state is
     * still `Connected`. If we're already `Closing`, `Reconnecting`, or
     * a terminal state, [onConnectionLost] short-circuits inside its mutex.
     *
     * AUDIT-2026-07 (SES-1): before classifying on the raw state alone, this
     * observer defers for a bounded window so `routeEvents` can classify from
     * the protocol events that are already buffered. The transports collapse
     * remote EOF and a read failure into the same signature (read flow
     * completes normally, raw state flips to `Closed`), so the raw state by
     * itself cannot distinguish a clean goodbye from an abrupt loss — but
     * ordering can: a CLOSE frame is parsed and buffered into the events
     * channel strictly *before* the read flow completes, so by the time the
     * raw state flips, any CLOSE that will ever arrive is already queued
     * ahead of the channel close. Within the window, `routeEvents` latches
     * the deterministic outcome (CLOSE frame → clean `Closed`; completion
     * without CLOSE → [onConnectionLost]).
     * The raw-only fallback after the window stays load-bearing for
     * send-side-only failures where the read side lags (e.g. an iOS send
     * error flips the raw state synchronously) — the case this observer was
     * built for.
     */
    private suspend fun observeRawState(
        epochConnection: RawConnection,
        epoch: ConnectionEpoch
    ) {
        epochConnection.state.collect { rawState ->
            when (rawState) {
                ConnectionState.Closed, ConnectionState.Failed -> {
                    if (state.value == ConnectionState.Connected) {
                        val secureFailure =
                            (epochConnection as? SecureTerminalFailureSource)
                                ?.terminalFailure?.value
                        if (secureFailure != null) {
                            onSecureTerminalFailure(secureFailure, epoch)
                            return@collect
                        }
                        // AUDIT-2026-07 (SES-1): bounded deferral to the
                        // protocol-event classification (see KDoc above).
                        // withTimeoutOrNull swallows only its own timeout;
                        // a real CancellationException still propagates.
                        withTimeoutOrNull(RAW_TERMINAL_CLASSIFICATION_GRACE_MS) {
                            state.first { it != ConnectionState.Connected }
                        }
                        if (state.value == ConnectionState.Connected && epoch.readerJob?.isCompleted == true) {
                            // The reader already finished emitting any buffered CLOSE frame and closed
                            // the events channel; give routeEvents bounded time to drain it under load
                            // so a busy dispatcher cannot turn a received CLOSE into terminal Failed.
                            withTimeoutOrNull(SESSION_RESOURCE_CLOSE_TIMEOUT_MS) {
                                state.first { it != ConnectionState.Connected }
                            }
                        }
                        if (state.value == ConnectionState.Connected) {
                            val delayedSecureFailure =
                                (epochConnection as? SecureTerminalFailureSource)
                                    ?.terminalFailure?.value
                            if (delayedSecureFailure != null) {
                                onSecureTerminalFailure(delayedSecureFailure, epoch)
                            } else {
                                onConnectionLost("raw connection -> $rawState", epoch)
                            }
                        }
                    }
                }
                else -> { /* Connecting / Connected / Handshaking — wait */ }
            }
        }
    }

    private suspend fun keepAliveLoop(epochConnection: RawConnection, epoch: ConnectionEpoch) {
        while (scope.isActive && state.value == ConnectionState.Connected) {
            delay(keepAlive.pingIntervalMillis)
            if (!scope.isActive || state.value != ConnectionState.Connected) return
            // Avoid starting another PING once the independent deadline
            // watchdog has already observed an expired PONG deadline. This
            // check is only an optimization; it must not be the sole
            // liveness check because the send below may suspend indefinitely.
            val sincePongBeforeSend = monotonicClock() - lastPongAt.value
            if (sincePongBeforeSend >= keepAlive.timeoutMillis) {
                logger.warn(
                    "Session $sessionId: no PONG received for $sincePongBeforeSend ms " +
                        "(timeout=${keepAlive.timeoutMillis} ms; checked before PING send)"
                )
                onConnectionLost("keep-alive timeout", epoch)
                return
            }
            try {
                sendMutex.withLock {
                    if (epoch.epochToken.rawCloseStarted.isCompleted) return
                    protocol.sendPing(epochConnection)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (epoch.epochToken.rawCloseStarted.isCompleted) return
                logger.warn("Session $sessionId: failed to send PING", e)
                onConnectionLost(
                    "PING send failed: ${e.message ?: e::class.simpleName}",
                    epoch
                )
                return
            }
            val sinceLastPong = monotonicClock() - lastPongAt.value
            if (sinceLastPong >= keepAlive.timeoutMillis) {
                logger.warn(
                    "Session $sessionId: no PONG received for $sinceLastPong ms " +
                        "(timeout=${keepAlive.timeoutMillis} ms)"
                )
                onConnectionLost("keep-alive timeout", epoch)
                return
            }
        }
    }

    /**
     * Enforces the PONG deadline without touching [sendMutex]. The ping loop
     * also checks the deadline, but its outbound write can be parked behind an
     * application or file-transfer send. This coroutine remains able to wake,
     * observe [lastPongAt], and transition the session while that happens.
     *
     * The delay is bounded by the current deadline rather than a fixed tick;
     * a PONG arriving during the delay is observed when the old deadline is
     * reached, then the next delay is calculated from the refreshed timestamp.
     * The coroutine is a child of the epoch job, so rearm and terminal cleanup
     * cancel it with the rest of that epoch.
     */
    private suspend fun pongDeadlineWatchdog(epoch: ConnectionEpoch) {
        while (scope.isActive && state.value == ConnectionState.Connected) {
            val sinceLastPong = monotonicClock() - lastPongAt.value
            if (sinceLastPong >= keepAlive.timeoutMillis) {
                logger.warn(
                    "Session $sessionId: no PONG received for $sinceLastPong ms " +
                        "(timeout=${keepAlive.timeoutMillis} ms; deadline watchdog)"
                )
                onConnectionLost("keep-alive timeout", epoch)
                return
            }
            delay(keepAlive.timeoutMillis - sinceLastPong)
        }
    }
}

/**
 * Warn once when one uninterrupted reconnect episode exceeds this
 * diagnostic interval. This is not a reconnect deadline: a caller's
 * retry policy may legitimately take longer to finish.
 */
private const val STUCK_RECONNECTING_THRESHOLD_MS: Long = 30_000

/**
 * AUDIT-2026-07 (SES-1): how long `observeRawState` waits for the
 * protocol-event pipeline to classify a remote termination before
 * classifying on the raw state alone. A CLOSE frame is buffered into
 * the events channel strictly before the read flow completes (which
 * is what flips the raw state), so when a clean goodbye is in flight,
 * `routeEvents` latches it well within this window on anything but a
 * fully starved dispatcher. Kept small because the window also delays
 * the send-side-only failure path (raw state terminal while the read
 * side lags — the prompt-detection case `observeRawState` was built
 * for) by at most this much.
 */
internal const val RAW_TERMINAL_CLASSIFICATION_GRACE_MS: Long = 250
