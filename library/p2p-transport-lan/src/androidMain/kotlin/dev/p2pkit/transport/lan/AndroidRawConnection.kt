package dev.p2pkit.transport.lan

import dev.p2pkit.core.transport.OutboundRoute
import dev.p2pkit.core.transport.RawConnection
import java.net.Socket
import kotlinx.coroutines.CoroutineScope
import dev.p2pkit.transport.lan.AndroidLanDiag as Log

/**
 * Android [RawConnection] backed by a [java.net.Socket], sharing its core I/O,
 * readiness, and write-watchdog engine with `JvmRawConnection` via
 * [SocketRawConnection].
 */
internal class AndroidRawConnection(
    socket: Socket,
    /**
     * AUDIT-2026-07 (CON-14) test seam: the write-watchdog deadline,
     * injectable so the transport-level wedged-write teardown is testable
     * (pinned by `JvmRawConnectionWriteWatchdogTest` on the JVM twin — the
     * behavior-parity pair is changed in lockstep). Production call sites
     * (`AndroidLanDataTransport`) pass nothing and get [WRITE_TIMEOUT_MILLIS].
     */
    writeTimeoutMillis: Long = WRITE_TIMEOUT_MILLIS,
    /** Tests own detached worker completion and failure observation without changing global handlers. */
    connectionScopeForTest: CoroutineScope? = null,
    io: AndroidLanIo = AndroidLanIo(false),
    pathAllowed: (() -> Boolean)? = null,
    outboundRoute: OutboundRoute? = null,
    watchPath: ((() -> Unit) -> SocketPathWatch)? = null,
    nanoTime: () -> Long = System::nanoTime,
    logSlowPath: ((String) -> Unit)? = null,
) : SocketRawConnection(
    socket = socket,
    writeTimeoutMillis = writeTimeoutMillis,
    connectionScopeForTest = connectionScopeForTest,
    setupDispatcher = io.setup,
    readDispatcher = io.read,
    writeDispatcher = io.write,
    pathAllowed = pathAllowed,
    outboundRoute = outboundRoute,
    watchPath = watchPath,
    logConn = { message -> Log.d(TAG, message) },
    logFrame = { direction, label, byteCount ->
        if (Log.enabled && Log.traceFrames) {
            Log.frame(TAG, "$label $direction ${byteCount}B")
        }
    },
    nanoTime = nanoTime,
    logSlowPath = logSlowPath,
) {
    private companion object {
        const val TAG = "P2pKitLanConn"

        /**
         * Upper bound for a single frame write. Mirrors JvmRawConnection: LAN
         * frames are ≤ 64 KiB chunks (8 MiB worst-case), which drain in well
         * under a second on any real Wi-Fi link; 30 s only elapses when the
         * peer's TCP receive window is genuinely wedged.
         */
        const val WRITE_TIMEOUT_MILLIS = 30_000L
    }
}
