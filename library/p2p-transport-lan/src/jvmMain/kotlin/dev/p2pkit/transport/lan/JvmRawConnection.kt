package dev.p2pkit.transport.lan

import dev.p2pkit.core.transport.OutboundRoute
import dev.p2pkit.core.transport.RawConnection
import java.net.Socket
import kotlinx.coroutines.CoroutineScope

/**
 * JVM [RawConnection] backed by a [java.net.Socket], sharing its core I/O,
 * readiness, and write-watchdog engine with `AndroidRawConnection` via
 * [SocketRawConnection].
 */
internal class JvmRawConnection(
    socket: Socket,
    /**
     * AUDIT-2026-07 (CON-14) test seam: the write-watchdog deadline,
     * injectable so `:p2p-transport-lan:jvmTest` can exercise the real
     * wedged-write teardown without waiting 30 s. Production call sites
     * (`JvmLanDataTransport`) pass nothing and get [WRITE_TIMEOUT_MILLIS];
     * mirrored identically in `AndroidRawConnection` (behavior-parity pair).
     */
    writeTimeoutMillis: Long = WRITE_TIMEOUT_MILLIS,
    /** Tests own detached worker completion and failure observation without changing global handlers. */
    connectionScopeForTest: CoroutineScope? = null,
    io: JvmLanIo = JvmLanIo(false),
    pathAllowed: (() -> Boolean)? = null,
    outboundRoute: OutboundRoute? = null,
    watchPath: ((() -> Unit) -> SocketPathWatch)? = null,
    readPause: JvmLanReadPause? = null,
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
    logConn = { message -> JvmLanDiag.log("conn", message) },
    logFrame = { direction, label, byteCount ->
        if (JvmLanDiag.enabled && JvmLanDiag.traceFrames) {
            JvmLanDiag.frame(direction, "$label ${byteCount}B")
        }
    },
    beforeSocketRead = readPause?.let { pause -> { pause.beforeSocketRead() } },
    afterSocketClosed = { (socket as? JvmSocketCleanupEvidence)?.requireReleased() },
    nanoTime = nanoTime,
    logSlowPath = logSlowPath,
) {
    private companion object {
        /**
         * Upper bound for a single frame write. LAN frames are ≤ 64 KiB chunks
         * (8 MiB worst-case max frame), which drain in well under a second on
         * any real Wi-Fi/Ethernet link; 30 s only elapses when the peer's TCP
         * receive window is genuinely wedged, at which point the connection is
         * dead and must be torn down.
         */
        const val WRITE_TIMEOUT_MILLIS = 30_000L
    }
}
