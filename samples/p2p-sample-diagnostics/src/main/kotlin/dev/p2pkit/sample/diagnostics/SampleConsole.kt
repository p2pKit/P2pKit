package dev.p2pkit.sample.diagnostics

import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.Peer
import dev.p2pkit.core.transfer.FileTransferState

/** Opaque display/selection alias only; never use it for identity authorization. */
public val Peer.consoleId: String get() = SampleConsole.identifier(id.value)

/**
 * Data-minimized sample console fields, not a sanitizer for arbitrary text.
 * Compose these with fixed labels, enums and counts only. Names, payloads,
 * paths, addresses, rejection reasons and exception messages do not belong here.
 * Hashes permit correlation; they are not a promise of unlinkability.
 */
public object SampleConsole {
    public fun identifier(value: String): String = anonymizeIdentifier(value)

    public fun received(peerId: String, isText: Boolean, sizeBytes: Long): String =
        "incoming from ${identifier(peerId)}: <${if (isText) "text" else "binary"} ${sizeBytes}B>"

    public fun sendingText(recipients: Int, sizeBytes: Long): String =
        "sending <text ${sizeBytes}B> to $recipients peer(s) (local send, not remote processing)"

    /** A diagnostic summary can contain an arbitrary Failed/Rejected reason after its state name. */
    public fun stateLabel(value: String?): String {
        if (value == null) return "pending"
        DiagnosticOutcome.entries.firstOrNull { it.name == value }?.let { return it.name }
        return listOf(
            "Offered", "Accepted", "Sending", "Completed", "Rejected", "Cancelled", "Failed",
            "Connecting", "Handshaking", "Connected", "Reconnecting", "Closing", "Closed"
        ).firstOrNull { value == it || value.startsWith("$it(") || value.startsWith("$it:") }
            ?: "Unknown"
    }

    /** Never call Throwable.toString(), message, cause or stackTrace at a console boundary. */
    public fun failure(error: Throwable): String = error.javaClass.simpleName.ifEmpty { "Throwable" }

    public fun transferState(state: FileTransferState): String = when (state) {
        FileTransferState.Offered -> "Offered"
        FileTransferState.Accepted -> "Accepted"
        is FileTransferState.Sending -> "Sending(progress=${state.progress})"
        FileTransferState.Completed -> "Completed"
        is FileTransferState.Rejected -> "Rejected"
        is FileTransferState.Cancelled -> "Cancelled"
        is FileTransferState.Failed -> "Failed(${failure(state.error)})"
    }
}

/**
 * SDK log strings are free-form and may embed peer data or platform paths.
 * Do not attempt to make them private with a regex: emit severity/type only.
 * The structured diagnostic recorder remains a separate, test-only channel.
 */
public class SampleConsoleLogger(private val write: (level: String, line: String) -> Unit) : P2pLogger {
    override fun debug(message: String): Unit = emit("D", message, null)

    override fun info(message: String): Unit = emit("I", message, null)

    override fun warn(message: String, throwable: Throwable?): Unit = emit("W", message, throwable)

    override fun error(message: String, throwable: Throwable?): Unit = emit("E", message, throwable)

    private fun emit(level: String, message: String, error: Throwable?) {
        val category = classifySdkEvent(message)?.let { " [$it]" }.orEmpty()
        val kind = error?.let { "; errorType=${SampleConsole.failure(it)}" }.orEmpty()
        write(level, "SDK event (details omitted)$category$kind")
    }

    /**
     * Maps SDK log messages to a closed static vocabulary so sample log strips
     * stay informative without ever echoing message text, peer names, paths,
     * IP addresses, or throwable details.
     */
    private fun classifySdkEvent(message: String): String? = when {
        message.contains("BuildInfo", ignoreCase = true) -> "build-info"
        message.contains("identity mismatch", ignoreCase = true) ||
            message.contains("authentication", ignoreCase = true) ||
            message.contains("authorization", ignoreCase = true) -> "auth"
        message.contains("protocol", ignoreCase = true) -> "protocol"
        message.contains("reconnect", ignoreCase = true) -> "reconnect"
        message.contains("provision", ignoreCase = true) ||
            message.contains("hotspot", ignoreCase = true) -> "provisioning"
        message.contains("inbound", ignoreCase = true) -> "inbound"
        message.contains("handshake", ignoreCase = true) -> "handshake"
        message.contains("keepalive", ignoreCase = true) ||
            message.contains("keep-alive", ignoreCase = true) ||
            PING_WORD_REGEX.containsMatchIn(message) -> "keepalive"
        message.contains("advertis", ignoreCase = true) -> "advertising"
        message.contains("discover", ignoreCase = true) -> "discovery"
        message.contains("transfer", ignoreCase = true) ||
            message.contains("file", ignoreCase = true) -> "transfer"
        message.contains("timeout", ignoreCase = true) -> "timeout"
        message.contains("session", ignoreCase = true) -> "session"
        message.contains("start", ignoreCase = true) ||
            message.contains("stop", ignoreCase = true) ||
            message.contains("close", ignoreCase = true) -> "lifecycle"
        else -> null
    }

    private companion object {
        val PING_WORD_REGEX = Regex("""\bping\b""", RegexOption.IGNORE_CASE)
    }
}
