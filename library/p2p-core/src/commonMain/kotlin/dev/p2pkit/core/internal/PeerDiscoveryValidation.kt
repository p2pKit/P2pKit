package dev.p2pkit.core.internal

import dev.p2pkit.core.PeerId
import dev.p2pkit.core.protocol.HelloPayload
import dev.p2pkit.core.protocol.validateWireText
import dev.p2pkit.core.transport.InternalPeer
import dev.p2pkit.core.transport.PeerAuthenticationHint
import dev.p2pkit.core.transport.PeerEvent
import dev.p2pkit.core.transport.PeerOrigin
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi

private const val MAX_MANUAL_HOST_CHARS: Int = 253
private const val MAX_DISCOVERY_HOST_CHARS: Int = 253
private const val MAX_DISCOVERY_HOST_UTF8_BYTES: Int = MAX_DISCOVERY_HOST_CHARS * 4
private const val MAX_DISCOVERY_HINTS: Int = 32
private const val MAX_DISCOVERY_METADATA_ENTRIES: Int = 16
private const val MAX_DISCOVERY_METADATA_KEY_CHARS: Int = 64
private const val MAX_DISCOVERY_METADATA_KEY_UTF8_BYTES: Int =
    MAX_DISCOVERY_METADATA_KEY_CHARS * 4
private const val MAX_DISCOVERY_METADATA_VALUE_CHARS: Int = 256
private const val MAX_DISCOVERY_METADATA_VALUE_UTF8_BYTES: Int =
    MAX_DISCOVERY_METADATA_VALUE_CHARS * 4

internal sealed interface AdmittedDiscoveryEvent {
    data class Upsert(val peer: InternalPeer) : AdmittedDiscoveryEvent
    data class Lost(val peerId: PeerId) : AdmittedDiscoveryEvent
}

internal enum class DiscoveryRejection(val message: String) {
    InvalidEvent("Rejected an invalid discovery event"),
    CapacityExhausted("Rejected a discovery event because peer capacity is exhausted")
}

/**
 * Fixed-size, event-driven diagnostics, independent of registry publication.
 * A caller that loses the non-blocking claim only counts its event; it never
 * waits for another reporter or a host logger. The claim is released before
 * logging, after the timestamp and count snapshot have been committed.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class DiscoveryRejectionWindow {
    private val claimed = AtomicBoolean(false)
    private val pending = AtomicLong(0L)
    // Guarded by claimed, whose atomic acquire/release publishes both fields.
    private var hasWarned = false
    private var lastWarnedAtMillis = 0L

    /** Zero suppresses output; a positive summary includes this triggering event. */
    fun record(monotonicClock: () -> Long): Long {
        if (!claimed.compareAndSet(false, true)) {
            incrementPending()
            return 0L
        }
        try {
            val now = monotonicClock()
            if (!hasWarned) {
                hasWarned = true
                lastWarnedAtMillis = now
                return FIRST_WARNING
            }
            if (now - lastWarnedAtMillis < WARNING_INTERVAL_MS) {
                incrementPending()
                return 0L
            }
            lastWarnedAtMillis = now
            // Arrivals after exchange remain pending for the next summary.
            val suppressed = pending.exchange(0L)
            return if (suppressed == Long.MAX_VALUE) suppressed else suppressed + 1L
        } finally {
            claimed.store(false)
        }
    }

    private fun incrementPending() {
        while (true) {
            val current = pending.load()
            if (current == Long.MAX_VALUE || pending.compareAndSet(current, current + 1L)) return
        }
    }

    companion object {
        const val FIRST_WARNING: Long = -1L
        private const val WARNING_INTERVAL_MS: Long = 60_000L
    }
}

/**
 * Validate the public discovery SPI before retaining any caller-controlled
 * data. Every fingerprint arriving here remains a discovery claim even if
 * a custom transport incorrectly labels it as an application pin.
 */
internal fun admitDiscoveryEvent(event: PeerEvent): AdmittedDiscoveryEvent? = try {
    when (event) {
        is PeerEvent.Found -> AdmittedDiscoveryEvent.Upsert(event.peer.validatedDiscoverySnapshot())
        is PeerEvent.Updated -> AdmittedDiscoveryEvent.Upsert(event.peer.validatedDiscoverySnapshot())
        is PeerEvent.Lost -> {
            validateDiscoveryPeerId(event.peerId)
            AdmittedDiscoveryEvent.Lost(event.peerId)
        }
    }
} catch (_: IllegalArgumentException) {
    null
}

private fun InternalPeer.validatedDiscoverySnapshot(): InternalPeer {
    validateDiscoveryPeerId(publicPeer.id)
    validateWireText(
        publicPeer.name,
        "discovery peer name",
        HelloPayload.MAX_FIELD_LEN,
        HelloPayload.MAX_FIELD_UTF8_BYTES,
        requireNonBlank = true
    )
    require(publicPeer.supportedTransports.size <= HelloPayload.MAX_TRANSPORTS) {
        "discovery peer advertised too many transports"
    }
    require(transportHints.size <= MAX_DISCOVERY_HINTS) {
        "discovery peer supplied too many transport hints"
    }
    transportHints.forEach { hint ->
        hint.host?.let(::validateDiscoveryHost)
        hint.port?.let { port ->
            require(port in 1..65_535) { "discovery transport port is out of range" }
        }
        require(hint.metadata.size <= MAX_DISCOVERY_METADATA_ENTRIES) {
            "discovery transport hint supplied too much metadata"
        }
        hint.metadata.forEach { (key, value) ->
            validateWireText(
                key,
                "discovery metadata key",
                MAX_DISCOVERY_METADATA_KEY_CHARS,
                MAX_DISCOVERY_METADATA_KEY_UTF8_BYTES,
                requireNonBlank = true
            )
            validateWireText(
                value,
                "discovery metadata value",
                MAX_DISCOVERY_METADATA_VALUE_CHARS,
                MAX_DISCOVERY_METADATA_VALUE_UTF8_BYTES
            )
        }
    }
    val untrustedAuthenticationHint = authenticationHint?.let { hint ->
        PeerAuthenticationHint.UntrustedDiscoveryClaim(hint.fingerprint)
    }
    return copy(
        publicPeer = publicPeer.copy(supportedTransports = publicPeer.supportedTransports.toSet()),
        transportHints = transportHints.map { hint -> hint.copy(metadata = hint.metadata.toMap()) },
        origin = PeerOrigin.Discovered,
        authenticationHint = untrustedAuthenticationHint
    )
}

private fun validateDiscoveryPeerId(peerId: PeerId) {
    validateWireText(
        peerId.value,
        "discovery peer id",
        HelloPayload.MAX_FIELD_LEN,
        HelloPayload.MAX_FIELD_UTF8_BYTES,
        requireNonBlank = true
    )
}

private fun validateDiscoveryHost(host: String) {
    validateWireText(
        host,
        "discovery transport host",
        MAX_DISCOVERY_HOST_CHARS,
        MAX_DISCOVERY_HOST_UTF8_BYTES,
        requireNonBlank = true
    )
    require(host.none(Char::isWhitespace)) {
        "discovery transport host must not contain whitespace"
    }
}

internal fun normalizeManualHost(host: String): String {
    val trimmed = host.trim()
    val unwrapped = if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
        trimmed.substring(1, trimmed.lastIndex)
    } else {
        trimmed
    }
    require(unwrapped.isNotBlank()) { "host must not be blank" }
    require(unwrapped.length <= MAX_MANUAL_HOST_CHARS) { "host is too long" }
    require(unwrapped.none { it.isWhitespace() || it.code < 0x20 || it.code in 0x7F..0x9F }) {
        "host must not contain whitespace or control characters"
    }
    require(unwrapped.none { it == '/' || it == '?' || it == '#' || it == '@' }) {
        "host must not contain URI path, query, fragment, or user-info delimiters"
    }
    return unwrapped.lowercase()
}
