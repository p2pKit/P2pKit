package dev.p2pkit.rpc.internal

import dev.p2pkit.core.ConnectionState
import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.core.SessionConnectionInfo
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcPhysicalSession
import kotlinx.coroutines.flow.MutableStateFlow

// Test-only identity/channel seams. Production factories never expose these or accept arbitrary kits.
internal class RpcTestLink(index: Int = 0, override val admission: PeerAdmission = PeerAdmission.Trusted) : RpcLink {
    override val identity = PeerIdentity(PeerId("rpc-test-$index"), testFingerprint(index))
    override val transportState = MutableStateFlow(ConnectionState.Connected)
    override val generation = MutableStateFlow(SessionConnectionInfo(1))
    override val failure = MutableStateFlow<RpcFailureKind?>(null)
    override fun recordFailure(kind: RpcFailureKind) {
        failure.compareAndSet(null, kind)
    }
    val sent = mutableListOf<WireMessage>()
    val queued = mutableListOf<SendTicket>()
    var paused = false
    var beforeStart: () -> Unit = {}
    var closeFailure: Exception? = null
    var onSend: suspend (WireMessage) -> Unit = {}

    override suspend fun offer(
        message: WireMessage, expiresAt: Long, notification: Boolean, onStart: () -> Unit,
        authorization: RpcSendAuthorization?,
        canStart: () -> Boolean,
    ): SendTicket? {
        if (transportState.value != ConnectionState.Connected) return null
        val ticket = SendTicket(
            message.retained(), expiresAt, generation.value.generation, notification,
            onStart = { beforeStart(); onStart() }, authorization = authorization, canStart = canStart,
        )
        if (paused) queued += ticket else deliver(ticket)
        return ticket
    }

    suspend fun deliver(ticket: SendTicket) {
        var success = false
        try {
            if (!ticket.beginAuthorized { transportState.value == ConnectionState.Connected &&
                    generation.value.generation == ticket.generation
            }) return
            sent += ticket.message.retained()
            onSend(ticket.message)
            success = true
        } finally { ticket.finish(success) }
    }

    fun clearSent() { sent.forEach { it.release() }; sent.clear() }
    var closeCalls = 0
    override val physicalSession = RpcPhysicalSession(identity, generation.value.generation, transportState) {
        closeTransport()
    }
    override suspend fun close() = physicalSession.close()
    private suspend fun closeTransport() {
        closeCalls++
        transportState.value = ConnectionState.Closed
        queued.forEach { it.cancelQueued() }
        queued.clear()
        closeFailure?.let { throw it }
    }
}

internal fun testFingerprint(index: Int = 0): PeerFingerprint {
    require(index >= 0)
    // Preserve the small fixtures' original pins; larger capacity fixtures need real canonical
    // base32 digits too, not characters past 'z'. A distinct leading '7' separates both ranges.
    if (index < 26) return PeerFingerprint("p2f1-" + ('a'.code + index).toChar().toString().repeat(51) + "a")
    val alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    val digits = (6 downTo 0).map { alphabet[(index ushr (it * 5)) and 31] }.joinToString("")
    return PeerFingerprint("p2f1-7" + digits + "a".repeat(44))
}

internal const val TEST_INCARNATION: String = "11111111111111111111111111111111"
internal const val TEST_REQUEST: String = "22222222222222222222222222222222"
internal const val TEST_SECOND: String = "33333333333333333333333333333333"
internal fun testBody(text: String, budget: PayloadBudget): OwnedBytes =
    OwnedBytes.copy(text.encodeToByteArray(), budget)

internal suspend fun RpcHostEngine.negotiate(link: RpcTestLink) {
    attach(link)
    onMessage(link, WireMessage(WireKind.Hello, TEST_REQUEST))
    link.clearSent()
}

internal suspend fun RpcHostEngine.deliver(link: RpcTestLink, message: WireMessage) {
    try { onMessage(link, message) } finally { message.release() }
}
