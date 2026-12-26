@file:OptIn(ExperimentalForeignApi::class)

package dev.p2pkit.transport.lan

import dev.p2pkit.core.transport.RawConnection
import dev.p2pkit.transport.lan.interop.p2pkit_nw_connection_copy_remote_source
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.toKString
import kotlinx.coroutines.flow.Flow
import platform.Foundation.NSLock
import platform.Network.nw_connection_t
import platform.Network.nw_listener_t

/**
 * Owns Apple inbound connection admission, bounded buffering, and listener-owner fencing.
 *
 * Lock ordering: callers holding `startMutex` may invoke [publishListener] / [retireListener],
 * which acquire the leaf [inboundOwnershipLock] (`NSLock`) and never suspend.
 */
internal class IosLanInboundAcceptor(
    private val policy: OrganizationLan?,
    private val connectionRejector: (nw_connection_t) -> Unit,
    private val beforeInboundOfferForTest: (() -> Unit)?,
    private val beforeInboundRetireForTest: (() -> Unit)?,
    private val inboundSourceProvider: (nw_connection_t) -> String?,
    private val wrapConnection: (nw_connection_t) -> IosConnectionHandle,
) {
    private val incomingQueue = BoundedInboundQueue<IosConnectionHandle>(
        capacity = LanConstants.MAX_BUFFERED_INBOUND_CONNECTIONS,
        onDrop = { it.cancelNow("inbound admission rejected") }
    )
    private val inboundAdmission = PerSourceAdmissionLimiter()
    private val inboundOwnershipLock = NSLock()
    private var inboundListenerOwner: nw_listener_t = null

    fun incomingConnections(): Flow<RawConnection> = incomingQueue.asFlow()

    fun publishListener(owner: nw_listener_t) = withInboundOwnershipLock {
        inboundListenerOwner = owner
    }

    fun retireListener(closeQueue: Boolean) {
        beforeInboundRetireForTest?.invoke()
        withInboundOwnershipLock {
            inboundListenerOwner = null
            if (closeQueue) incomingQueue.closeAndDrain() else incomingQueue.drain()
        }
    }

    /**
     * Admit or reject one callback under the same lock used by stop/rebind
     * queue draining. Apple requires cancelling an inbound connection that is
     * not accepted. Native owner identity prevents a queued callback from a
     * retired listener entering the replacement generation.
     */
    fun handleInboundConnection(
        owner: nw_listener_t,
        connection: nw_connection_t
    ): Boolean {
        if (connection == null) {
            IosLanDebug.log("data", "listener: ignored null inbound nw_connection")
            return false
        }
        return withInboundOwnershipLock {
            if (inboundListenerOwner !== owner) {
                IosLanDebug.log(
                    "data",
                    "listener: rejected inbound nw_connection from stale/inactive listener"
                )
                rejectNativeConnection(connection, "stale/inactive listener")
                return@withInboundOwnershipLock false
            }
            val source = runCatching { inboundSourceProvider(connection) }
                .getOrNull()
                ?.takeIf(String::isNotBlank)
                ?: IosLanDataTransport.UNKNOWN_INBOUND_SOURCE
            if (policy != null && !policy.allows(source)) {
                rejectNativeConnection(connection, "organization endpoint rejected")
                return@withInboundOwnershipLock false
            }
            val admissionLease = inboundAdmission.tryAcquire(source)
            if (admissionLease == null) {
                IosLanDebug.log(
                    "data",
                    "listener: rejected inbound source=$source; per-source pre-handshake " +
                        "capacity ($MAX_PRE_HANDSHAKE_CONNECTIONS_PER_SOURCE)"
                )
                rejectNativeConnection(connection, "per-source pre-handshake capacity")
                return@withInboundOwnershipLock false
            }
            val delegate = try {
                wrapConnection(connection)
            } catch (error: Throwable) {
                admissionLease.release()
                // Do not throw across the native callback boundary. The
                // connection was not accepted and remains ours to cancel.
                rejectNativeConnection(connection, "connection wrapper failure")
                IosLanDebug.log(
                    "data",
                    "listener: connection wrapper failed (${error::class.simpleName})"
                )
                return@withInboundOwnershipLock false
            }
            val raw = IosAdmissionControlledConnection(delegate, admissionLease)
            try {
                beforeInboundOfferForTest?.invoke()
                val sent = incomingQueue.offer(raw)
                IosLanDebug.log(
                    "data",
                    "listener: handed connection to incoming channel (queued=$sent)"
                )
                sent
            } catch (error: Throwable) {
                raw.cancelNow("inbound admission failed")
                IosLanDebug.log(
                    "data",
                    "listener: inbound admission failed (${error::class.simpleName})"
                )
                false
            }
        }
    }

    fun rejectNativeConnection(connection: nw_connection_t, reason: String) {
        try {
            connectionRejector(connection)
        } catch (error: Throwable) {
            // A test seam or future wrapper must never throw through an Apple
            // native callback. There is no safer fallback after cancellation
            // itself fails, so retain a sanitized diagnostic and return.
            IosLanDebug.log(
                "data",
                "native connection cancellation failed for $reason (${error::class.simpleName})"
            )
        }
    }

    private inline fun <T> withInboundOwnershipLock(block: () -> T): T {
        inboundOwnershipLock.lock()
        return try {
            block()
        } finally {
            inboundOwnershipLock.unlock()
        }
    }
}

internal fun appleInboundSource(connection: nw_connection_t): String? = memScoped {
    val capacity = 128
    val buffer = allocArray<ByteVar>(capacity)
    if (p2pkit_nw_connection_copy_remote_source(connection, buffer, capacity.convert())) {
        buffer.toKString().takeIf(String::isNotBlank)
    } else {
        null
    }
}
