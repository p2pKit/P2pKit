package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.core.PayloadLease
import dev.p2pkit.rpc.RpcNotification
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.serialization.KSerializer

internal class RpcNotifications(
    scope: CoroutineScope,
    private val descriptors: Map<String, RpcNotification<*>>,
    private val budget: PayloadBudget,
    private val onDrop: () -> Unit,
) {
    private class Queued(val message: WireMessage, val allowance: PayloadLease)
    private val entries = Semaphore(16) // includes active slow subscribers, not just buffered entries
    private val bytes = PayloadBudget(128L * 1024)
    private val flows = descriptors.mapValues { MutableSharedFlow<Any?>(replay = 0) }
    // Isolate per-topic delivery queues and workers so a slow collector on one topic
    // cannot head-of-line block unrelated topics while preserving global 16-entry / 128 KiB bounds.
    private val queues = descriptors.mapValues {
        Channel<Queued>(16, onUndeliveredElement = {
            it.message.release(); it.allowance.release(); entries.release()
        })
    }
    private val workers = descriptors.map { (key, descriptor) ->
        val topicQueue = queues.getValue(key)
        val topicFlow = flows.getValue(key)
        scope.launch {
            try {
                for (item in topicQueue) {
                    try {
                        @Suppress("UNCHECKED_CAST")
                        val decoded = RpcBodyCodec.decode(
                            descriptor.payload as KSerializer<Any?>,
                            checkNotNull(item.message.body),
                            descriptor.limitBytes,
                            budget,
                        )
                        topicFlow.emit(decoded)
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        onDrop()
                    } finally {
                        item.message.release()
                        item.allowance.release()
                        entries.release()
                    }
                }
            } finally {
                topicQueue.cancel()
            }
        }
    }

    fun offer(message: WireMessage) {
        val descriptor = descriptors[message.key]
        val topicQueue = queues[message.key]
        if (descriptor == null || topicQueue == null || message.body == null ||
            message.body.size > descriptor.limitBytes || !entries.tryAcquire()
        ) { onDrop(); return }
        val allowance = bytes.tryReserve(message.body.size.toLong())
        if (allowance == null) { entries.release(); onDrop(); return }
        val queued = Queued(message.retained(), allowance)
        if (topicQueue.trySend(queued).isFailure) {
            queued.message.release()
            allowance.release()
            entries.release()
            onDrop()
        }
    }

    fun <T> flow(descriptor: RpcNotification<T>): Flow<T> {
        require(descriptors[descriptor.key] === descriptor) { "Register and reuse this notification descriptor" }
        @Suppress("UNCHECKED_CAST")
        return flows.getValue(descriptor.key).map { it as T }
    }

    fun close() {
        queues.values.forEach { it.cancel() }
        workers.forEach { it.cancel() }
    }
}
