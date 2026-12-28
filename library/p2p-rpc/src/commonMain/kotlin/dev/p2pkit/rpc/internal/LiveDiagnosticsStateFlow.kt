package dev.p2pkit.rpc.internal

import dev.p2pkit.core.PayloadBudget
import dev.p2pkit.rpc.RpcDiagnostics
import kotlinx.coroutines.ExperimentalForInheritanceCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.FlowCollector
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged

/**
 * Projects live [PayloadBudget.retainedBytes] onto [RpcDiagnostics] without polling or per-release
 * callbacks across `p2p-core` and `p2p-rpc`. When no collector is subscribed, [PayloadBudget] keeps
 * its zero-overhead lock-free fast path while [value] reads the exact current atomic byte total.
 */
@OptIn(ExperimentalForInheritanceCoroutinesApi::class)
internal class LiveDiagnosticsStateFlow(
    private val stats: MutableStateFlow<RpcDiagnostics>,
    private val budget: PayloadBudget,
) : StateFlow<RpcDiagnostics> {
    override val value: RpcDiagnostics
        get() = merge(stats.value, budget.retainedBytes.value)

    override val replayCache: List<RpcDiagnostics>
        get() = listOf(value)

    override suspend fun collect(collector: FlowCollector<RpcDiagnostics>): Nothing {
        combine(stats, budget.retainedBytes, ::merge)
            .distinctUntilChanged()
            .collect(collector)
        awaitCancellation()
    }

    private fun merge(snapshot: RpcDiagnostics, retainedBytes: Long): RpcDiagnostics =
        if (snapshot.retainedPayloadBytes == retainedBytes) {
            snapshot
        } else {
            snapshot.copy(retainedPayloadBytes = retainedBytes)
        }
}
