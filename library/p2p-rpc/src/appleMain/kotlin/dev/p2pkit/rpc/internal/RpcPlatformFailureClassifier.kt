package dev.p2pkit.rpc.internal

import dev.p2pkit.core.P2pError
import dev.p2pkit.rpc.RpcTransportFailureCode

internal actual fun classifyPlatformTransportFailure(failure: Throwable): RpcTransportFailureCode? = when (failure) {
    is P2pError.ConnectionFailed -> RpcTransportFailureCode.NetworkIoFailed
    else -> null
}
