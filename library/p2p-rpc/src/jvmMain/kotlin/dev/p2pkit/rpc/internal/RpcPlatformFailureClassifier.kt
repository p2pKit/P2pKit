package dev.p2pkit.rpc.internal

import dev.p2pkit.rpc.RpcTransportFailureCode
import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException

internal actual fun classifyPlatformTransportFailure(failure: Throwable): RpcTransportFailureCode? = when (failure) {
    is SocketTimeoutException -> RpcTransportFailureCode.ConnectTimeout
    is ConnectException -> RpcTransportFailureCode.ConnectRefused
    is NoRouteToHostException -> RpcTransportFailureCode.NoRouteToHost
    is IOException -> RpcTransportFailureCode.NetworkIoFailed
    else -> null
}
