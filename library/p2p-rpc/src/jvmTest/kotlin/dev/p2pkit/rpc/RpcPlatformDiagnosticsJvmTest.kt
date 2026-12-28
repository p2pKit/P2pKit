package dev.p2pkit.rpc

import dev.p2pkit.core.AppId
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.security.JvmSecureIdentityStore
import dev.p2pkit.rpc.internal.classifyRpcTransportFailure
import dev.p2pkit.transport.lan.JvmLanDiag
import dev.p2pkit.transport.lan.OrganizationLan
import kotlinx.coroutines.runBlocking
import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class RpcPlatformDiagnosticsJvmTest {

    @Test
    fun classifiesJvmSocketExceptionsIntoStructuredTransportCodes() {
        assertEquals(RpcTransportFailureCode.ConnectRefused, classifyRpcTransportFailure(ConnectException("refused")))
        assertEquals(
            RpcTransportFailureCode.ConnectTimeout,
            classifyRpcTransportFailure(SocketTimeoutException("timed out")),
        )
        assertEquals(
            RpcTransportFailureCode.NoRouteToHost,
            classifyRpcTransportFailure(NoRouteToHostException("unreachable")),
        )
        assertEquals(RpcTransportFailureCode.NetworkIoFailed, classifyRpcTransportFailure(IOException("broken pipe")))
    }

    @Test
    fun rpcHostSurfacesSelectionFailureToDiagnosticsLoggerAndJvmLanDiag() = runBlocking {
        val logs = mutableListOf<String>()
        val logger = object : P2pLogger {
            override fun debug(message: String) {
                synchronized(logs) { logs += "D:$message" }
            }
            override fun info(message: String) {
                synchronized(logs) { logs += "I:$message" }
            }
            override fun warn(message: String, throwable: Throwable?) {
                synchronized(logs) { logs += "W:$message" }
            }
            override fun error(message: String, throwable: Throwable?) {
                synchronized(logs) { logs += "E:$message" }
            }
        }
        val memoryIdentity = object : JvmSecureIdentityStore {
            private val entries = mutableMapOf<String, ByteArray>()
            @Synchronized
            override fun read(namespace: String): ByteArray? = entries[namespace]?.copyOf()
            @Synchronized
            override fun putIfAbsent(namespace: String, value: ByteArray): ByteArray =
                entries.getOrPut(namespace) { value.copyOf() }.copyOf()
            @Synchronized
            override fun delete(namespace: String): Boolean =
                entries.remove(namespace)?.let { it.fill(0); true } ?: false
        }
        val memoryTrust = object : RpcTrustStore {
            private var pins: Set<PeerFingerprint> = emptySet()
            override suspend fun load(appId: AppId, purpose: RpcTrustPurpose): Set<PeerFingerprint> = pins
            override suspend fun replace(
                appId: AppId,
                purpose: RpcTrustPurpose,
                fingerprints: Set<PeerFingerprint>,
            ) {
                pins = fingerprints
            }
        }
        val previousDiag = JvmLanDiag.enabled
        JvmLanDiag.enabled = true
        val host = RpcHost.create(RpcPlatform.jvm(memoryIdentity), this) {
            appId = AppId("dev.p2pkit.rpc.diag.test")
            lan = OrganizationLan(listOf("192.168.250.0/24"), "nonexistent0", "192.168.250.9")
            trustStore = memoryTrust
            advertise = false
            this.logger = logger
        }
        try {
            val failure = assertFailsWith<RpcFailure> { host.start() }
            assertEquals(RpcFailureKind.NotConnected, failure.kind)
            assertTrue(
                failure.diagnosticCode in setOf(
                    RpcTransportFailureCode.SelectedInterfaceNotUnique,
                    RpcTransportFailureCode.CompetingActiveInterfaces,
                ),
                "Expected selection diagnostic code, got ${failure.diagnosticCode}",
            )
            assertEquals(failure.diagnosticCode, host.diagnostics.value.lastTransportFailureCode)
            val snapshotLogs = synchronized(logs) { logs.toList() }
            assertTrue(snapshotLogs.any { it.contains("[lan/org-lan]") }, "Missing LAN org-lan log in $snapshotLogs")
            assertTrue(
                snapshotLogs.any { it.contains("[rpc] op=host.start") },
                "Missing RPC boundary log in $snapshotLogs",
            )
            assertTrue(
                JvmLanDiag.events.replayCache.any { it.contains("[org-lan]") },
                "Expected org-lan failure in JvmLanDiag replay cache",
            )
        } finally {
            JvmLanDiag.enabled = previousDiag
            host.close()
        }
    }
}
