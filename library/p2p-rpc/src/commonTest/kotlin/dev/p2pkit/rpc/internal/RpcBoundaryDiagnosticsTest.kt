package dev.p2pkit.rpc.internal

import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.TransportKind
import dev.p2pkit.rpc.RpcDiagnostics
import dev.p2pkit.rpc.RpcFailure
import dev.p2pkit.rpc.RpcFailureKind
import dev.p2pkit.rpc.RpcFailurePhase
import dev.p2pkit.rpc.RpcTransportFailureCode
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RpcBoundaryDiagnosticsTest {

    @Test
    fun classifiesSelectionTransportAndSecurityFailuresWithoutLeakingSecrets() {
        val competing = P2pError.TransportStartFailed(
            TransportKind.LAN,
            "Selected organization LAN interface is unavailable (CompetingActiveInterfaces:5)",
            P2pError.ConnectionFailed(
                "Selected organization LAN interface is unavailable (CompetingActiveInterfaces:5)"
            ),
        )
        assertEquals(RpcTransportFailureCode.CompetingActiveInterfaces, classifyRpcTransportFailure(competing))

        val missingIf = P2pError.ConnectionFailed(
            "Selected organization LAN interface is unavailable (SelectedInterfaceNotUnique)"
        )
        assertEquals(RpcTransportFailureCode.SelectedInterfaceNotUnique, classifyRpcTransportFailure(missingIf))

        val nativeErr = IllegalStateException("Scoped TCP native admission failed; no portable fallback")
        assertEquals(RpcTransportFailureCode.NativeAdapterUnavailable, classifyRpcTransportFailure(nativeErr))

        val pathErr = P2pError.ConnectionFailed("Organization LAN path validation failed")
        assertEquals(RpcTransportFailureCode.PathPolicyRejected, classifyRpcTransportFailure(pathErr))

        assertEquals(
            RpcTransportFailureCode.ConnectRefused,
            classifyRpcTransportFailure(
                P2pError.ConnectionFailed(
                    "TCP connect candidates failed: [192.168.1.5:54154 -> refused (ECONNREFUSED)]"
                ),
            ),
        )
        assertEquals(
            RpcTransportFailureCode.ConnectTimeout,
            classifyRpcTransportFailure(
                P2pError.ConnectionFailed(
                    "TCP connect candidates failed: [192.168.1.5:54154 -> timed out after 10000ms]"
                ),
            ),
        )
        assertEquals(
            RpcTransportFailureCode.NoRouteToHost,
            classifyRpcTransportFailure(
                P2pError.ConnectionFailed(
                    "TCP connect candidates failed: [192.168.1.5:54154 -> unreachable (EHOSTUNREACH)]"
                ),
            ),
        )
        assertEquals(
            RpcTransportFailureCode.ConnectTimeout,
            classifyRpcTransportFailure(P2pError.ConnectionFailed("iOS LAN connect timed out after 10000ms")),
        )
        assertEquals(
            RpcTransportFailureCode.SelectedInterfaceUnsafeOrDown,
            classifyRpcTransportFailure(
                P2pError.ConnectionFailed("iOS LAN TCP parameters unavailable (returned null)"),
            ),
        )
        assertEquals(
            RpcTransportFailureCode.NetworkIoFailed,
            classifyRpcTransportFailure(P2pError.ConnectionFailed("socket reset by peer")),
        )

        assertEquals(
            RpcTransportFailureCode.IdentityMismatch,
            classifyRpcTransportFailure(P2pError.AuthenticatedIdentityMismatch("secret-pin-1234")),
        )
        assertEquals(
            RpcTransportFailureCode.AuthenticationFailed,
            classifyRpcTransportFailure(P2pError.AuthenticationFailed("secret-handshake")),
        )
        assertEquals(
            RpcTransportFailureCode.VersionMismatch,
            classifyRpcTransportFailure(P2pError.VersionMismatch(2, 1)),
        )
        assertEquals(
            RpcTransportFailureCode.DiscoveryStartFailed,
            classifyRpcTransportFailure(
                P2pError.TransportStartFailed(TransportKind.LAN, "multicast failed"),
                discoveryContext = true,
            ),
        )
    }

    @Test
    fun boundaryRecordsDiagnosticCodeLogsRedactedSummaryAndIsolatesThrowingLogger() = runTest {
        val warnings = mutableListOf<String>()
        val logger = object : P2pLogger {
            override fun debug(message: String) {}
            override fun info(message: String) {}
            override fun warn(message: String, throwable: Throwable?) {
                warnings += message
            }
            override fun error(message: String, throwable: Throwable?) {}
        }
        var recorded: RpcTransportFailureCode = RpcTransportFailureCode.None
        val failure = assertFailsWith<RpcFailure> {
            rpcBoundary(
                operation = "client.open",
                logger = logger,
                onFailure = { recorded = it },
            ) {
                throw P2pError.ConnectionFailed(
                    "Selected organization LAN interface is unavailable (CompetingActiveInterfaces:4) 192.168.1.9"
                )
            }
        }
        assertEquals(RpcFailureKind.NotConnected, failure.kind)
        assertEquals(RpcFailurePhase.Negotiation, failure.phase)
        assertEquals(RpcTransportFailureCode.CompetingActiveInterfaces, failure.diagnosticCode)
        assertEquals(RpcTransportFailureCode.CompetingActiveInterfaces, recorded)
        assertNull(failure.cause)
        assertEquals("RPC NotConnected (Negotiation; NotSent; CompetingActiveInterfaces)", failure.message)
        assertFalse(failure.message.orEmpty().contains("192.168.1.9"))
        assertEquals(
            listOf("[rpc] op=client.open kind=NotConnected phase=Negotiation code=CompetingActiveInterfaces"),
            warnings,
        )

        val throwingLogger = object : P2pLogger {
            override fun debug(message: String) {
                throw IllegalStateException("boom")
            }
            override fun info(message: String) {
                throw IllegalStateException("boom")
            }
            override fun warn(message: String, throwable: Throwable?) {
                throw IllegalStateException("boom")
            }
            override fun error(message: String, throwable: Throwable?) {
                throw IllegalStateException("boom")
            }
        }
        val isolated = assertFailsWith<RpcFailure> {
            rpcBoundary(operation = "host.start", logger = throwingLogger) {
                throw P2pError.AuthenticationFailed("secret-key")
            }
        }
        assertEquals(RpcFailureKind.Authentication, isolated.kind)
        assertEquals(RpcTransportFailureCode.AuthenticationFailed, isolated.diagnosticCode)
        assertFalse(isolated.message.orEmpty().contains("secret-key"))
    }

    @Test
    fun legacyDefaultRpcFailureAndDiagnosticsRemainBackwardCompatible() {
        val legacy = RpcFailure(RpcFailureKind.NotConnected, RpcFailurePhase.Negotiation)
        assertEquals(RpcTransportFailureCode.None, legacy.diagnosticCode)
        assertEquals("RPC NotConnected (Negotiation; NotSent)", legacy.message)

        val diag = RpcDiagnostics()
        assertEquals(RpcTransportFailureCode.None, diag.lastTransportFailureCode)
        assertTrue(diag.toString().contains("lastTransportFailureCode=None"))
    }
}
