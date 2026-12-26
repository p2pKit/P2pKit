package dev.p2pkit.sample.diagnostics

import dev.p2pkit.core.P2pError
import dev.p2pkit.core.transfer.FileTransferState
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SampleConsoleTest {
    @Test
    fun messageSummariesContainOnlyTypeSizeAndOpaquePeer() {
        val body = "synthetic private message 👋"
        val peer = "synthetic peer identifier"
        val size = body.toByteArray().size.toLong()
        assertEquals(
            "incoming from ${anonymizeIdentifier(peer)}: <text ${size}B>",
            SampleConsole.received(peer, true, size)
        )
        val binary = SampleConsole.received(peer, false, size)
        assertTrue(binary.contains("<binary ${size}B>"))
        val sent = SampleConsole.sendingText(2, size)
        assertTrue(sent.contains("<text ${size}B>"))
        assertTrue(sent.contains("not remote processing"))
        for (line in listOf(binary, sent)) {
            assertFalse(line.contains(body))
            assertFalse(line.contains(peer))
        }
    }

    @Test
    fun identifierHasTheSameKnownVectorAsSwiftAndNoControlCharacters() {
        assertEquals("anon-ba7816bf8f01cfea", SampleConsole.identifier("abc"))
        assertTrue(SampleConsole.identifier("name\u001b[31m\n☃").matches(Regex("anon-[0-9a-f]{16}")))
    }

    @Test
    fun sdkLoggerNeverRendersFreeTextCausesOrStackTraces() {
        val lines = mutableListOf<Pair<String, String>>()
        val logger = SampleConsoleLogger { level, line -> lines += level to line }
        val canary = "synthetic-body Alice /private/example.txt 192.0.2.9"
        val failure = object : IllegalStateException(canary, Exception(canary)) {
            override fun toString(): String = error("must not stringify exceptions")
        }
        logger.debug(canary)
        logger.info(canary)
        logger.warn(canary, failure)
        logger.error(canary, failure)
        assertEquals(listOf("D", "I", "W", "E"), lines.map { it.first })
        lines.forEach { (_, line) ->
            assertTrue(line.startsWith("SDK event (details omitted)"))
            assertFalse(line.contains(canary))
            assertFalse(line.contains("private"))
        }
    }

    @Test
    fun transferFailuresAndPeerReasonsCannotReachTheConsole() {
        val canary = "private transfer rejection /Users/example/name.txt"
        assertEquals("Rejected", SampleConsole.transferState(FileTransferState.Rejected(canary)))
        assertEquals("Cancelled", SampleConsole.transferState(FileTransferState.Cancelled(canary)))
        val failed = SampleConsole.transferState(FileTransferState.Failed(P2pError.ConnectionFailed(canary)))
        assertEquals("Failed(ConnectionFailed)", failed)
        assertEquals("Sending(progress=0.5)", SampleConsole.transferState(FileTransferState.Sending(0.5f)))
        assertEquals("Failed", SampleConsole.stateLabel("Failed(error=$canary)"))
        assertEquals("Rejected", SampleConsole.stateLabel("Rejected: $canary"))
        assertEquals("Unknown", SampleConsole.stateLabel(canary))
        assertEquals("pending", SampleConsole.stateLabel(null))
        DiagnosticOutcome.entries.forEach {
            assertEquals(it.name, SampleConsole.stateLabel(it.name))
            assertEquals("Unknown", SampleConsole.stateLabel("${it.name}: $canary"))
        }
    }

    @Test
    fun sdkLoggerClassifiesKnownCategoriesWithoutEchoingDetails() {
        val cases = listOf(
            "BuildInfo: p2pkit@abc1234 /private/secret" to "build-info",
            "Identity mismatch for Alice 192.0.2.9" to "auth",
            "Authentication rejected for Bob" to "auth",
            "Authorization denied for peer-1" to "auth",
            "Protocol version 2 frame /private/path" to "protocol",
            "Reconnect attempt 2 for 192.0.2.9" to "reconnect",
            "Provisioning LAN fallback on 10.0.0.1" to "provisioning",
            "Hotspot lease ready for Alice" to "provisioning",
            "Inbound socket from 192.0.2.9" to "inbound",
            "Handshake completed with Alice" to "handshake",
            "Keepalive tick for Alice" to "keepalive",
            "Keep-alive missed from Bob" to "keepalive",
            "Ping round-trip 4ms for Alice" to "keepalive",
            "Advertising service _p2pkit2._tcp" to "advertising",
            "Discovery browser ready on 192.0.2.9" to "discovery",
            "Transfer 42 progressed for Alice" to "transfer",
            "File chunk written to /private/secret.bin" to "transfer",
            "Read timeout after 6000ms" to "timeout",
            "Session state updated for Alice" to "session",
            "Engine started on 192.0.2.9" to "lifecycle",
            "Service stopped cleanly" to "lifecycle",
            "Socket closed by Bob" to "lifecycle",
            "Authentication failed during handshake session start" to "auth"
        )
        val emitted = mutableListOf<String>()
        val logger = SampleConsoleLogger { _, line -> emitted += line }

        for ((message, expectedCategory) in cases) {
            emitted.clear()
            logger.info(message)
            val line = emitted.single()
            assertEquals("SDK event (details omitted) [$expectedCategory]", line)
            for (canary in listOf("Alice", "Bob", "/private/", "192.0.2.9", "10.0.0.1", "secret")) {
                assertFalse(line.contains(canary))
            }
        }

        emitted.clear()
        logger.info("Stopping transport cleanly")
        assertEquals("SDK event (details omitted) [lifecycle]", emitted.single())

        emitted.clear()
        logger.info("Dropping unrecognized diagnostic frame")
        assertEquals("SDK event (details omitted)", emitted.single())

        emitted.clear()
        logger.info("Unclassified diagnostic note Alice /private/secret 192.0.2.9")
        assertEquals("SDK event (details omitted)", emitted.single())

        emitted.clear()
        logger.error("Handshake failed for /private/secret", IllegalStateException("secret-cause"))
        assertEquals(
            "SDK event (details omitted) [handshake]; errorType=IllegalStateException",
            emitted.single()
        )
    }
}
