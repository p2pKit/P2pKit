package dev.p2pkit.core.internal

import dev.p2pkit.core.AppId
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pSessionProfile
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerAdmission
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.PeerIdentity
import dev.p2pkit.core.Platform
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.internal.security.AuthenticatedV2SecurityEngine
import dev.p2pkit.core.internal.security.noise.NoiseAuthenticationException
import dev.p2pkit.core.internal.security.noise.NoiseRole
import dev.p2pkit.core.protocol.P2pProtocol
import dev.p2pkit.core.protocol.ProtocolConstants
import dev.p2pkit.core.protocol.ProtocolEvent
import dev.p2pkit.core.protocol.ProtocolFeatures
import dev.p2pkit.core.protocol.ProtocolSessionState
import dev.p2pkit.core.security.LocalSecureIdentity
import dev.p2pkit.core.transport.DataTransport
import dev.p2pkit.core.transport.OutboundRoute
import dev.p2pkit.core.transport.OutboundRouteConnection
import dev.p2pkit.core.transport.RawConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Runs the transport security establishment and HELLO handshake for both
 * initial session setups and reconnect attempts.
 */
internal class SessionHandshakeRunner(
    private val scope: CoroutineScope,
    private val protocol: P2pProtocol,
    private val securityMode: SecurityMode,
    private val localSecureIdentity: LocalSecureIdentity?,
    private val authenticatedSecurity: AuthenticatedV2SecurityEngine?,
    private val localAppId: AppId,
    private val localPeerId: PeerId,
    private val localDeviceName: String,
    private val localPlatform: Platform,
    private val localTransports: Set<TransportKind>,
    private val setupTimeoutMillis: Long,
    private val logger: P2pLogger,
    private val sessionProfile: P2pSessionProfile?
) {
    /**
     * Establishes the whole-kit security profile and then performs HELLO over
     * that stream. The sole protocol reader is deliberately created only after
     * authenticated v2 succeeds; it can never consume or bypass raw Noise
     * bytes. One deadline covers preface, Noise, encrypted HELLO, validation,
     * and publication inputs.
     */
    @Suppress("DEPRECATION")
    internal suspend fun runHandshake(
        rawConnection: RawConnection,
        expectedPeer: Peer?,
        expectedFingerprint: PeerFingerprint?,
        isManualPeer: Boolean,
        isIncoming: Boolean,
        expectedAdmission: PeerAdmission? = null,
        outboundTransport: DataTransport? = null
    ): HandshakeOutputs {
        var selectedConnection: RawConnection? = null
        var securityEngineEntered = false
        var eventChannel: Channel<ProtocolEvent>? = null
        var readerJob: Job? = null
        var transferred = false

        try {
            return withTimeout(setupTimeoutMillis) {
                val protocolVersion: Byte
                val peerIdentityBeforeHello: PeerIdentity?
                selectedConnection = when (val mode = securityMode) {
                    is SecurityMode.AuthenticatedV2 -> {
                        protocolVersion = ProtocolConstants.SECURE_VERSION
                        val identity = checkNotNull(localSecureIdentity) {
                            "Authenticated v2 requires a loaded local identity"
                        }
                        val engine = checkNotNull(authenticatedSecurity) {
                            "Authenticated v2 requires the built-in security engine"
                        }
                        securityEngineEntered = true
                        engine.establish(
                            rawConnection = rawConnection,
                            parentScope = scope,
                            role = if (isIncoming) NoiseRole.Responder else NoiseRole.Initiator,
                            appId = localAppId,
                            localIdentity = identity,
                            authorization = mode.authorization,
                            expectedPeerId = expectedPeer?.id,
                            expectedFingerprint = expectedFingerprint,
                            sessionProfile = sessionProfile
                        ).also { secure ->
                            peerIdentityBeforeHello = secure.peerIdentity
                        }
                    }
                    SecurityMode.NoneForMvp -> {
                        protocolVersion = ProtocolConstants.LEGACY_VERSION
                        peerIdentityBeforeHello = null
                        rawConnection
                    }
                }

                val admission = sessionProfile?.decide(checkNotNull(peerIdentityBeforeHello))
                    ?: PeerAdmission.Trusted
                if (admission == PeerAdmission.Rejected) {
                    throw P2pError.AuthorizationRejected("Authenticated admission was revoked")
                }
                // Reconnect preserves the public session's captured admission. An approval or
                // downgrade requires a new session, not a new epoch on the old one. Check before
                // allocating the protocol channel/reader so it cannot retain a larger payload.
                if (expectedAdmission != null && admission != expectedAdmission) {
                    throw P2pError.AuthorizationRejected("Reconnect cannot change session admission")
                }

                // Bounded protocol queue. In secure mode this is the first and
                // only reader ever created above the raw transport pump.
                val channel = Channel<ProtocolEvent>(
                    capacity = if (sessionProfile == null) 256 else 16,
                    onUndeliveredElement = ProtocolEvent::release
                )
                eventChannel = channel
                val connection = checkNotNull(selectedConnection)
                val protocolState = ProtocolSessionState(
                    localPeerId = localPeerId.value,
                    secure = securityMode is SecurityMode.AuthenticatedV2,
                    localFeatures = when {
                        sessionProfile != null -> setOf(ProtocolFeatures.APP_MESSAGE_ENVELOPE_V1)
                        securityMode is SecurityMode.AuthenticatedV2 -> ProtocolFeatures.SECURE_V2
                        else -> emptySet()
                    },
                    restrictedApplicationBytes = sessionProfile?.let {
                        if (admission == PeerAdmission.EnrollmentOnly) 4_096 else it.maxApplicationBytes
                    }
                )
                val launchedReader = scope.launch {
                    try {
                        protocol.events(connection, protocolState).collect { event ->
                            if (sessionProfile == null) {
                                channel.send(event)
                            } else if (channel.trySend(event).isFailure) {
                                event.release()
                                throw P2pError.ProtocolError("Restricted protocol event queue is full")
                            }
                        }
                        channel.close()
                    } catch (e: CancellationException) {
                        channel.close()
                        throw e
                    } catch (e: NoiseAuthenticationException) {
                        channel.close(
                            P2pError.AuthenticationFailed(
                                "Secure record authentication failed"
                            ).also { it.underlying = e }
                        )
                    } catch (e: Throwable) {
                        channel.close(e)
                    }
                }
                readerJob = launchedReader

                val peerHello = performHandshake(
                    protocol = protocol,
                    connection = connection,
                    events = channel,
                    localAppId = localAppId,
                    localPeerId = localPeerId,
                    localDeviceName = localDeviceName,
                    localPlatform = localPlatform,
                    localTransports = localTransports,
                    protocolState = protocolState,
                    protocolVersion = protocolVersion,
                    handshakeTimeoutMillis = setupTimeoutMillis,
                    logger = logger
                )

                if (sessionProfile != null &&
                    !protocolState.supports(ProtocolFeatures.APP_MESSAGE_ENVELOPE_V1)
                ) {
                    sendHandshakeErrorBestEffort(connection, "missing required envelope feature")
                    throw P2pError.ProtocolError(
                        "Restricted session requires ${ProtocolFeatures.APP_MESSAGE_ENVELOPE_V1}"
                    )
                }

                val peerIdentity = when (securityMode) {
                    is SecurityMode.AuthenticatedV2 -> {
                        val authenticated = checkNotNull(peerIdentityBeforeHello)
                        if (peerHello.peerId != authenticated.peerId.value) {
                            sendHandshakeErrorBestEffort(connection, "authenticated identity mismatch")
                            throw P2pError.AuthenticatedIdentityMismatch(
                                "Encrypted HELLO did not match the authenticated key-derived identity"
                            )
                        }
                        authenticated
                    }
                    SecurityMode.NoneForMvp -> PeerIdentity(PeerId(peerHello.peerId), null)
                }

                if (peerIdentity.peerId == localPeerId) {
                    sendHandshakeErrorBestEffort(connection, "peer identity collision with local")
                    throw if (securityMode is SecurityMode.AuthenticatedV2) {
                        P2pError.AuthenticatedIdentityMismatch(
                            "Remote authenticated as the local identity"
                        )
                    } else {
                        P2pError.HandshakeRejected("Remote HELLO claims our own peerId")
                    }
                }

                val helloPeer = peerHello.toPeer()
                val resolvedPeer = when (securityMode) {
                    is SecurityMode.AuthenticatedV2 -> helloPeer.copy(id = peerIdentity.peerId)
                    SecurityMode.NoneForMvp -> {
                        if (expectedPeer != null && !isManualPeer &&
                            peerHello.peerId != expectedPeer.id.value
                        ) {
                            sendHandshakeErrorBestEffort(connection, "peerId mismatch")
                            throw P2pError.HandshakeRejected(
                                "Remote HELLO peerId mismatch for the selected peer"
                            )
                        }
                        if (expectedPeer == null) helloPeer else expectedPeer
                    }
                }

                HandshakeOutputs(
                    secureConnection = connection,
                    events = channel,
                    readerJob = launchedReader,
                    resolvedPeer = resolvedPeer,
                    peerIdentity = peerIdentity,
                    protocolState = protocolState,
                    admission = admission,
                    outboundRoute = selectedOutboundRoute(rawConnection, outboundTransport, isIncoming)
                )
            }.also { transferred = true }
        } catch (e: TimeoutCancellationException) {
            // Nested withTimeout calls reuse TimeoutCancellationException for
            // both their own deadline and a cancelled caller's deadline. If
            // our parent context is no longer active, the caller owns this
            // cancellation; preserve it instead of reporting a false
            // authentication/HELLO timeout. Cleanup still owns the raw stream
            // and gets the same bounded clean-close opportunity as any other
            // caller cancellation.
            if (!currentCoroutineContext().isActive) {
                cleanupHandshake(
                    rawConnection,
                    selectedConnection,
                    readerJob,
                    securityEngineEntered = securityEngineEntered,
                    sendCleanClose = true
                )?.let(e::addSuppressed)
                throw e
            }
            cleanupHandshake(
                rawConnection,
                selectedConnection,
                readerJob,
                securityEngineEntered = securityEngineEntered
            )?.let(e::addSuppressed)
            throw if (securityMode is SecurityMode.AuthenticatedV2) {
                P2pError.AuthenticationFailed(
                    "Authenticated protocol v2 setup timed out after $setupTimeoutMillis ms"
                ).also { it.underlying = e }
            } else {
                P2pError.HandshakeRejected(
                    "Plaintext HELLO timed out after $setupTimeoutMillis ms"
                )
            }
        } catch (e: CancellationException) {
            cleanupHandshake(
                rawConnection,
                selectedConnection,
                readerJob,
                securityEngineEntered = securityEngineEntered,
                sendCleanClose = true
            )?.let(e::addSuppressed)
            throw e
        } catch (e: P2pError) {
            cleanupHandshake(
                rawConnection,
                selectedConnection,
                readerJob,
                securityEngineEntered = securityEngineEntered
            )?.let(e::addSuppressed)
            throw e
        } catch (e: Throwable) {
            cleanupHandshake(
                rawConnection,
                selectedConnection,
                readerJob,
                securityEngineEntered = securityEngineEntered
            )?.let(e::addSuppressed)
            throw if (securityMode is SecurityMode.AuthenticatedV2) {
                P2pError.AuthenticationFailed(
                    "Authenticated protocol v2 setup failed"
                ).also { it.underlying = e }
            } else {
                P2pError.ConnectionFailed("Plaintext HELLO failed: ${e.message}").also {
                    it.underlying = e
                }
            }
        } finally {
            if (!transferred) eventChannel?.cancel()
        }
    }

    private fun selectedOutboundRoute(
        raw: RawConnection,
        transport: DataTransport?,
        isIncoming: Boolean
    ): OutboundRoute? {
        if (isIncoming || transport == null) return null
        return try {
            (raw as? OutboundRouteConnection)?.outboundRoute?.takeIf {
                it.transport === transport && it.isCurrent
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Throwable) {
            // This optional receipt is not part of successful authentication. Broken provider
            // metadata grants no protection; it must not leak or reject the owned secure stream.
            null
        }
    }

    private suspend fun cleanupHandshake(
        rawConnection: RawConnection,
        selectedConnection: RawConnection?,
        readerJob: Job?,
        securityEngineEntered: Boolean = false,
        sendCleanClose: Boolean = false
    ): Throwable? = withContext(NonCancellable) {
        val issues = mutableListOf<CleanupIssue>()
        // Once AuthenticatedV2SecurityEngine.establish is entered, it exclusively
        // owns and closes rawConnection on failure. Before entry, we still own it.
        val connectionToClose = selectedConnection ?: rawConnection.takeIf {
            !securityEngineEntered
        }
        // Targeted setup cancellation happens while the transport is still
        // open. Keep the reader alive until CLOSE has had its bounded send
        // opportunity: cancelling an Apple receive first calls
        // nw_connection_cancel and makes the clean frame impossible.
        val closeSend = if (sendCleanClose && selectedConnection != null) {
            CoroutineScope(currentCoroutineContext()).launch(start = CoroutineStart.UNDISPATCHED) {
                runCatching { protocol.sendClose(selectedConnection) }
            }.also { job ->
                withTimeoutOrNull(HANDSHAKE_CLEANUP_TIMEOUT_MS) { job.join() }
            }
        } else {
            null
        }
        try {
            readerJob?.cancel()
            if (connectionToClose != null) {
                captureCleanupIssue(
                    resource = "handshake connection",
                    timeoutMillis = HANDSHAKE_CLEANUP_TIMEOUT_MS,
                    preserveCancellation = false
                ) {
                    connectionToClose.close()
                }?.let(issues::add)
            }
        } finally {
            closeSend?.cancel()
        }
        closeSend?.let { sender ->
            captureCleanupIssue(
                resource = "handshake CLOSE sender",
                timeoutMillis = HANDSHAKE_CLEANUP_TIMEOUT_MS,
                preserveCancellation = false
            ) {
                sender.join()
            }?.let(issues::add)
        }
        readerJob?.let { reader ->
            captureCleanupIssue(
                resource = "handshake protocol reader",
                timeoutMillis = HANDSHAKE_CLEANUP_TIMEOUT_MS,
                preserveCancellation = false
            ) {
                reader.join()
            }?.let(issues::add)
        }
        issues.takeIf { it.isNotEmpty() }?.let {
            CleanupAggregateException("handshake cleanup", it.toList())
        }
    }

    private suspend fun sendHandshakeErrorBestEffort(connection: RawConnection, reason: String) {
        try {
            protocol.sendError(connection, reason)
        } catch (cancelled: CancellationException) {
            currentCoroutineContext().ensureActive()
            logger.debug(
                "Unable to send handshake rejection to peer: " +
                    "CancellationException from active protocol callback"
            )
        } catch (failure: Throwable) {
            logger.debug(
                "Unable to send handshake rejection to peer: " +
                    "${failure::class.simpleName}: ${failure.message ?: ""}"
            )
        }
    }
}

internal data class HandshakeOutputs(
    val secureConnection: RawConnection,
    val events: ReceiveChannel<ProtocolEvent>,
    val readerJob: Job,
    val resolvedPeer: Peer,
    val peerIdentity: PeerIdentity,
    val protocolState: ProtocolSessionState,
    val admission: PeerAdmission = PeerAdmission.Trusted,
    val outboundRoute: OutboundRoute? = null
)

/** Per-resource bound used only while rolling back an incomplete handshake. */
internal const val HANDSHAKE_CLEANUP_TIMEOUT_MS: Long = 2_000
