package dev.p2pkit.core.internal

import dev.p2pkit.core.AppId
import dev.p2pkit.core.AppKilledPolicy
import dev.p2pkit.core.BackgroundPolicy
import dev.p2pkit.core.KeepAliveConfig
import dev.p2pkit.core.NetworkPathObserver
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.P2pSessionProfile
import dev.p2pkit.core.PeerAuthorizationPolicy
import dev.p2pkit.core.PeerId
import dev.p2pkit.core.ReconnectPolicy
import dev.p2pkit.core.SecurityMode
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.internal.security.noise.SECURE_V2_MAX_APP_ID_UTF8_BYTES
import dev.p2pkit.core.provisioning.NetworkProvisioningConfig
import dev.p2pkit.core.provisioning.NetworkProvisioningFactory
import dev.p2pkit.core.security.LocalSecureIdentity
import dev.p2pkit.core.security.PlatformSecurityCryptography
import dev.p2pkit.core.security.SecureIdentityService
import dev.p2pkit.core.security.platformSecurityCryptography
import dev.p2pkit.core.transfer.FileTransferConfig
import dev.p2pkit.core.transport.RegisteredTransportFactory
import dev.p2pkit.core.transport.TransportCapability
import dev.p2pkit.core.transport.TransportDescriptor
import dev.p2pkit.core.transport.TransportPair

/**
 * Builds a [P2pKitImpl] from collected DSL configuration. Called by
 * [dev.p2pkit.core.dsl.P2pKitBuilder.build]. Public so the DSL package can
 * reach it; internal-by-convention to the SDK.
 */
internal fun newP2pKit(
    appId: AppId,
    deviceName: String,
    transportFactories: List<RegisteredTransportFactory>,
    keepAlive: KeepAliveConfig,
    reconnectPolicy: ReconnectPolicy,
    backgroundPolicy: BackgroundPolicy,
    appKilledPolicy: AppKilledPolicy,
    securityMode: SecurityMode,
    provisioningConfig: NetworkProvisioningConfig,
    provisioningFactory: NetworkProvisioningFactory?,
    fileTransferConfig: FileTransferConfig,
    logger: P2pLogger,
    peerIdStorageOverride: PeerIdStorage? = null,
    secureIdentityStorageOverride: SecureIdentityStorage? = null,
    networkPathObserverOverride: NetworkPathObserver? = null,
    permissionManagerOverride: dev.p2pkit.core.permission.P2pPermissionManager? = null,
    strictSessionInvariants: Boolean = false,
    sessionSetupTimeoutMillis: Long = DEFAULT_HANDSHAKE_TIMEOUT_MS,
    beforeSessionCommitForTest: (suspend () -> Unit)? = null,
    afterOutgoingConnectForTest: (suspend () -> Unit)? = null,
    afterSessionSetupResultForTest: (suspend () -> Unit)? = null,
    discoveryRefreshTimeoutMillis: Long = DEFAULT_DISCOVERY_REFRESH_TIMEOUT_MS,
    featureOperationSettleTimeoutMillis: Long = DEFAULT_FEATURE_OPERATION_SETTLE_TIMEOUT_MS,
    beforeTerminalWatcherRemovalForTest: (suspend () -> Unit)? = null,
    securityCryptographyForTest: PlatformSecurityCryptography? = null,
    sessionProfile: P2pSessionProfile? = null
): P2pKit {
    // Establish the failure-isolating boundary before identity storage,
    // platform factories, transport construction, or any coroutine can log.
    val safeLogger = logger.failureIsolated()
    // Authorization is a whole-kit security decision. Snapshot caller-owned
    // collections before any identity or transport becomes observable so a
    // later mutation cannot silently change which remote keys are admitted.
    val frozenSecurityMode = securityMode.snapshotForKitOwnership()
    require(sessionProfile == null || frozenSecurityMode is SecurityMode.AuthenticatedV2) {
        "A restricted session profile requires authenticated protocol v2"
    }
    val secureIdentityService: SecureIdentityService?
    val secureIdentityUsage: SecureIdentityUsage?
    val secureIdentity: LocalSecureIdentity?
    val cryptography: PlatformSecurityCryptography?
    val localPeerId: PeerId

    @Suppress("DEPRECATION")
    when (frozenSecurityMode) {
        is SecurityMode.AuthenticatedV2 -> {
            val appIdByteCount = appId.value.encodeToByteArray().size
            if (appIdByteCount > SECURE_V2_MAX_APP_ID_UTF8_BYTES) {
                throw P2pError.SecurityConfigurationInvalid(
                    "Secure v2 AppId UTF-8 length exceeds $SECURE_V2_MAX_APP_ID_UTF8_BYTES bytes"
                )
            }
            cryptography = securityCryptographyForTest ?: platformSecurityCryptography()
            val secureIdentityStorage = secureIdentityStorageOverride
                ?: defaultSecureIdentityStorage(appId, safeLogger)
            secureIdentityService = SecureIdentityService(cryptography, secureIdentityStorage)
            val usage = secureIdentityService.acquireUsage(appId)
            val identity = try {
                secureIdentityService.loadOrCreate(appId)
            } catch (cause: Throwable) {
                releaseIdentityAfterConstructionFailure(cause, identity = null, usage = usage)
                throw cause
            }
            secureIdentityUsage = usage
            secureIdentity = identity
            localPeerId = identity.peerId
        }
        SecurityMode.NoneForMvp -> {
            cryptography = null
            secureIdentityService = null
            secureIdentityUsage = null
            secureIdentity = null
            val peerIdStorage = peerIdStorageOverride ?: defaultPeerIdStorage(appId, safeLogger)
            localPeerId = peerIdStorage.loadOrGenerate()
        }
    }
    return try {
        val validatedLocalPeerId = validateLocalPeerId(localPeerId)
        val pathObserver = networkPathObserverOverride ?: defaultNetworkPathObserver(safeLogger)
        val permissionManager = permissionManagerOverride ?: defaultPlatformPermissionManager(
            safeLogger,
            usesLan = transportFactories.any { it.descriptor.kind == TransportKind.LAN }
        )
        P2pKitImpl(
            appId = appId,
            deviceName = deviceName,
            localPlatform = currentPlatform(),
            localPeerId = validatedLocalPeerId,
            localSecureIdentity = secureIdentity,
            secureIdentityService = secureIdentityService,
            secureIdentityUsage = secureIdentityUsage,
            securityCryptography = cryptography,
            transportFactories = transportFactories,
            keepAlive = keepAlive,
            reconnectPolicy = reconnectPolicy,
            backgroundPolicy = backgroundPolicy,
            appKilledPolicy = appKilledPolicy,
            securityMode = frozenSecurityMode,
            provisioningConfig = provisioningConfig,
            provisioningFactory = provisioningFactory,
            fileTransferConfig = fileTransferConfig,
            permissions = permissionManager,
            logger = safeLogger,
            clock = ::systemTimeMillis,
            monotonicClock = ::monotonicTimeMillis,
            parentJob = null,
            pathObserver = pathObserver,
            strictSessionInvariants = strictSessionInvariants,
            sessionSetupTimeoutMillis = sessionSetupTimeoutMillis,
            beforeSessionCommitForTest = beforeSessionCommitForTest,
            afterOutgoingConnectForTest = afterOutgoingConnectForTest,
            afterSessionSetupResultForTest = afterSessionSetupResultForTest,
            discoveryRefreshTimeoutMillis = discoveryRefreshTimeoutMillis,
            featureOperationSettleTimeoutMillis = featureOperationSettleTimeoutMillis,
            beforeTerminalWatcherRemovalForTest = beforeTerminalWatcherRemovalForTest,
            sessionProfile = sessionProfile
        )
    } catch (cause: Throwable) {
        releaseIdentityAfterConstructionFailure(cause, secureIdentity, secureIdentityUsage)
        throw cause
    }
}

/** Preserve the construction failure while attempting every identity cleanup. */
private fun releaseIdentityAfterConstructionFailure(
    primaryFailure: Throwable,
    identity: LocalSecureIdentity?,
    usage: SecureIdentityUsage?
) {
    try {
        identity?.clearPrivate()
    } catch (cleanupFailure: Throwable) {
        primaryFailure.addDistinctSuppressed(cleanupFailure)
    }
    try {
        usage?.release()
    } catch (cleanupFailure: Throwable) {
        primaryFailure.addDistinctSuppressed(cleanupFailure)
    }
}

/** Avoid invalid self-suppression and duplicating an already-retained cause. */
internal fun Throwable.addDistinctSuppressed(additional: Throwable) {
    if (additional !== this && additional !== cause) addSuppressed(additional)
}

@Suppress("DEPRECATION")
@OptIn(dev.p2pkit.core.ExplicitSecurityRisk::class)
private fun SecurityMode.snapshotForKitOwnership(): SecurityMode = when (this) {
    is SecurityMode.AuthenticatedV2 -> copy(
        authorization = when (val policy = authorization) {
            is PeerAuthorizationPolicy.PinnedOnly -> policy.copy(
                fingerprints = policy.fingerprints.toSet()
            )
            PeerAuthorizationPolicy.RejectUnknown -> policy
            PeerAuthorizationPolicy.AcceptAnyAuthenticatedSameApp -> policy
        }
    )
    SecurityMode.NoneForMvp -> this
}

internal fun validateTransportPair(
    descriptor: TransportDescriptor,
    pair: TransportPair
) {
    val declaresData = TransportCapability.DATA in descriptor.capabilities
    val declaresDiscovery = TransportCapability.DISCOVERY in descriptor.capabilities
    val reason = when {
        declaresData != (pair.data != null) ->
            "descriptor DATA=$declaresData but built data path=${pair.data != null}"
        declaresDiscovery != (pair.discovery != null) ->
            "descriptor DISCOVERY=$declaresDiscovery but built discovery path=${pair.discovery != null}"
        pair.data != null && pair.data.type != descriptor.kind ->
            "descriptor kind ${descriptor.kind} does not match data kind ${pair.data.type}"
        pair.discovery != null && pair.discovery.type != descriptor.kind ->
            "descriptor kind ${descriptor.kind} does not match discovery kind ${pair.discovery.type}"
        else -> null
    }
    if (reason != null) {
        throw P2pError.TransportInitializationFailed(descriptor.kind, reason)
    }
}
