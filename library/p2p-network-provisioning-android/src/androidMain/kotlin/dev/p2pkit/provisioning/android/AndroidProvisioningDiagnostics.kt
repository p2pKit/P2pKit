package dev.p2pkit.provisioning.android

import android.net.wifi.WifiManager.LocalOnlyHotspotCallback
import dev.p2pkit.core.NetworkProvisioningError
import dev.p2pkit.core.permission.P2pPermission
import dev.p2pkit.core.provisioning.ManualConnectionInfo
import dev.p2pkit.core.provisioning.ProvisioningContext
import dev.p2pkit.core.provisioning.WifiCredentials
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext

/**
 * Stateless Android provisioning helpers: interface address scanning, manual
 * connection info snapshots, hotspot credential reads, and exception/reason
 * classification.
 */
internal class AndroidProvisioningDiagnostics(
    private val ctx: ProvisioningContext,
    private val wifi: WifiManagerWrapper,
    private val addressScanDispatcher: CoroutineDispatcher
) {

    internal suspend fun buildManualInfo(preScannedHosts: List<String>? = null): ManualConnectionInfo? {
        val port = ctx.lanTcpPort() ?: return null
        val hosts = preScannedHosts ?: collectInterfaceIPs()
        if (hosts.isEmpty()) return null
        return ManualConnectionInfo(
            hostAddresses = hosts,
            port = port,
            appId = ctx.appId,
            peerId = ctx.localPeerId,
            deviceName = ctx.localDeviceName,
            fingerprint = ctx.localFingerprint,
            pairingQr = ctx.localPairingQr
        )
    }

    internal fun readHotspotCredentials(handle: HotspotHandle): Result<WifiCredentials?> = try {
        Result.success(handle.getCredentials())
    } catch (failure: CancellationException) {
        throw failure
    } catch (failure: Exception) {
        Result.failure(failure)
    }

    internal fun mapStartException(e: Throwable): NetworkProvisioningError {
        if (!hasProvisioningSecurityCause(e)) return NetworkProvisioningError.PlatformError(e)
        // Inspect current prerequisites only after an actual platform denial.
        // OEM message text is not evidence: a normal/install-time permission
        // or another SecurityException must not trigger an unrelated prompt.
        val observed = try {
            wifi.permissionState()
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            return NetworkProvisioningError.PlatformError(e)
        }
        val missing = when {
            observed.runtimePermissionGranted == false -> wifi.requiredRuntimePermission()
            observed.runtimePermissionGranted == true && observed.locationEnabled == false -> P2pPermission.Location
            else -> return NetworkProvisioningError.PlatformError(e)
        }
        return NetworkProvisioningError.PermissionMissingForProvisioning(listOf(missing))
    }

    /**
     * Decode the AOSP `LocalOnlyHotspotCallback` reason code into a human
     * label. Codes are stable since API 26.
     */
    internal fun reasonCodeName(code: Int): String = when (code) {
        LocalOnlyHotspotCallback.ERROR_NO_CHANNEL -> "NO_CHANNEL"
        LocalOnlyHotspotCallback.ERROR_GENERIC -> "GENERIC"
        LocalOnlyHotspotCallback.ERROR_INCOMPATIBLE_MODE -> "INCOMPATIBLE_MODE"
        LocalOnlyHotspotCallback.ERROR_TETHERING_DISALLOWED -> "TETHERING_DISALLOWED"
        -1 -> "STOPPED_BEFORE_START"
        else -> "UNKNOWN($code)"
    }

    internal suspend fun collectInterfaceIPs(): List<String> = withContext(addressScanDispatcher) {
        wifi.scanInterfaceAddresses()
    }
}
