package dev.p2pkit.transport.lan

import android.content.Context
import android.net.ConnectivityManager
import dev.p2pkit.core.TransportKind
import dev.p2pkit.core.dsl.TransportsBuilder
import dev.p2pkit.core.transport.TransportContext
import dev.p2pkit.core.transport.TransportDescriptor
import dev.p2pkit.core.transport.TransportFactory
import dev.p2pkit.core.transport.TransportPair

/**
 * Register the LAN transport (JmDNS discovery + TCP data) on Android.
 *
 * v0.5 (task #25) swapped the previous `NsdManager`-based discovery for
 * in-process JmDNS so the SDK owns the mDNS cache. `Context` is still
 * required because the multicast-lock and connectivity-manager hooks
 * are obtained from `Context.getSystemService`. Only
 * [Context.getApplicationContext] is held, so a short-lived Activity is
 * safe to pass.
 *
 * Usage:
 *
 * ```kotlin
 * P2pKit.create {
 *     appId = AppId("com.example")
 *     deviceName = "My Phone"
 *     transports { lan(applicationContext) }
 * }
 * ```
 *
 * Base normal permissions in `AndroidManifest.xml` (not runtime requests):
 * - `android.permission.INTERNET` (install-time)
 * - `android.permission.ACCESS_NETWORK_STATE` (install-time)
 * - `android.permission.ACCESS_WIFI_STATE` (install-time)
 * - `android.permission.CHANGE_WIFI_MULTICAST_STATE` (install-time; needed for
 *   mDNS reception on some devices/Wi-Fi states)
 *
 * On device API 37+ with application target SDK 37+, raw LAN also requires
 * `android.permission.ACCESS_LOCAL_NETWORK`: declare it in the final app and
 * request its runtime grant. Do not add it to apps targeting SDK 36 or lower.
 * The default kit permission manager reports the live
 * [dev.p2pkit.core.permission.P2pPermission.LocalNetwork] requirement; the host
 * owns prompts and must preflight direct start/connect calls too.
 *
 * `NEARBY_WIFI_DEVICES` / `ACCESS_FINE_LOCATION` belong to optional network
 * provisioning operations, not ordinary base LAN startup. Keep the kit's
 * default manager and query `AndroidP2pPermissionManager` separately before
 * hotspot/join operations; the app owns those prompts as well.
 *
 * The actual `ServerSocket(0)` bind happens inside the transport's `start()`
 * (called by [dev.p2pkit.core.P2pKit.start], or lazily by the first
 * `startAdvertising` / `connect`). Factory construction has no blocking I/O.
 */
public fun TransportsBuilder.lan(applicationContext: Context) {
    register(AndroidLanTransportFactory(applicationContext.applicationContext))
}

/** Explicit organization LAN with no cellular/VPN, hotspot, default-route or DNS fallback. */
public fun TransportsBuilder.lan(applicationContext: Context, policy: OrganizationLan, role: LanRole) {
    register(AndroidLanTransportFactory(applicationContext.applicationContext, policy, role))
}

internal class AndroidLanTransportFactory(
    private val androidContext: Context,
    private val policy: OrganizationLan? = null,
    private val role: LanRole = LanRole.Host
) : TransportFactory {
    override val descriptor: TransportDescriptor =
        TransportDescriptor.dataAndDiscovery(TransportKind.LAN)

    override fun build(context: TransportContext): TransportPair {
        val connectivity = androidContext.getSystemService(Context.CONNECTIVITY_SERVICE)
            as ConnectivityManager
        val networkState = AndroidLanNetworkState(
            resolveCurrentTarget = {
                if (policy == null) currentAndroidLanBindTarget(connectivity)
                else organizationAndroidTarget(policy, connectivity)
            },
            requireFresh = policy != null
        )
        val registration = LanServiceRegistration(
            appId = context.appId,
            localPeerId = context.localPeerId,
            deviceName = context.deviceName,
            platform = context.platform,
            securityProfile = context.securityProfile,
            fingerprint = context.localFingerprint,
            advertisedAddress = policy?.localAddress?.takeIf { context.localFingerprint != null },
        )
        return TransportPair(
            data = AndroidLanDataTransport(
                registration, networkState, policy = policy, role = role, logger = context.logger,
            ),
            discovery = AndroidLanDiscoveryTransport(androidContext, registration, networkState, policy, role)
        )
    }
}
