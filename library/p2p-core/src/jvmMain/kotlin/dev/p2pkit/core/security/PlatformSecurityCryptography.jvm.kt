package dev.p2pkit.core.security

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.jdk.JDK
import org.bouncycastle.jce.provider.BouncyCastleProvider

private val jvmSecurityCryptography: PlatformSecurityCryptography by lazy {
    val bcProvider = BouncyCastleProvider()
    val fallback = ProviderSecurityCryptography(CryptographyProvider.JDK(bcProvider))
    val fastAeadProvider = selectFastChaChaProvider("SunJCE") ?: bcProvider
    val sha256Provider = selectExplicitSha256Provider("SUN", "SunJCE") ?: bcProvider
    JceAcceleratedSecurityCryptography(
        delegate = fallback,
        aeadProvider = fastAeadProvider,
        sha256Provider = sha256Provider,
    )
}

internal actual fun platformSecurityCryptography(): PlatformSecurityCryptography =
    jvmSecurityCryptography
