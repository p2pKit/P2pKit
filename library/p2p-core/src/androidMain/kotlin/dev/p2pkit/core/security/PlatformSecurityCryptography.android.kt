package dev.p2pkit.core.security

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.jdk.JDK
import org.bouncycastle.jce.provider.BouncyCastleProvider

private val androidSecurityCryptography: PlatformSecurityCryptography by lazy {
    val bcProvider = BouncyCastleProvider()
    val fallback = ProviderSecurityCryptography(CryptographyProvider.JDK(bcProvider))
    // Prefer Conscrypt/BoringSSL ("AndroidOpenSSL") on Android API 28+, or "SunJCE" on host JVM;
    // fall back to explicit BouncyCastle on Android API 24-27.
    val fastAeadProvider = selectFastChaChaProvider("AndroidOpenSSL", "SunJCE") ?: bcProvider
    val sha256Provider = selectExplicitSha256Provider("AndroidOpenSSL", "SUN", "SunJCE") ?: bcProvider
    JceAcceleratedSecurityCryptography(
        delegate = fallback,
        aeadProvider = fastAeadProvider,
        sha256Provider = sha256Provider,
    )
}

internal actual fun platformSecurityCryptography(): PlatformSecurityCryptography =
    androidSecurityCryptography
