package dev.p2pkit.core.internal

import dev.p2pkit.core.internal.security.JceSha256Hasher
import dev.p2pkit.core.internal.security.Sha256Hasher
import dev.p2pkit.core.protocol.ProtocolSessionState
import dev.p2pkit.core.security.JceAcceleratedSecurityCryptography
import dev.p2pkit.core.security.platformSecurityCryptography
import java.lang.reflect.Modifier
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

class CoreConcurrencyAndCryptoHardeningJvmTest {
    @Test
    fun epochAndProtocolLockFreeReadFieldsAreVolatile() {
        assertVolatileField(SessionEpochManager::class.java, "connection")
        assertVolatileField(SessionEpochManager::class.java, "protocolState")
        assertVolatileField(ProtocolSessionState::class.java, "remotePeerId")
        assertVolatileField(ProtocolSessionState::class.java, "negotiatedFeatures")
    }

    @Test
    fun sha256HasherPinsKatVerifiedPlatformProvider() {
        val crypto = assertIs<JceAcceleratedSecurityCryptography>(platformSecurityCryptography())
        val hasher = assertIs<JceSha256Hasher>(Sha256Hasher())
        assertSame(crypto.sha256Provider, hasher.provider)
        hasher.update("abc".encodeToByteArray())
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            hasher.finish().toString()
        )
    }

    private fun assertVolatileField(owner: Class<*>, fieldName: String) {
        val field = owner.getDeclaredField(fieldName)
        assertTrue(
            Modifier.isVolatile(field.modifiers),
            "${owner.simpleName}.$fieldName must be volatile"
        )
    }
}
