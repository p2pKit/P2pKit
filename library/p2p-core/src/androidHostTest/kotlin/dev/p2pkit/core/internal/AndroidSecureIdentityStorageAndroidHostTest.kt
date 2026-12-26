package dev.p2pkit.core.internal

import android.content.Context
import android.content.ContextWrapper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import dev.p2pkit.core.AppId
import dev.p2pkit.core.LocalIdentityFailureKind
import dev.p2pkit.core.LocalIdentityRecovery
import dev.p2pkit.core.P2pError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.android.P2pKitAndroid
import dev.p2pkit.core.security.IdentityDerivation
import dev.p2pkit.core.security.IdentityStateMarkerCodec
import dev.p2pkit.core.security.SecureIdentityService
import dev.p2pkit.core.security.platformSecurityCryptography
import dev.p2pkit.core.security.resetAndroidSecureIdentity
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.security.InvalidAlgorithmParameterException
import java.security.Key
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.SecureRandom
import java.security.Security
import java.security.UnrecoverableKeyException
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import javax.crypto.AEADBadTagException
import javax.crypto.KeyGeneratorSpi
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

/**
 * Full Robolectric SDK 35 host verification of [AndroidSecureIdentityStorage] exercising
 * real AES-256-GCM wrapping, real `AtomicFile` + `noBackupFilesDir`, and [SecureIdentityService]
 * through a test-only JCA `AndroidKeyStore` provider.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], manifest = Config.NONE)
class AndroidSecureIdentityStorageAndroidHostTest {

    @Test
    fun roundTripPersistsEncryptedBlobValidatesKeyGenSpecAndReloadsIdenticalIdentity() = withStorageHarness { harness ->
        val appId = AppId("dev.p2pkit.robolectric.roundtrip")
        val service = harness.newService()
        val first = service.loadOrCreate(appId)
        try {
            val namespace = IdentityDerivation.namespace(appId, harness.cryptography)
            val alias = wrappingAlias(namespace.storageKey)
            assertEquals(1, harness.keyStore.recordedSpecs.size)
            val spec = harness.keyStore.recordedSpecs.single()
            assertEquals(alias, spec.keystoreAlias)
            assertEquals(KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT, spec.purposes)
            assertEquals(256, spec.keySize)
            assertEquals(listOf(KeyProperties.BLOCK_MODE_GCM), spec.blockModes.toList())
            assertEquals(listOf(KeyProperties.ENCRYPTION_PADDING_NONE), spec.encryptionPaddings.toList())
            assertTrue(spec.isRandomizedEncryptionRequired)
            assertFalse(spec.isUserAuthenticationRequired)

            val blobFile = harness.blobFile(namespace.storageKey)
            assertTrue(blobFile.isFile, "durable identity.blob must exist under noBackupFilesDir")
            val blobBytes = blobFile.readBytes()
            assertEquals(AndroidIdentityBlobCodec.BLOB_SIZE, blobBytes.size)
            assertContentEquals("P2KB".encodeToByteArray(), blobBytes.copyOfRange(0, 4))

            val privateKey = first.keyPair.privateKeyBytes()
            val publicKey = first.keyPair.publicKeyBytes()
            try {
                assertFalse(
                    containsSubsequence(blobBytes, privateKey),
                    "durable P2KB blob must never store plaintext private key bytes"
                )
                assertFalse(
                    containsSubsequence(blobBytes, publicKey),
                    "durable P2KB blob must never store plaintext public key bytes"
                )
                assertFalse(
                    containsSubsequence(blobBytes, "P2KI".encodeToByteArray()),
                    "durable P2KB blob must never store unencrypted P2KI header"
                )

                val reloaded = harness.newService().loadOrCreate(appId)
                try {
                    assertEquals(first.peerId, reloaded.peerId)
                    assertEquals(first.fingerprint, reloaded.fingerprint)
                    assertContentEquals(privateKey, reloaded.keyPair.privateKeyBytes())
                    assertContentEquals(publicKey, reloaded.keyPair.publicKeyBytes())
                    assertEquals(1, harness.keyStore.recordedSpecs.size, "reload must reuse wrapping key")
                } finally {
                    reloaded.clearPrivate()
                }
            } finally {
                privateKey.fill(0)
                publicKey.fill(0)
            }
        } finally {
            first.clearPrivate()
        }
    }

    @Test
    fun namespacesAreIsolatedAndResettingOneLeavesOtherIntact() = withStorageHarness { harness ->
        val appA = AppId("dev.p2pkit.robolectric.iso/a")
        val appB = AppId("dev.p2pkit.robolectric.iso?a")
        val service = harness.newService()
        val identityA = service.loadOrCreate(appA)
        val identityB = service.loadOrCreate(appB)
        try {
            val nsA = IdentityDerivation.namespace(appA, harness.cryptography)
            val nsB = IdentityDerivation.namespace(appB, harness.cryptography)
            assertNotEquals(nsA.storageKey, nsB.storageKey)
            assertNotEquals(identityA.fingerprint, identityB.fingerprint)
            assertNotEquals(identityA.peerId, identityB.peerId)
            assertTrue(harness.keyStore.containsAlias(wrappingAlias(nsA.storageKey)))
            assertTrue(harness.keyStore.containsAlias(wrappingAlias(nsB.storageKey)))
            assertTrue(harness.blobFile(nsA.storageKey).isFile)
            assertTrue(harness.blobFile(nsB.storageKey).isFile)

            service.reset(appA)
            assertFalse(harness.keyStore.containsAlias(wrappingAlias(nsA.storageKey)))
            assertFalse(harness.blobFile(nsA.storageKey).exists())
            assertTrue(harness.keyStore.containsAlias(wrappingAlias(nsB.storageKey)))
            assertTrue(harness.blobFile(nsB.storageKey).isFile)

            val reloadedB = harness.newService().loadOrCreate(appB)
            val recreatedA = harness.newService().loadOrCreate(appA)
            try {
                assertEquals(identityB.fingerprint, reloadedB.fingerprint)
                assertEquals(identityB.peerId, reloadedB.peerId)
                assertNotEquals(identityA.fingerprint, recreatedA.fingerprint)
                assertNotEquals(identityA.peerId, recreatedA.peerId)
            } finally {
                reloadedB.clearPrivate()
                recreatedA.clearPrivate()
            }
        } finally {
            identityA.clearPrivate()
            identityB.clearPrivate()
        }
    }

    @Test
    fun tamperDetectionFailsClosedWithAeadBadTagAndRecoversOnlyAfterExplicitReset() = withStorageHarness { harness ->
        val appId = AppId("dev.p2pkit.robolectric.tamper")
        val service = harness.newService()
        val original = service.loadOrCreate(appId)
        val originalFingerprint = original.fingerprint
        original.clearPrivate()

        val namespace = IdentityDerivation.namespace(appId, harness.cryptography)
        val blobFile = harness.blobFile(namespace.storageKey)
        val intactBlob = blobFile.readBytes()

        // Flip 1 bit in GCM tag (last byte), ciphertext body, and IV -> AEADBadTagException -> CORRUPT_RECORD.
        for (tamperIndex in listOf(intactBlob.lastIndex, 60, 45)) {
            val mutated = intactBlob.copyOf().also {
                it[tamperIndex] = (it[tamperIndex].toInt() xor 0x01).toByte()
            }
            blobFile.writeBytes(mutated)
            val error = assertFailsWith<P2pError.LocalIdentityUnavailable> {
                harness.newService().loadOrCreate(appId)
            }
            assertEquals(LocalIdentityFailureKind.CORRUPT_RECORD, error.kind)
            assertEquals(LocalIdentityRecovery.EXPLICIT_RESET_REQUIRED, error.recovery)
            assertTrue(error.cause is AEADBadTagException, "expected AEADBadTagException at offset $tamperIndex")
        }

        // Flip 1 bit in P2KB AAD/header -> CORRUPT_RECORD.
        blobFile.writeBytes(intactBlob.copyOf().also { it[10] = (it[10].toInt() xor 0x01).toByte() })
        val headerError = assertFailsWith<P2pError.LocalIdentityUnavailable> {
            harness.newService().loadOrCreate(appId)
        }
        assertEquals(LocalIdentityFailureKind.CORRUPT_RECORD, headerError.kind)
        assertEquals(LocalIdentityRecovery.EXPLICIT_RESET_REQUIRED, headerError.recovery)

        // Explicit reset recovers with a fresh identity rather than silent rotation.
        service.reset(appId)
        val replacement = harness.newService().loadOrCreate(appId)
        try {
            assertNotEquals(originalFingerprint, replacement.fingerprint)
        } finally {
            replacement.clearPrivate()
        }
    }

    @Test
    fun orphanAndInterruptedResetStatesFailClosedUntilExplicitReset() = withStorageHarness { harness ->
        // 1. KEY_MATERIAL_LOST: blob exists, Keystore alias deleted.
        val lostApp = AppId("dev.p2pkit.robolectric.key-lost")
        val service = harness.newService()
        service.loadOrCreate(lostApp).clearPrivate()
        val lostNs = IdentityDerivation.namespace(lostApp, harness.cryptography)
        harness.keyStore.deleteEntry(wrappingAlias(lostNs.storageKey))
        val lostError = assertFailsWith<P2pError.LocalIdentityUnavailable> { service.loadOrCreate(lostApp) }
        assertEquals(LocalIdentityFailureKind.KEY_MATERIAL_LOST, lostError.kind)
        assertEquals(LocalIdentityRecovery.EXPLICIT_RESET_REQUIRED, lostError.recovery)
        service.reset(lostApp)
        service.loadOrCreate(lostApp).clearPrivate()

        // 2. INCOMPLETE_CREATION: Keystore alias exists, blob deleted.
        val incompleteApp = AppId("dev.p2pkit.robolectric.incomplete")
        service.loadOrCreate(incompleteApp).clearPrivate()
        val incompleteNs = IdentityDerivation.namespace(incompleteApp, harness.cryptography)
        assertTrue(harness.blobFile(incompleteNs.storageKey).delete())
        val incompleteError = assertFailsWith<P2pError.LocalIdentityUnavailable> {
            service.loadOrCreate(incompleteApp)
        }
        assertEquals(LocalIdentityFailureKind.INCOMPLETE_CREATION, incompleteError.kind)
        assertEquals(LocalIdentityRecovery.EXPLICIT_RESET_REQUIRED, incompleteError.recovery)
        service.reset(incompleteApp)
        assertFalse(harness.keyStore.containsAlias(wrappingAlias(incompleteNs.storageKey)))
        service.loadOrCreate(incompleteApp).clearPrivate()

        // 3. RESET_PENDING: interrupted reset marker blocks load even when blob + alias remain.
        val resetApp = AppId("dev.p2pkit.robolectric.reset-pending")
        val beforeReset = service.loadOrCreate(resetApp)
        val beforeFingerprint = beforeReset.fingerprint
        beforeReset.clearPrivate()
        val resetNs = IdentityDerivation.namespace(resetApp, harness.cryptography)
        val marker = IdentityStateMarkerCodec.encodeResetPending(resetNs)
        harness.resetMarkerFile(resetNs.storageKey).writeBytes(marker)
        val resetError = assertFailsWith<P2pError.LocalIdentityUnavailable> { service.loadOrCreate(resetApp) }
        assertEquals(LocalIdentityFailureKind.RESET_PENDING, resetError.kind)
        assertEquals(LocalIdentityRecovery.EXPLICIT_RESET_REQUIRED, resetError.recovery)

        service.reset(resetApp)
        assertFalse(harness.resetMarkerFile(resetNs.storageKey).exists())
        assertFalse(harness.blobFile(resetNs.storageKey).exists())
        assertFalse(harness.keyStore.containsAlias(wrappingAlias(resetNs.storageKey)))
        val afterReset = service.loadOrCreate(resetApp)
        try {
            assertNotEquals(beforeFingerprint, afterReset.fingerprint)
        } finally {
            afterReset.clearPrivate()
        }
    }

    @Test
    fun keystoreInvalidationUnrecoverableAndDeviceLockedMapToExpectedRecovery() = withStorageHarness { harness ->
        val appId = AppId("dev.p2pkit.robolectric.keystore-errors")
        val service = harness.newService()
        val original = service.loadOrCreate(appId)
        val originalFingerprint = original.fingerprint
        original.clearPrivate()

        val namespace = IdentityDerivation.namespace(appId, harness.cryptography)
        val alias = wrappingAlias(namespace.storageKey)

        harness.keyStore.setGetKeyFailure(alias, KeyPermanentlyInvalidatedException("biometrics changed"))
        val invalidated = assertFailsWith<P2pError.LocalIdentityUnavailable> { service.loadOrCreate(appId) }
        assertEquals(LocalIdentityFailureKind.KEY_INVALIDATED, invalidated.kind)
        assertEquals(LocalIdentityRecovery.EXPLICIT_RESET_REQUIRED, invalidated.recovery)
        assertTrue(invalidated.cause is KeyPermanentlyInvalidatedException)

        harness.keyStore.setGetKeyFailure(alias, UnrecoverableKeyException("key blob unreadable"))
        val unrecoverable = assertFailsWith<P2pError.LocalIdentityUnavailable> { service.loadOrCreate(appId) }
        assertEquals(LocalIdentityFailureKind.KEY_INVALIDATED, unrecoverable.kind)
        assertEquals(LocalIdentityRecovery.EXPLICIT_RESET_REQUIRED, unrecoverable.recovery)
        assertTrue(unrecoverable.cause is UnrecoverableKeyException)

        harness.keyStore.setGetKeyFailure(alias, UserNotAuthenticatedException("screen locked"))
        val locked = assertFailsWith<P2pError.LocalIdentityUnavailable> { service.loadOrCreate(appId) }
        assertEquals(LocalIdentityFailureKind.DEVICE_LOCKED, locked.kind)
        assertEquals(LocalIdentityRecovery.RETRY_AFTER_DEVICE_UNLOCK, locked.recovery)
        assertTrue(locked.cause is UserNotAuthenticatedException)

        // Unlocking the device allows loading the exact same identity with no reset required.
        harness.keyStore.clearGetKeyFailure(alias)
        val unlocked = service.loadOrCreate(appId)
        try {
            assertEquals(originalFingerprint, unlocked.fingerprint)
        } finally {
            unlocked.clearPrivate()
        }
    }

    @Test
    fun liveUsageGuardBlocksResetUntilReleasedAndAllowsPublicResetAfterRelease() = withStorageHarness { harness ->
        val appId = AppId("dev.p2pkit.robolectric.live-guard")
        P2pKitAndroid.initialize(harness.context)
        val service = harness.newService()
        val identity = service.loadOrCreate(appId)
        identity.clearPrivate()
        val namespace = IdentityDerivation.namespace(appId, harness.cryptography)
        val alias = wrappingAlias(namespace.storageKey)

        val usage = service.acquireUsage(appId)
        try {
            val blocked = assertFailsWith<P2pError.LocalIdentityUnavailable> {
                resetAndroidSecureIdentity(appId)
            }
            assertEquals(LocalIdentityFailureKind.LIVE_IDENTITY_IN_USE, blocked.kind)
            assertEquals(LocalIdentityRecovery.RETRY, blocked.recovery)
            assertTrue(harness.blobFile(namespace.storageKey).isFile)
            assertTrue(harness.keyStore.containsAlias(alias))
            assertFalse(harness.resetMarkerFile(namespace.storageKey).exists())
        } finally {
            usage.release()
        }

        resetAndroidSecureIdentity(appId)
        assertFalse(harness.blobFile(namespace.storageKey).exists())
        assertFalse(harness.keyStore.containsAlias(alias))
    }

    @Test
    fun failedFirstCreationCleansUpNewlyCreatedKeystoreAlias() = withStorageHarness { harness ->
        val appId = AppId("dev.p2pkit.robolectric.first-create-cleanup")
        val service = harness.newService()
        val namespace = IdentityDerivation.namespace(appId, harness.cryptography)
        val alias = wrappingAlias(namespace.storageKey)
        val namespaceDir = harness.namespaceDir(namespace.storageKey)
        // Block AtomicFile.startWrite() before blob commit using a non-empty directory at identity.blob.new.
        val blockerDir = File(namespaceDir, "identity.blob.new").also { check(it.mkdirs()) }
        File(blockerDir, "keep").writeText("block atomic write")

        val failure = assertFailsWith<P2pError.LocalIdentityUnavailable> {
            service.loadOrCreate(appId)
        }
        assertEquals(LocalIdentityFailureKind.PERSISTENCE_FAILED, failure.kind)
        assertEquals(LocalIdentityRecovery.RETRY, failure.recovery)
        assertEquals(1, harness.keyStore.recordedSpecs.size, "wrapping key was generated before commit failed")
        assertFalse(
            harness.keyStore.containsAlias(alias),
            "failed first creation must delete its newly created Keystore alias"
        )
        assertFalse(harness.blobFile(namespace.storageKey).exists())

        // Removing the write blocker allows a subsequent clean first creation.
        assertTrue(blockerDir.deleteRecursively())
        val created = service.loadOrCreate(appId)
        try {
            assertTrue(harness.keyStore.containsAlias(alias))
            assertTrue(harness.blobFile(namespace.storageKey).isFile)
        } finally {
            created.clearPrivate()
        }
    }

    private fun withStorageHarness(block: (StorageHarness) -> Unit) {
        val originalProvider = Security.getProvider(ANDROID_KEYSTORE)
        val originalContext = ReflectionHelpers.getStaticField<Context?>(
            P2pKitAndroid::class.java,
            "registeredContext"
        )
        val rootDir = Files.createTempDirectory("p2pkit-android-keystore-test-").toFile()
        val state = TestAndroidKeyStoreState()
        val provider = TestAndroidKeyStoreProvider(state)
        if (originalProvider != null) {
            Security.removeProvider(ANDROID_KEYSTORE)
        }
        Security.addProvider(provider)
        val context = IsolatedNoBackupContext(RuntimeEnvironment.getApplication(), rootDir)
        try {
            block(StorageHarness(context, rootDir, state))
        } finally {
            try {
                ReflectionHelpers.setStaticField(
                    P2pKitAndroid::class.java,
                    "registeredContext",
                    originalContext
                )
            } finally {
                try {
                    Security.removeProvider(ANDROID_KEYSTORE)
                    if (originalProvider != null) {
                        Security.addProvider(originalProvider)
                    }
                } finally {
                    rootDir.deleteRecursively()
                }
            }
        }
    }

    private class StorageHarness(
        val context: Context,
        private val noBackupRoot: File,
        val keyStore: TestAndroidKeyStoreState,
    ) {
        val cryptography = platformSecurityCryptography()

        fun newService(): SecureIdentityService = SecureIdentityService(
            cryptography = cryptography,
            storage = AndroidSecureIdentityStorage(context, P2pLogger.NoOp)
        )

        fun namespaceDir(storageKey: String): File = File(noBackupRoot, "p2pkit/identity-v2/$storageKey")
        fun blobFile(storageKey: String): File = File(namespaceDir(storageKey), "identity.blob")
        fun resetMarkerFile(storageKey: String): File = File(namespaceDir(storageKey), "reset.pending")
    }

    private class IsolatedNoBackupContext(
        base: Context,
        private val noBackupDir: File,
    ) : ContextWrapper(base) {
        override fun getApplicationContext(): Context = this
        override fun getNoBackupFilesDir(): File = noBackupDir.also { it.mkdirs() }
        override fun getFilesDir(): File = File(noBackupDir, "files").also { it.mkdirs() }
    }

    private class TestAndroidKeyStoreState {
        private val random = SecureRandom()
        private val keys = mutableMapOf<String, SecretKey>()
        private val creationDates = mutableMapOf<String, Date>()
        private val getKeyFailures = mutableMapOf<String, Throwable>()
        val recordedSpecs = mutableListOf<KeyGenParameterSpec>()

        @Synchronized
        fun generateKey(spec: KeyGenParameterSpec): SecretKey {
            recordedSpecs += spec
            val raw = ByteArray(spec.keySize / 8).also(random::nextBytes)
            val key = SecretKeySpec(raw, KeyProperties.KEY_ALGORITHM_AES)
            keys[spec.keystoreAlias] = key
            creationDates[spec.keystoreAlias] = Date()
            return key
        }

        @Synchronized
        fun getKey(alias: String?): Key? {
            if (alias == null) return null
            getKeyFailures[alias]?.let { throw it }
            return keys[alias]
        }

        @Synchronized
        fun containsAlias(alias: String?): Boolean = alias != null && alias in keys

        @Synchronized
        fun deleteEntry(alias: String?) {
            if (alias == null) return
            keys.remove(alias)
            creationDates.remove(alias)
            getKeyFailures.remove(alias)
        }

        @Synchronized
        fun creationDate(alias: String?): Date? = if (alias == null) null else creationDates[alias]

        @Synchronized
        fun aliases(): List<String> = keys.keys.toList()

        @Synchronized
        fun size(): Int = keys.size

        @Synchronized
        fun setGetKeyFailure(alias: String, failure: Throwable) {
            getKeyFailures[alias] = failure
        }

        @Synchronized
        fun clearGetKeyFailure(alias: String) {
            getKeyFailures.remove(alias)
        }
    }

    @Suppress("DEPRECATION") // API 1-compatible Provider constructor avoids NewApi lint on minSdk 24.
    private class TestAndroidKeyStoreProvider(
        private val state: TestAndroidKeyStoreState,
    ) : Provider(ANDROID_KEYSTORE, 1.0, "Test-only AndroidKeyStore JCA provider for Robolectric") {
        init {
            putService(
                object : Service(
                    this@TestAndroidKeyStoreProvider,
                    "KeyStore",
                    ANDROID_KEYSTORE,
                    TestAndroidKeyStoreSpi::class.java.name,
                    null,
                    null
                ) {
                    override fun newInstance(constructorParameter: Any?): Any = TestAndroidKeyStoreSpi(state)
                }
            )
            putService(
                object : Service(
                    this@TestAndroidKeyStoreProvider,
                    "KeyGenerator",
                    KeyProperties.KEY_ALGORITHM_AES,
                    TestAndroidKeyGeneratorSpi::class.java.name,
                    null,
                    null
                ) {
                    override fun newInstance(constructorParameter: Any?): Any = TestAndroidKeyGeneratorSpi(state)
                }
            )
        }
    }

    private class TestAndroidKeyStoreSpi(
        private val state: TestAndroidKeyStoreState,
    ) : KeyStoreSpi() {
        override fun engineGetKey(alias: String?, password: CharArray?): Key? = state.getKey(alias)
        override fun engineGetCertificateChain(alias: String?): Array<Certificate>? = null
        override fun engineGetCertificate(alias: String?): Certificate? = null
        override fun engineGetCreationDate(alias: String?): Date? = state.creationDate(alias)
        override fun engineSetKeyEntry(
            alias: String?,
            key: Key?,
            password: CharArray?,
            chain: Array<Certificate>?
        ) {
            throw KeyStoreException("Import not supported by test AndroidKeyStore")
        }

        override fun engineSetKeyEntry(alias: String?, key: ByteArray?, chain: Array<Certificate>?) {
            throw KeyStoreException("Import not supported by test AndroidKeyStore")
        }

        override fun engineSetCertificateEntry(alias: String?, cert: Certificate?) {
            throw KeyStoreException("Certificates not supported by test AndroidKeyStore")
        }

        override fun engineDeleteEntry(alias: String?) = state.deleteEntry(alias)
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(state.aliases())
        override fun engineContainsAlias(alias: String?): Boolean = state.containsAlias(alias)
        override fun engineSize(): Int = state.size()
        override fun engineIsKeyEntry(alias: String?): Boolean = state.containsAlias(alias)
        override fun engineIsCertificateEntry(alias: String?): Boolean = false
        override fun engineGetCertificateAlias(cert: Certificate?): String? = null
        override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    }

    private class TestAndroidKeyGeneratorSpi(
        private val state: TestAndroidKeyStoreState,
    ) : KeyGeneratorSpi() {
        private var spec: KeyGenParameterSpec? = null

        override fun engineInit(random: SecureRandom?) {
            throw UnsupportedOperationException("AndroidKeyStore requires KeyGenParameterSpec")
        }

        override fun engineInit(params: AlgorithmParameterSpec?, random: SecureRandom?) {
            val keyGenSpec = params as? KeyGenParameterSpec
                ?: throw InvalidAlgorithmParameterException("Expected KeyGenParameterSpec")
            spec = keyGenSpec
        }

        override fun engineInit(keysize: Int, random: SecureRandom?) {
            throw UnsupportedOperationException("AndroidKeyStore requires KeyGenParameterSpec")
        }

        override fun engineGenerateKey(): SecretKey {
            val activeSpec = checkNotNull(spec) { "KeyGenerator was not initialized with KeyGenParameterSpec" }
            return state.generateKey(activeSpec)
        }
    }

    private fun wrappingAlias(storageKey: String): String = "dev.p2pkit.identity.v2.$storageKey"

    private fun containsSubsequence(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > haystack.size) return false
        for (offset in 0..(haystack.size - needle.size)) {
            var match = true
            for (index in needle.indices) {
                if (haystack[offset + index] != needle[index]) {
                    match = false
                    break
                }
            }
            if (match) return true
        }
        return false
    }

    private companion object {
        const val ANDROID_KEYSTORE: String = "AndroidKeyStore"
    }
}
