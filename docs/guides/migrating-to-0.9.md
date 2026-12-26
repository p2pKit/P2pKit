# Migrating from 0.8.x to 0.9.0

P2pKit `0.9.0` introduces intentional Owner-approved `secure-v2` wire-protocol
improvements alongside additive API ergonomics, cryptographic hardening, and
cross-platform reliability fixes. All previously published releases
(`0.8.0-rc16` and earlier) remain immutable.

> **Source vs. published status:** Check [`README.md`](../../README.md) and
> [`gradle.properties`](../../gradle.properties) for whether `0.9.0` is the
> unreleased current source version or already published on Maven Central.
> While `0.9.0` is unreleased, the latest published Maven Central artifacts
> remain `0.8.0-rc16` under `io.github.p2pkit`.

## Compatibility summary

| Concern | `<= 0.8.0-rc15` | `0.8.0-rc16` | `0.9.0` |
| --- | --- | --- | --- |
| Maven group | `io.github.apdelrahman1911` | `io.github.p2pkit` | `io.github.p2pkit` |
| Artifact IDs & Kotlin packages | `p2p-*` / `dev.p2pkit.*` | Unchanged | Unchanged |
| `secure-v2` handshake | Sequential preface + 3 Noise flights | Sequential preface + 3 Noise flights | Pipelined `-1 RTT` (`[initiatorPreface \| Msg 1]`, `[responderPreface \| Msg 2]`) |
| Transport cipher `Rekey()` | Not performed | Not performed | Unconditional Noise Rev. 34 §11.3 `Rekey()` every 65,536 records per direction |
| `MessageId.random` RNG | Default Kotlin `Random` | Default Kotlin `Random` | Platform CSPRNG (`PlatformSecureRandom`) |
| Embedded JmDNS (`p2p-transport-lan`) | `3.6.3-p2pkit.410.8` (rc8–rc15) | `3.6.3-p2pkit.410.8` | `3.6.3-p2pkit.410.9` |
| Kotlin / JVM / Android / iOS baselines | Kotlin 2.4.10–2.4.20, JVM 17, API 24+, iOS 14.0+ | Kotlin 2.4.20, JVM 17, API 24+, iOS 14.0+ | Kotlin 2.4.20, JVM 17, API 24+, iOS 14.0+ |

## 1. Plan a coordinated `secure-v2` fleet upgrade

`0.9.0` includes two intentional Owner-approved `secure-v2` wire changes:

1. **Unconditional periodic Noise Rev. 34 §11.3 `Rekey()`**: every `65,536`
   encrypted transport records per direction
   (`NOISE_TRANSPORT_REKEY_INTERVAL_RECORDS = 65_536`, bounding each transport
   key to at most 1 GiB of plaintext at 16 KiB per record), both endpoints
   derive the next 32-byte direction key using
   `k = ENCRYPT(k, maxnonce = 2^64 - 1, ad = empty, plaintext = zeros_32)[:32]`
   while leaving the monotonic record nonce unchanged so `(k, n)` can never
   repeat. Pre-`0.9.0` peers do not perform periodic `Rekey()` and will fail
   AEAD tag verification as soon as record `65,536` is crossed.
2. **Pipelined `-1 RTT` `secure-v2` handshake**: `0.9.0` initiators coalesce
   `[initiatorPreface (16 B) | Noise Msg 1 frame (34 B)]` into a single 50-byte
   initial write, and `0.9.0` responders coalesce
   `[responderPreface (16 B) | Noise Msg 2 frame (98 B)]` into a single
   114-byte reply when Msg 1 is already buffered (while keeping a sequential
   fallback when Msg 1 has not yet arrived).

**Both endpoints must run `0.9.0` for `secure-v2` wire interoperability.**
Schedule a coordinated upgrade across communicating peers instead of mixing
`0.8.x` and `0.9.0` endpoints. Authentication and record verification continue
to fail closed; P2pKit never downgrades to plaintext protocol v1.

See the [high-level contract](../architecture/specification.md),
[security model](../security/model.md), and
[wire-contract candidate](../validation/secure-v2-wire-candidate.md) for exact
protocol details.

## 2. Update Maven coordinates and align all modules

All five library modules publish under the `io.github.p2pkit` Maven Central
namespace (migrated from `io.github.apdelrahman1911` starting in `0.8.0-rc16`).
All artifact IDs and Kotlin/Android `dev.p2pkit.*` package names remain
unchanged. Historical releases (`<= 0.8.0-rc15`) remain immutable under
`io.github.apdelrahman1911`.

Keep every P2pKit dependency in your project on the exact same version. Once
`0.9.0` is published on Maven Central:

```kotlin
kotlin {
    sourceSets {
        commonMain.dependencies {
            implementation("io.github.p2pkit:p2p-core:0.9.0")
            implementation("io.github.p2pkit:p2p-transport-lan:0.9.0")
            // Optional organization-LAN RPC:
            implementation("io.github.p2pkit:p2p-rpc:0.9.0")
        }
    }
}
```

Platform-specific coordinates follow the same pattern
(`p2p-network-provisioning-android`, `p2p-network-provisioning-desktop`, and
platform suffixes `-android`, `-jvm`, `-iosarm64`, `-iossimulatorarm64`,
`-iosx64`).

If you are validating `0.9.0` from source before Maven Central publication,
publish into an isolated local repository directory rather than mutating your
shared `~/.m2/repository`:

```bash
./gradlew publishToMavenLocal \
  -Dmaven.repo.local=/absolute/path/to/isolated-p2pkit-repository
```

For direct Swift applications, rebuild `P2pKitShared.xcframework` from the
`0.9.0` source tree:

```bash
./gradlew :p2p-transport-lan:assembleP2pKitSharedReleaseXCFramework
```

## 3. Check toolchain and platform baselines

- **Kotlin**: `2.4.20` (coroutines `1.11.0`, serialization `1.11.0`,
  `kotlinx-io` `0.9.1`).
- **Java / JVM**: Java `17` library bytecode contract (`JVM 17+` runtime). The
  optional Windows RPC native sample runtime continues to require its pinned
  JDK 21 runtime.
- **Android**: `minSdk = 24`, library `compileSdk = 36` / `targetSdk = 36`.
  Building Android AARs/APKs from source requires Android NDK `29.0.14206865`
  (see [canonical Android setup](../testing/local.md#android-sdk-setup)). Apps
  targeting SDK 37+ must declare `android.permission.ACCESS_LOCAL_NETWORK` for
  Android 17+ raw LAN access.
- **iOS / iPadOS**: `14.0+` across `iosArm64`, `iosSimulatorArm64`, and
  `iosX64`. Because Kotlin `2.4` defaults linked iOS binaries to iOS 15, KMP
  apps linking their own Apple binary must keep the explicit override
  `-Xoverride-konan-properties=minVersion.ios=14.0` documented in the
  [compatibility policy](../compatibility.md). Repository-built XCFrameworks
  apply and verify this automatically.

## 4. Adopt additive `0.9.0` API ergonomics

All public API changes in `0.9.0` are additive; existing `0.8.x` Kotlin call
sites continue to compile without source changes.

### Terminal-aware incoming message collection (`p2p-core`)

`P2pSession.incoming` is a replay-0 hot `SharedFlow` that does not complete on
`ConnectionState.Closed` or `ConnectionState.Failed`. Use the new
`P2pSession.collectIncomingWhileOpen` helper instead of managing a separate
state-watcher cancellation job manually:

```kotlin
import dev.p2pkit.core.collectIncomingWhileOpen

session.collectIncomingWhileOpen { message ->
    handleIncoming(message)
}
```

If the session is already terminal when invoked, `collectIncomingWhileOpen`
returns immediately without subscribing. Exceptions thrown by `onMessage` and
caller cancellation propagate unchanged.

### Swift / Apple state-name and snapshot helpers (`p2p-transport-lan` / `P2pKitShared`)

To avoid Kotlin/Native Objective-C generic erasure (`Any?` / `Optional(...)`)
on `StateFlow<T>.value`, `0.9.0` expands `IosSwiftHelpersKt` alongside the
existing `peersSnapshot()`, `sessionsSnapshot()`, and
`P2pSession.stateName()`:

- `P2pSession.pendingFileOffersSnapshot(): List<P2pFileOffer>` (bridges as
  `[P2pFileOffer]`)
- `P2pKit.stateName(): String` (exported to Objective-C/Swift as `kitStateName`
  via `@ObjCName`, returning `"Idle"`, `"Starting"`, `"Running"`, `"Stopping"`,
  `"Stopped"`, or `"Failed"`)
- `P2pKit.advertisingStateName(): String` and
  `P2pKit.discoveryStateName(): String` (returning `"Idle"`, `"Starting"`,
  `"Active"`, `"Stopping"`, `"PermissionRequired"`, `"Unsupported"`, or
  `"Failed"`)
- `P2pKit.networkPathStatusName(): String` (returning `"Unknown"`,
  `"Satisfied"`, or `"Unsatisfied"`)

```swift
let kitState = IosSwiftHelpersKt.kitStateName(kit)
let advState = IosSwiftHelpersKt.advertisingStateName(kit)
let discState = IosSwiftHelpersKt.discoveryStateName(kit)
let pathStatus = IosSwiftHelpersKt.networkPathStatusName(kit)
let offers: [P2pFileOffer] = IosSwiftHelpersKt.pendingFileOffersSnapshot(session)
```

### Cross-platform file transfer and durable destination overloads (`p2p-core`)

- **JVM and Android**:
  - `P2pSession.sendFile(file: File, mimeType: String?)` adds explicit MIME
    type metadata support alongside `sendFile(file: File)` (Android now also
    exposes both `File` overloads in addition to `sendFile(context, uri)`).
- **iOS**:
  - `P2pSession.sendFile(filePath: String, mimeType: String?)` adds MIME type
    metadata parity with JVM/Android.
  - Both `sendFile(filePath)` and `sendFile(filePath, mimeType)` are annotated
    with `@Throws(Exception::class)` so Swift callers can handle typed
    `P2pError` failures directly through `try await` and
    `(error as NSError).kotlinException as? P2pError`.
  - `durableFileDestination(targetPath: String, stagingDirectoryPath: String, minimumFreeSpaceBytes: Long)`
    adds app-owned same-filesystem staging directory parity with JVM and
    Android, including verified handling of Darwin root-owned system prefix
    aliases (`/var`, `/tmp`, `/etc`). All three `durableFileDestination` iOS
    factories carry `@Throws(Exception::class)` for Swift `try` bridging.
- **Organization-LAN RPC (`p2p-rpc`) Swift interop**:
  - `RpcEndpoint(address, port)` and `RpcInvitation.parse(qr)` now carry
    `@Throws(IllegalArgumentException::class)` so direct Swift callers receive
    catchable `throws` errors via `try` instead of aborting on invalid inputs
    (Kotlin and JVM call sites remain unchanged because
    `IllegalArgumentException` is unchecked).

### Diagnostic `toString()` and value equality (`p2p-core`)

- `P2pSessionProfile`, `BoundedReconnect`, `PayloadBudget`, and
  privacy-redacted `ProvisioningContext` now implement informative diagnostic
  `toString()` representations.
- `BoundedReconnect` now implements value-based `equals` and `hashCode`.

## 5. Notable runtime and platform behavior improvements

- **Platform CSPRNG and X25519 hardening**: `MessageId.random` and
  session/protocol randomness now use `PlatformSecureRandom`
  (`java.security.SecureRandom` on JVM/Android, `SecRandomCopyBytes` on iOS),
  and all 14 RFC 7748 low-order X25519 points are rejected across providers.
- **iOS CryptoKit AEAD acceleration**: iOS encrypts and decrypts slices
  directly through CryptoKit without intermediate ciphertext copies.
- **Filesystem portability in durable destinations**: `durableFileDestination`
  handles Darwin root-owned `/var`/`/tmp`/`/etc` aliases, Android 10+ SELinux
  `EACCES` ancestors and `/data/data/<pkg>` rewrites, and Windows Dev Drive
  volume mount points / 8.3 short paths.
- **Embedded JmDNS `3.6.3-p2pkit.410.9`**: adds non-blocking
  `requestServiceInfoAsync`, per-key listener deduplication, `forceQuery`
  refresh, bound `NetworkInterface` exposure for link-local IPv6 scoping,
  `setNoAutoRename(true)` on rapid rebind, and fail-closed multicast binding.

## 6. Verify the migration

1. Confirm every P2pKit module in your build uses `io.github.p2pkit` and the
   same version (`0.9.0`).
2. Confirm both endpoints of every `secure-v2` connection run `0.9.0`, and test
   authenticated messaging, durable file transfer, and long-lived traffic
   crossing the 65,536-record periodic `Rekey()` boundary where applicable.
3. Replace manual `incoming.collect` terminal-cancellation boilerplate with
   `session.collectIncomingWhileOpen { ... }`.
4. On iOS/Swift, rebuild `P2pKitShared.xcframework`, verify `_p2pkit2._tcp` in
   the final `Info.plist`, and adopt the new `IosSwiftHelpersKt` snapshot/state
   helpers and `@Throws`-annotated `sendFile` overloads.
5. If upgrading from `0.6.x`, also complete the security-profile transition in
   the [0.6.x-to-0.7 migration guide](migrating-to-0.7.md).

Review [`CHANGELOG.md`](../../CHANGELOG.md) for the complete `0.9.0` change
list, [`docs/compatibility.md`](../compatibility.md) for ABI/toolchain rules,
and [`docs/validation/README.md`](../validation/README.md#current-status) for
current external campaign status.
