# P2pKit

[![Maven Central](https://img.shields.io/maven-central/v/io.github.p2pkit/p2p-core?label=Maven%20Central)](https://central.sonatype.com/artifact/io.github.p2pkit/p2p-core)
[![CI](https://github.com/p2pKit/P2pKit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/p2pKit/P2pKit/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

P2pKit is a Kotlin Multiplatform library for authenticated peer discovery,
messaging, and durable file transfer over a reachable local network. It
supports Android, JVM/Desktop, and iOS through one transport-independent API.

**Current source version:** `0.9.2` (Maven Central namespace `io.github.p2pkit`).
**Latest published version:** `0.9.2`.

`0.9.2` is available from Maven Central under `io.github.p2pkit`
(historical releases `<= 0.8.0-rc15` remain immutable under
`io.github.apdelrahman1911`). It is 100% wire- and binary-compatible with
`0.9.1` and `0.9.0` (`secure-v2` with pipelined `-1 RTT` handshakes and
unconditional Noise Rev. 34 §11.3 periodic `Rekey()` every 65,536 encrypted
records per direction; see the
[0.8.x-to-0.9.0 migration guide](docs/guides/migrating-to-0.9.md)) and
eliminates synchronous per-frame OS `NetworkInterface` enumeration on active
`OrganizationLan` connections across Windows/JVM (JDK 17 & 21+) and Android,
adds throttled slow-path diagnostics (`#671`), and includes the `0.9.1` real
macOS `OrganizationLan` (`#666`), RPC diagnostics/logger (`#667`), and
immediate `Receipt` diagnostics (`#669`) improvements. The
[release record](docs/releases/0.9.2.md) binds the reviewed source, regression
tests, signed Maven originals, remote byte verification, live public consumer
builds, and verified development sample delivery
([`samples-v0.9.2`](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.9.2)).

Frozen development sample installers are published in
[`samples-v0.9.2`](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.9.2)
(403,806,162 verified bytes across seven assets). Earlier
[`samples-v0.9.1`](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.9.1),
[`samples-v0.9.0`](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.9.0),
and [rc10 samples](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.8.0-rc10)
keep their original source and bytes. Ongoing phone tests retain their own lab
builds, profiles and saved results; this release does not replace them.

This is a release candidate, not a production-audit or physical-device pass.
Campaign status remains governed by the
[validation authority](docs/validation/README.md#current-status).
Published tags and artifacts are immutable; later snapshot changes and tests
must not be described as evidence for the released binaries.

## What it provides

- Android API 24+, JVM 17, and iOS/iPadOS 14+ through `iosArm64`,
  `iosSimulatorArm64`, and `iosX64`.
- Android/JVM JmDNS and Apple Bonjour discovery with TCP transport.
- Authenticated protocol v2 by default using
  `Noise_XX_25519_ChaChaPoly_SHA256`, persistent X25519 identities, and
  platform-accelerated cryptographic primitives.
- Independent advertising/discovery states, typed failures, bounded framing,
  keepalive, and outgoing-session reconnect.
- Authenticated metadata envelopes and streaming file transfer with negotiated
  SHA-256 verification and receiver durable-commit acknowledgement across
  Android, JVM/Desktop, and iOS.
- Coroutine/Flow APIs and explicit host ownership of lifecycle and permission
  presentation.

P2pKit does not provide internet signaling, NAT traversal, relays, accounts,
rooms, or built-in application authorization policies. Both peers must already be mutually
reachable on the LAN. Guest/enterprise Wi-Fi may block multicast or peer TCP.

## Optional organization-LAN RPC

`0.8.0-rc8` includes [immutable application-session authorization](docs/rpc/application-session-authorization.md)
for employee-private RPC on shared trusted devices. These APIs are opt-in;
existing peer-only routes remain device-level. Applications validate employee credentials,
own policy transitions and clear private presentation after an employee change.

The new optional [`p2p-rpc`](docs/rpc/README.md) module adds one explicitly
selected authenticated host, dial-only clients, registered typed procedures,
bounded recovery, administrator pairing and best-effort notifications. It
reuses core/LAN rather than changing ordinary P2P defaults.

RPC is included in the `0.9.2` Maven publication and integrated as a section
in the existing samples. **Published rc3 Windows RPC Host/Client remains
unavailable**; its public-provider and start-gate refusals are part of those
immutable binaries.

The **rc4 release** integrates the productive Windows installed
provider and LAN fixes plus the Android accepted-socket repair. On 2026-10-19,
the owner reported that the Windows/Android functionality they tested works,
using the separately identified incoming artifacts—not the published rc3 samples
or a new manual run of the final rc4 packages. This is successful manual testing, not complete installed qualification: the
recorded Back deadline failure remains, with **zero fully accepted automated UI
cycles** and partial W01–W11 coverage. See the
[source/artifact-bound handoff](docs/maintenance/windows-android-rpc-handoff-20261019.md),
[Windows prerelease limitations](docs/rpc/windows-release-scope.md), and
[RPC qualification requirements](docs/rpc/qualification.md).

The library's JVM 17 bytecode contract is unchanged. The canonical Windows
native sample path uses its pinned JDK 21 runtime and original admission checks;
there is no JDK 17 fallback for that native provider. Publication and hosted
checks do not imply completed physical-network or installed-app testing.

## Install

Use `mavenCentral()` and keep all P2pKit modules on the same version.
Supported consumer languages are Kotlin (Android, JVM/Desktop, and KMP) and
Swift through the source-built XCFramework. Java is not supported as an
end-to-end SDK integration; see the [Java interop limitations](docs/compatibility.md#consumer-languages-and-java-interop).

> **Namespace migration:** Releases from `0.8.0-rc16` onward publish under `io.github.p2pkit` (migrated from `io.github.apdelrahman1911`; artifact IDs and Kotlin/Android `dev.p2pkit.*` packages are unchanged). For `0.8.0-rc15` and earlier, use `io.github.apdelrahman1911`.

| Published module | Purpose |
| --- | --- |
| `io.github.p2pkit:p2p-core:0.9.2` | Public API, protocol, security, sessions, and file transfer |
| `io.github.p2pkit:p2p-transport-lan:0.9.2` | Multiplatform LAN discovery and TCP transport |
| `io.github.p2pkit:p2p-rpc:0.9.2` | Optional typed organization-LAN RPC |
| `io.github.p2pkit:p2p-network-provisioning-android:0.9.2` | Optional Android provisioning sidecar |
| `io.github.p2pkit:p2p-network-provisioning-desktop:0.9.2` | Optional JVM/Desktop manual-endpoint sidecar |

### Kotlin Multiplatform

```kotlin
kotlin {
    sourceSets {
        commonMain.dependencies {
            implementation("io.github.p2pkit:p2p-core:0.9.2")
            implementation("io.github.p2pkit:p2p-transport-lan:0.9.2")
        }
    }
}
```

### Android

```kotlin
dependencies {
    implementation("io.github.p2pkit:p2p-transport-lan-android:0.9.2")
    // Optional hotspot/Wi-Fi provisioning:
    implementation("io.github.p2pkit:p2p-network-provisioning-android-android:0.9.2")
}
```

### JVM/Desktop

```kotlin
dependencies {
    implementation("io.github.p2pkit:p2p-transport-lan-jvm:0.9.2")
    // Optional manual-endpoint provisioning:
    implementation("io.github.p2pkit:p2p-network-provisioning-desktop:0.9.2")
}
```

Kotlin Multiplatform root coordinates select their platform variants. The
complete 21-coordinate publication set is recorded in the
[`0.9.2` release record](docs/releases/0.9.2.md).

### Direct Swift application

The Maven publications serve Kotlin Multiplatform consumers. A direct Swift
application builds `P2pKitShared.xcframework` from this repository:

```bash
./gradlew :p2p-transport-lan:assembleP2pKitSharedReleaseXCFramework
```

The maintained Swift sample and provenance-checked integration live under
[`samples/iosApp`](samples/iosApp).

The `0.9.2` release uses Kotlin 2.4.20,
with the iOS 14 library floor retained explicitly. Kotlin Multiplatform
applications that link their own Apple binary must apply the iOS 14 Kotlin/Native
override documented in
the [compatibility policy](docs/compatibility.md); repository-built
XCFrameworks apply it and verify every Mach-O slice automatically.

## Secure quick start

Authenticated v2 is the default and fails closed. Exchange the full pairing QR
or fingerprint through a trusted channel, then pin the expected identity:

```kotlin
import dev.p2pkit.core.AppId
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pMessage
import dev.p2pkit.transport.lan.lan
import kotlinx.coroutines.flow.first

val kit = P2pKit.create {
    appId = AppId("com.example.transfer")
    deviceName = "My device"
    transports { lan() } // Android: lan(applicationContext)
}

kit.start()
kit.startAdvertising()
kit.startDiscovery()

val expectedFingerprint =
    requireNotNull(kit.parsePeerPairingQr(qrFromTrustedChannel))
val peer = kit.peers.first { it.isNotEmpty() }.first()
val session = kit.connect(peer, expectedFingerprint)
session.send(P2pMessage.Text("hello"))
```

For an executable discovered-peer example, the CLI's `pairing` and
`connect-pinned <peer-alias> <full-pairing-QR>` commands implement this exchange;
see the [sample pairing walkthrough](docs/guides/samples.md#pairing-with-a-verified-fingerprint).
The interactive samples' incoming admission remains development-only, not an
allowlist. The KMP sample separately demonstrates `PinnedOnly` admission.

Subscribe to `incomingSessions` before advertising and attach each
`session.incoming` collector promptly; these are hot event streams. `send()`
confirms a local transport write, not remote application processing. Add
domain-level IDs, ordering, deduplication, acknowledgements, and repair where
your application requires them.

## Platform setup

### Android

Building Android AARs or APKs from the maintained `0.8.0-rc8+` / `0.9.0` source
requires NDK `29.0.14206865` alongside the Android SDK; see the
[canonical SDK setup](docs/testing/local.md#android-sdk-setup). Its JNI socket
helper atomically establishes nonblocking/close-on-exec flags at the existing
API 24 minimum and builds all four Android ABIs. The recorded kernel/JNI runtime
controls passed on Android 10/API29 arm64; this is not coverage of every Android
version or ABI. Historical published rc3 artifacts retain their original bytes.

Initialize secure identity storage once from `Application.onCreate()` before
constructing a kit:

```kotlin
class MyApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        P2pKitAndroid.initialize(this)
    }
}
```

Declare the base LAN permissions:

```xml
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
<uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
<uses-permission android:name="android.permission.CHANGE_WIFI_MULTICAST_STATE" />
```

For an app **targeting SDK 37+**, raw LAN additionally needs the dangerous
`android.permission.ACCESS_LOCAL_NETWORK` grant **on Android 17/API 37+**.
Declare it in that final app (not in apps targeting SDK 36 or lower):

```xml
<uses-permission android:name="android.permission.ACCESS_LOCAL_NETWORK" />
```

The current development source reports this live grant as
`P2pPermission.LocalNetwork` through `kit.permissions`; this is not a claim
about older published binaries. The app requests access using Android's
permission APIs and rechecks the live result before retrying its intended
operation. Denial/revocation must not trigger automatic start or prompt loops.
Preflight direct `start()`/`connect()` calls too; only the advertising/discovery
feature entry points perform the SDK permission gate. A preflight cannot prevent
a later OS revocation, so handle operation failures and keep cleanup available.
Android 16's explicit local-network compatibility opt-in is a separate test
mode, not ordinary API 36 behavior. See the
[Android policy](https://developer.android.com/privacy-and-security/local-network-permission#android-17-enforcement).

The optional network-provisioning sidecar has separate runtime permission and
system-state requirements. Query its permission manager immediately before a
provisioning operation; do not gate the base LAN transport on those permissions.

### iOS

The final application Info.plist must contain a nonblank local-network reason
and the secure-v2 Bonjour service:

```xml
<key>NSLocalNetworkUsageDescription</key>
<string>Find and connect to nearby devices on your local network.</string>
<key>NSBonjourServices</key>
<array>
    <string>_p2pkit2._tcp</string>
</array>
```

Keep these values in the source that generates the final plist. The sample uses
[`samples/iosApp/project.yml`](samples/iosApp/project.yml). Add the legacy
`_p2pkit._tcp` service only for an explicitly configured deprecated plaintext-v1
build; v1 and v2 do not interoperate or downgrade.

Starting in `0.8.0-rc15`, iOS provides durable file transfer helpers matching
Android and JVM/Desktop:

- `durableFileDestination(targetPath)` (and the `minimumFreeSpaceBytes`
  overload) stages incoming files with `O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`),
  flushes using `F_FULLFSYNC` (falling back to `fsync`), atomically renames into
  `targetPath`, and fsyncs the parent directory.
- `P2pSession.sendFile(filePath)` prepares a verified SHA-256 snapshot without
  holding a descriptor while pending, reopens and re-verifies the file on
  acceptance (`SOURCE_CHANGED` if modified), and streams directly from the
  validated descriptor.

### JVM/Desktop

Core intentionally has no plaintext secure-identity default. Install a durable,
confidential, integrity-protected operating-system-backed store:

```kotlin
val kit = P2pKit.create {
    appId = AppId("com.example.transfer")
    deviceName = "Desktop"
    jvmSecureIdentityStore(protectedIdentityStore)
    transports { lan() }
}
```

`putIfAbsent` must be atomic across processes and durable before returning.
The samples' in-memory stores are development-only.

## Modules and repository structure

| Directory / project | Purpose |
| --- | --- |
| `library/p2p-core` / `:p2p-core` | API, protocol, security, sessions, file transfer |
| `library/p2p-transport-lan` / `:p2p-transport-lan` | JmDNS/Bonjour and TCP transport |
| `library/p2p-network-provisioning-android` | Optional Android network provisioning |
| `library/p2p-network-provisioning-desktop` | Optional JVM manual-endpoint provisioning |
| `library/p2p-rpc` / `:p2p-rpc` | Optional organization-LAN RPC (see Windows limitations) |
| `samples/` | Android, JVM CLI, Desktop UI, KMP, iOS, diagnostics, and optional RPC examples |
| `buildSrc/` | Build provenance and canonical publication metadata logic |
| `scripts/` | Release, security, publication, consumer, and repository gates |

See the [architecture overview](docs/architecture/overview.md) and
[current specification](docs/architecture/specification.md).

## Security and stability

Discovery TXT records, names, peer IDs, and `AppId` are untrusted. The default
`RejectUnknown` policy requires an exact trusted identity. The explicit-risk
`AcceptAnyAuthenticatedSameApp` policy encrypts and authenticates key possession
but does not identify a person/device; it requires application-level admission.
There is no automatic fallback to plaintext.

Public collection models are snapshot values. Text/binary messages are capped
at 4 MiB. File transfer is streaming and completes only after the authenticated
receiver verifies the sender's prepared SHA-256 snapshot and completes the
destination's platform durability contract. JVM and Android destinations fsync
file content and atomically publish it; POSIX hosts and iOS
(`durableFileDestination`, using `F_FULLFSYNC` with `fsync` fallback) also fsync
the parent directory. The public JDK exposes no equivalent parent-directory
barrier on Windows, so sudden power loss may lose the renamed directory entry
there.

Use the [operational limits reference](docs/reference/limits.md) for current
admission, receive-backlog, framing, discovery and timeout policies, their
observable failures, and the settings applications can configure.

Read the [security model](docs/security/model.md),
[compatibility policy](docs/compatibility.md),
[0.8.x-to-0.9.0 migration guide](docs/guides/migrating-to-0.9.md), and
[0.6-to-0.7 migration guide](docs/guides/migrating-to-0.7.md).
The 0.7 guide retains its historical security-transition scope. Upgrading to
`0.9.0` requires a coordinated `secure-v2` fleet upgrade (pipelined handshake
and unconditional 65,536-record periodic Noise `Rekey()`); see the
[0.8.x-to-0.9.0 migration guide](docs/guides/migrating-to-0.9.md),
[changelog](CHANGELOG.md), and
[RPC/Windows limitations](docs/rpc/windows-release-scope.md).

## Validation status

The [`0.9.2` release record](docs/releases/0.9.2.md) binds immutable source
`be43395471a7b9983379c11658070949e7ff1f4e` to all fourteen mandatory
components ([Main qualification](https://github.com/p2pKit/P2pKit/actions/runs/52381798984/attempts/2),
artifact `18089239316`), running on `ubuntu-24.04` (with pinned DarwinKit
`v1.2.5`) and `windows-2025` with zero `macos-*` runners. Coverage includes
API/ABI, strict Dokka, dependencies/SBOM, publication shape, isolated
consumers, Swift/XCFramework, independent Python `secure-v2` interop across
JVM/Android ART/iOS `x86sim`, and Apple ARM64/x64 execution.

Protected publisher [52391602227/1](https://github.com/p2pKit/P2pKit/actions/runs/52391602227)
validated 121 signed originals across 21 coordinates under `io.github.p2pkit`,
retained the signed bundle (`18092265580`) and CycloneDX 1.6 SBOM, uploaded
deployment `833a3ae0-8c79-4bd4-8a6f-1967720aab26` to Sonatype Central Portal
(`PUBLISHED` `2026-12-28T22:02:21Z`, receipt `18090524880`), verified all
published payload and `.asc` signature files byte for byte against the reviewed
bundle, and passed live external consumer builds directly against Maven Central
in the same run. Separate protected sample publisher
[52396039246/1](https://github.com/p2pKit/P2pKit/actions/runs/52396039246)
delivered [`samples-v0.9.2`](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.9.2)
(`403,806,162` verified bytes across 7 assets). The installed phone-test apps
and results remain bound to their own lab source.

Earlier published evidence remains preserved in the
[`0.9.1` release record](docs/releases/0.9.1.md) (source
`1b3d9918815c8b7904ce909faf7b14802b70af12`, publisher `52242075258/1`,
[`samples-v0.9.1`](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.9.1)),
[`0.9.0` release record](docs/releases/0.9.0.md) (source
`896a82e847344da01fb6d5e11ef16d5d0a1f95ff`, publisher `51985974098/1`,
[`samples-v0.9.0`](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.9.0)),
[`0.8.0-rc16` release record](docs/releases/0.8.0-rc16.md) (source
`6c2f5ffa1a5e5e4b4d9d7fd310419564df4af910`, publisher `50059030158/1`, live
consumers `50072970135/1`), the
[`0.8.0-rc15` release record](docs/releases/0.8.0-rc15.md) (source
`830107806988c6b2602176935ce284ee9e662422`, publisher `49371226792/2`, live
consumers `49506176006`) and the
[`0.8.0-rc13` release record](docs/releases/0.8.0-rc13.md) (source
`a8f846a55f12212fb54d1365ecb445a3665e4f6f`, publisher `44450733359/1`).
The [unpublished rc9 attempt](docs/releases/0.8.0-rc9.md) retains its original
ARM64 runner/evidence-upload failure and publisher refusal before signing/upload.
The [rc8 record](docs/releases/0.8.0-rc8.md) retains its historical source cleanup
failure and unchanged-source replacement; neither is relabeled by rc10's success.
Known-route protection remains distinct from fair unknown-peer discovery and
guaranteed connectivity; review its
[authorization, expiry and capacity contract](docs/security/model.md#protected-routes-for-already-authorized-peers).
The opt-in 256-client policy is not a physical mobile-capacity pass.
**Stable/production remains NOT_READY** while independent, physical-device and
formal installed-Windows qualification is incomplete. Issue #520 remains an
unresolved, owner-deferred intermittent iOS observation.

### Historical rc7 qualification

The [`0.8.0-rc7` record](docs/releases/0.8.0-rc7.md) retains its exact source
`bc3a28e8e381b49585fb697160cb954bc642ea29`, original Intel runtime-enumeration
timeout and unchanged-source replacement. Its protected publication and seven
verified public downloads remain historical rc7 facts.
Those immutable binaries do not include rc8's known-route protection,
application-session authorization or `host256()`.

### Historical scope and unchanged gaps

The [`0.8.0-rc6` release record](docs/releases/0.8.0-rc6.md) records the exact
main-source modular qualification, API/ABI, strict Dokka, dependency/SBOM,
publication shape and consumers, Swift/XCFramework checks, and native ARM64
and Intel simulator execution. Maven publication separately verified signed
remote bytes and consumers; the sample publisher verified complete anonymous
download hashes for all four applications and their public metadata.

These results belong to release source `3ef2c6155abd66292011c3775b30fb71d280e9c7`,
not to later documentation or feature commits.
Post-release iOS test-harness maintenance distinguishes invalid keyboard-key
geometry from actual hittability: an indeterminate key proves neither input
readiness nor keyboard dismissal. The real English/German input and consent
tests retain their assertions and deadlines; this test-only change does not
modify the published `0.8.0-rc6` binaries.
A resolved-graph SBOM is not a scan of every distributed binary; a successful
build or simulator test is not a real-device or installed-application result.
The `iosArm64` device target still needs external hardware for runtime testing.
Focused API35 credential-lifecycle and API37 permission/recreation/TCP cases
have separately recorded hosted acceptance; they are not a general device suite
or installed tests of the published packages. The published `0.8.0-rc6` retains
its [API24–32 preview limitation](docs/releases/0.8.0-rc6.md#remaining-limitations).
The rc7 Android sample adds lifetime `FLAG_SECURE` on those APIs, including
its foreground-capture tradeoff. The earlier-source synthetic API24 and API32
witnesses retain their accepted original task-preview/lifecycle evidence; they
are not re-execution at the rc7 release source and do not establish
natural-credential, physical-device or all-OEM coverage. See the
[current policy and evidence limits](docs/security/model.md#android-sample-credential-previews).
Android host JVM tests (including Robolectric shadows) are not ART or physical-device evidence.

The [canonical six-area status table](docs/validation/README.md#current-status)
records external campaign progress and links each execution handbook. In
particular, the CLI/Desktop row's partial automated coverage is not a completed
fault-injection or real-display campaign. See
[automated scope and history](docs/testing/validation-status.md) for the distinct
host/target evidence. Do not treat this release candidate as fully production
validated or independently audited.

## Contributing and support

- [Mac continuation handoff](docs/testing/mac-handoff.md) (start from `main`)
- [In-progress audit checkpoint](AUDIT_CHECKPOINT.md) (not a release approval)
- [Documentation index](docs/README.md)
- [Contributing](CONTRIBUTING.md)
- [Security reporting](SECURITY.md)
- [Support policy](SUPPORT.md)
- [Changelog](CHANGELOG.md)

P2pKit is licensed under the [Apache License 2.0](LICENSE).
