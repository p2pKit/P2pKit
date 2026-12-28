# Compatibility policy

P2pKit is currently a release candidate. The project protects published
artifacts and reviews API/protocol compatibility, but reserves the right to
make documented breaking changes before `1.0.0` in a new version.

- Published Maven coordinates and Git tags are immutable.
- All P2pKit modules used by one application should have the same version.
- Public Kotlin ABI is guarded by committed JVM/KLIB and built-in Android
  baselines plus a separate BCV Android bytecode view in `api/android-bcv/`.
  These checks do not promise Java-source callability of the whole JVM API.
- Swift consumes a source-built XCFramework; generated names and exported ABI
  are checked by Apple builds and Swift warnings-as-errors gates.
- Protocol v2 changes require explicit negotiation or a documented pre-`1.0.0`
  version upgrade and must fail closed with older peers. Protocol v1 and v2
  never silently downgrade or share discovery.
- **`0.9.0` `secure-v2` wire compatibility**: `0.9.0` introduces Owner-approved
  wire-level `secure-v2` upgrades — pipelined `-1 RTT` handshakes
  (`[initiatorPreface | Msg 1]`, `[responderPreface | Msg 2]`) and unconditional
  Noise Rev. 34 §11.3 periodic `Rekey()` every 65,536 encrypted transport
  records per direction. **`secure-v2` wire interoperability requires `0.9.0`
  peers on both sides**; pre-`0.9.0` peers do not perform periodic `Rekey()` and
  fail closed without plaintext downgrade. See the
  [0.8.x-to-0.9.0 migration guide](guides/migrating-to-0.9.md).
- A repository directory move does not change Gradle project names, artifact
  IDs, packages, public API, or wire behavior.

## Version and platform compatibility matrix

| Line | Maven group | Kotlin / JVM / Android / iOS baselines | `secure-v2` wire compatibility |
| --- | --- | --- | --- |
| `0.7.0-rc2`–`0.7.0-rc3` (immutable) | `io.github.apdelrahman1911` | Kotlin `2.4.10`, JVM 17, Android API 24+, iOS 14.0+ | Sequential preface + Noise XX, no periodic `Rekey()`, no RPC module |
| `0.8.0-rc2`–`0.8.0-rc15` (immutable) | `io.github.apdelrahman1911` | Kotlin `2.4.10` (rc2) / `2.4.20` (rc3–rc15), JVM 17, Android API 24+ (NDK `29.0.14206865` from rc4), iOS 14.0+ | Sequential preface + Noise XX, no periodic `Rekey()`, includes `p2p-rpc` |
| `0.8.0-rc16` (immutable) | `io.github.p2pkit` | Kotlin `2.4.20`, JVM 17, Android API 24+ (NDK `29.0.14206865`), iOS 14.0+ | Sequential preface + Noise XX, no periodic `Rekey()`, includes `p2p-rpc` |
| `0.9.0` (immutable) | `io.github.p2pkit` | Kotlin `2.4.20`, JVM 17, Android API 24+ (NDK `29.0.14206865`), iOS 14.0+ | **Requires `0.9.x` on both endpoints**: pipelined `-1 RTT` handshake + unconditional 65,536-record periodic Noise `Rekey()`; additive Kotlin/Swift public API |
| `0.9.1` (latest published) | `io.github.p2pkit` | Kotlin `2.4.20`, JVM 17, Android API 24+ (NDK `29.0.14206865`), iOS 14.0+ | Wire-compatible with `0.9.0`; fixes real macOS `OrganizationLan` selection + `developer-id-v1` native admission (`#666`), adds `RpcTransportFailureCode` / `P2pLogger` diagnostics (`#667`), and publishes live `retainedPayloadBytes` immediately on `Receipt` (`#669`) |
| `0.9.2` (current source, unreleased) | `io.github.p2pkit` | Kotlin `2.4.20`, JVM 17, Android API 24+ (NDK `29.0.14206865`), iOS 14.0+ | Wire- and binary-compatible with `0.9.1`/`0.9.0`; eliminates per-frame OS `NetworkInterface` enumeration on `OrganizationLan` hot I/O paths across Windows/JVM (JDK 17+) and Android and adds throttled slow-path diagnostics (`#671`) |

Supported build targets for the maintained `0.8.0-rc16` / `0.9.0` line remain
Android API 24+, JVM 17, and iOS/iPadOS 14+ through `iosArm64`,
`iosSimulatorArm64`, and `iosX64`. The iOS sample currently targets iOS 15 for
its application UI; that does not raise the library compatibility floor. The
current toolchain is configured for Kotlin `2.4.20` (the immutable `0.8.0-rc2`
and `0.7.0-rc3` releases used Kotlin `2.4.10`). Kotlin 2.4's default
linked-binary floor is iOS 15. Repository-built XCFrameworks override that
default with the canonical `IOS_MIN_VERSION=14.0` property, and the release
gate inspects every Mach-O device/simulator slice.

Kotlin Multiplatform applications that link their own iOS binary with Kotlin
2.4 must apply the same documented Kotlin/Native override to each binary:

```kotlin
kotlin {
    targets.withType<org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget>()
        .configureEach {
            binaries.configureEach {
                freeCompilerArgs +=
                    "-Xoverride-konan-properties=minVersion.ios=14.0"
            }
        }
}
```

This changes only the deployment floor; it does not make simulator builds
physical-device evidence. Exact toolchain versions are locked in the Gradle
wrapper, version catalog, and CI workflows. Physical validation at the Android
and Apple minimums remains pending until the evidence handbook is completed.

## Provisioning factory context

`NetworkProvisioningFactory.build` receives a `ProvisioningContext` created by
the kit. Its public constructor also supports factories and tests in other
modules; those existing callers remain part of the compatibility surface.
The ten-parameter constructor and its three default arguments are recorded in
the JVM/Android and KLIB baselines. Adding an eleventh defaulted parameter is
not automatically binary-compatible: already-compiled callers still reference
the old constructor/default-argument entry points.

Compatible evolution must retain the existing entry points. An additive
builder/factory, compatibility constructor, or non-constructor addition may
provide an extension route, but requires review of the actual generated ABI
and existing-consumer JVM/Android and KLIB checks. A new `copy()` method alone
would not solve constructor evolution. Recompiling callers against the new
source is not a binary-compatibility experiment.

The disposition for [#274](https://github.com/p2pKit/P2pKit/issues/274) is to
retain the published constructor and current factory SPI. No new builder,
`copy()`, or constructor shape is needed without a concrete extension use
case; the present constructor is not itself a runtime defect. This does not
freeze all future development: a future additive extension must preserve the
existing entry points and satisfy the compatibility checks above. An explicit
breaking change belongs in a new version under the project's compatibility
policy, never in an existing published artifact. No public signature or
compatibility promise is changed by this documentation.

## Public sealed hierarchies

Public sealed hierarchies, including `PeerAuthorizationPolicy`, are not
promised to keep the same variants forever. The pre-`1.0.0` breaking-change
reservation above also applies to variant additions in a new version,
including a new minor version. Such an addition is a source-breaking change
for consumers with an exhaustive `when` and must be documented and reviewed
through the API-baseline gates; passing an ABI check alone does not establish
consumer source compatibility. This does not authorize changes to published
`0.7.0-rc3` artifacts or baselines.

Consumers can keep exhaustive branches to make recompilation require review
of each new variant. Where UI or error mapping must tolerate additions, use
a conservative `else` branch, such as an unknown/unsupported display state.
Never treat an unfamiliar authorization policy as permission to admit a peer.
The SDK's authorization checks remain exhaustive and fail closed.

## JVM-family constant ABI checks

Kotlin visibility and JVM field visibility differ: a `const val` in a private
companion can still become a public static field on its outer class. The Kotlin
JVM/Android built-in dumper omits some such fields; the separate BCV Android
dumper records the existing provisioning constants, but can omit internal constants in public file
facades. `checkJvmPublicConstants` / `checkAndroidPublicConstants` therefore inspect
actual compiled fields using JDK `javap`, under the normal ABI and module `check`
tasks. Their scope is owners in the committed Kotlin-visible baselines, not every
raw JVM-internal class, and field signatures, not constant values.

New unrecorded constants fail. Only JVM `NOT_IN_V01` and Desktop
`DEFAULT_POLL_INTERVAL_MS` need explicit retained-field exceptions; Android's
`NOT_IN_V01`, `OS_CALLBACK_TIMEOUT_MS` and `CLOSE_TIMEOUT_MS` remain in the BCV baselines.
The BCV core baseline also retains `P2pError`'s synthetic default-mask constructor,
which the built-in format omits. Both Android comparisons remain mandatory;
switching dump formats must not remove coverage of these binary symbols.
Do not remove or rename these published RC2/RC3 fields in the stabilization line,
or add newly leaked fields to the exception list. New implementation constants
need an explicit `private` modifier on the property, not just its companion.

On Apple, full KLIB metadata can contain `NOT_IN_V01` inside its **private**
companion; it is not an exported Native ABI member. The Android/Desktop sidecars
have no Native targets. This guard adds no Java SDK support or wire guarantee.

Future breaking-version follow-up: decide whether to retire the legacy fields.
Any approved removal must coordinate declarations, Android baselines, retained
JVM exceptions and `check_rc2_legacy_jvm_symbols()` in the publication gate.
Until that migration is explicitly approved, preserve all of them.

## Consumer languages and Java interop

Supported consumers are **Kotlin** on Android, JVM/Desktop and KMP, and
**Swift** through the source-built XCFramework. The library does not provide
a Java-friendly facade for end-to-end kit creation and identity handling.

On JVM and Android, string-backed Kotlin value classes such as `AppId`,
`PeerId` and `PeerFingerprint` produce mangled members, for example
`setAppId-6QwJUv8`. Hyphens in those names prevent ordinary Java-source calls.
Java can invoke `P2pKit.Companion.create` with a Kotlin `Function1` returning
`Unit.INSTANCE`, but cannot set the required `P2pKitBuilder.appId` through a
Java-callable setter. The Kotlin `internal` builder constructor is actually
public in JVM bytecode; its absence from the Kotlin-aware baseline is not
proof of JVM privacy and does not solve the missing setter.

Selected current JVM/Android boundaries:

| Surface | Java-source behavior |
| --- | --- |
| `P2pKitBuilder.appId` | Mangled accessors; the required DSL field cannot be configured directly. |
| `P2pKit.appId`, `localPeerId`, `localFingerprint`, fingerprint-pinned `connect`, `lastSeen`, `parsePeerPairingQr` | Mangled members, not directly callable. |
| `PeerFingerprint.parse` / `parseOrNull`; `Peer` / `PeerIdentity` construction and typed identity getters | Mangled parsers/getters or synthetic-only public constructors, not directly callable. |
| `P2pSession.id`, `peer`, `send`, `sendFile` | Unmangled accessors/methods, but suspend calls still require Kotlin continuations and streams use Kotlin Flow. Returned identity types retain the limits above. |
| `P2pMessage.Text` / `Binary`; `P2pError.FileTransferFailed` | Constructors and normal getters are callable. This is a narrow data/error-mapping surface, not a complete Java SDK. |

In particular, the [file-transfer error mapping contract](architecture/specification.md#file-transfer)
remains supported: Java can read `FileTransferFailed.getKind()`, `getPhase()`,
`getRetryability()` and `getTransferId()` without reflection or mangled names.
The publication consumer gate includes this narrow Java compilation smoke;
it does not establish Java kit construction or coroutine integration.

For an otherwise Java application, keep kit creation, identity parsing and
coroutine/Flow adaptation in an application-owned Kotlin boundary using the
public Kotlin API. Do not depend on compiler-internal members or reflection
over mangled names as a supported workaround. Existing published signatures
are unchanged by this documentation; no Java facade is introduced.
