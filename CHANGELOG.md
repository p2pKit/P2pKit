# Changelog

This file records release-facing behavior. Historical internal milestone tags,
audits, trackers, and implementation evidence remain under `docs/archive/`.

## 0.9.2 — unreleased

### Zero-Enumeration `OrganizationLan` Hot-Path I/O & Slow-Path Diagnostics (#671)

- **Eliminated synchronous per-frame OS `NetworkInterface` enumeration on active
  `OrganizationLan` connections** (`SocketRawConnection.kt`,
  `SocketPathWatchdog.kt`, `JvmLanDataTransport.kt`, `AndroidLanDataTransport.kt`,
  `MacLanBinding.kt`, `AndroidLanNetworkState.kt`):
  - Removed the duplicate back-to-back `requireAllowedPath()` call inside
    `SocketRawConnection.write()` so every write validates the path once.
  - Upgraded `SocketPathWatchdog` with an O(1) lock-free atomic liveness +
    fail-closed staleness guard (`SocketPathWatch.isAllowed()`, 3 s bound) so
    active JVM/Windows (including JDK 17) and Android `OrganizationLan` sockets
    verify topology via the transport's shared 250 ms cohort watchdog (plus O(1)
    `MacLanBinding.isActiveAndHealthy()` / `AndroidLanNetworkState.routeRevision`
    checks) instead of calling `NetworkInterface.getNetworkInterfaces()` or
    `NetworkInterface.getByInetAddress()` four times per RPC round-trip.
  - Fresh OS verification at admission (`start`, `listen`, `dial`, `accept`,
    route replay) and fail-closed rejection on topology change, watchdog failure,
    or staleness remain strictly preserved.
- **Faster Windows JDK 17 interface enumeration** (`JvmOrganizationLan.kt`,
  `JvmLanBinding.kt`):
  - Short-circuited redundant per-adapter flag/address queries (`isLoopback`,
    `isPointToPoint`, `isVirtual`, `supportsMulticast`, `interfaceAddresses`) for
    DOWN adapters while `unfilteredJvmLanAddresses()` still inspects every
    adapter for hairpin rejection.
- **Throttled slow-path diagnostics (`>= 100 ms`)**:
  - Added 5-second-throttled, payload-free slow-path warnings (forwarded to
    `JvmLanDiag`/`AndroidLanDiag` and `P2pLogger`) whenever `requireAllowedPath()`,
    socket writes, `isAcceptedSocketAllowed()`, `validateDialedSocket()`, or
    `SocketPathWatchdog` snapshots take `>= 100 ms`.

## 0.9.1 — 2026-12-28

### Real macOS `OrganizationLan` & Developer ID Admission (#666)

- **macOS side-channel interface awareness in portable `OrganizationLan` selection**
  (`JvmOrganizationLan.kt`): on macOS, OS-owned non-routable/link-local-only Apple
  side-channel interfaces (`awdl*`, `llw*`, `anpi*`, `ap*`, `gif*`, `stf*`, `utun*`)
  carrying zero usable addresses in the policy's address family no longer trigger
  `CompetingActiveInterfaces` on single-LAN Macs. Any active VPN/tunnel carrying an
  address in the policy's family, or any second physical/bridge interface, still
  fails closed. Non-macOS (Linux/Windows) strict portable checks remain unchanged.
- **Developer ID–compatible macOS native admission policy (`developer-id-v1`)**
  (`MacLanInstalledBundle.kt`, `MacLanNativeLoader.kt`): added opt-in
  `-Ddev.p2pkit.lan.macos.installedPolicy=developer-id-v1` (with optional
  `-Ddev.p2pkit.lan.macos.expectedTeamId=<10-char TeamID>`), verifying Apple
  Developer ID Application signing authority, Hardened Runtime (`0x10000`),
  non-ad-hoc CodeDirectory flags, matching outer-bundle/dylib `TeamIdentifier`,
  strict `--deep` bundle verification, ACL/ownership invariants, and compiled
  source commit identity (without breaking notarized re-signing). Existing
  `development-adhoc-v1` and `dev.p2pkit.lan.macos.nativeDir` policies remain
  strictly unchanged.

### Structured RPC Diagnostics & Cross-Platform `P2pLogger` Forwarding (#667)

- **Closed, payload-free RPC diagnostic codes (`RpcTransportFailureCode`)**:
  - Added `RpcTransportFailureCode` enum, `RpcFailure.diagnosticCode` (appended
    to `RpcFailure.message` only when non-`None`, keeping `cause == null` and
    preserving strict secret/endpoint/payload redaction), and
    `RpcDiagnostics.lastTransportFailureCode` on both `RpcClient` and `RpcHost`.
  - `rpcBoundary` now classifies selection failures (`CompetingActiveInterfaces`,
    `SelectedInterfaceNotUnique`, `SelectedInterfaceUnsafeOrDown`,
    `SelectedAddressUnavailable`, `InterfaceSnapshotUnavailable`), native adapter
    errors, path policy rejections, connect timeouts/refusals, no-route errors,
    and authentication/identity mismatches across JVM, Android, and Apple targets.
- **Cross-platform `P2pLogger` forwarding**:
  - Added `RpcConfiguration.logger` (default `P2pLogger.NoOp`, exception-isolated)
    forwarded into `P2pKit`, `WindowsRpcDiagnosticKit`, `RpcClient`/`RpcHost`
    boundaries, and `TransportContext.logger` (`p2p-core` binary-compatible read-only
    property).
  - `JvmLanDataTransport` and `JvmLanDiscoveryTransport` now emit the exact
    `JvmOrganizationLanSelection.failureCode` plus non-secret competing interface
    names/flags (never IP addresses) to both `JvmLanDiag` and `TransportContext.logger`
    whenever `OrganizationLan` selection rejects a topology.

### Immediate `RpcHost.diagnostics.retainedPayloadBytes` Publication on `Receipt` (#669)

- **Live `retainedPayloadBytes` projection & immediate control-path publishing**
  (`LiveDiagnosticsStateFlow.kt`, `RpcHostEngineRecordStore.kt`, `RpcClientEngine.kt`):
  - `RpcHostEngineRecordStore.applyLegacyControl`, `applyScopedControl`,
    `findRecordExpiring`, and `admitInvoke` now publish updated diagnostics
    immediately whenever `WireKind.Receipt` releases a cached reply body or
    hot-path expiry/eviction changes retained state — eliminating the up-to-30s
    stale `RpcHost.diagnostics.value.retainedPayloadBytes` window introduced when
    `0.9.0` switched to event-driven sweeping.
  - Both `RpcHost.diagnostics` and `RpcClient.diagnostics` now project live
    `PayloadBudget.retainedBytes` via `LiveDiagnosticsStateFlow` (zero overhead
    when unsubscribed; immediate push on any `p2p-core` or `p2p-rpc` lease
    release including `Reassembler`, `SessionRpcLink`, `RpcNotifications`, and
    session teardown).

## 0.9.0 — 2026-12-26

### Breaking / Wire Compatibility

- **Coordinated `0.9.0` upgrade required for `secure-v2` wire interoperability**
  (Owner-approved pre-`1.0.0` wire upgrade; see the
  [0.8.x-to-0.9.0 migration guide](docs/guides/migrating-to-0.9.md)):
  - **Unconditional periodic Noise Rev. 34 §11.3 `Rekey()`** (#612, #655):
    every `65,536` encrypted transport records per direction
    (`NOISE_TRANSPORT_REKEY_INTERVAL_RECORDS = 65_536`, bounding each transport
    key's lifetime to at most 1 GiB of plaintext at 16 KiB/record), both peers
    unconditionally execute Noise Rev. 34 §11.3 `Rekey()` without resetting the
    nonce counter. Pre-`0.9.0` peers do not perform periodic `Rekey()` and fail
    AEAD authentication once the 65,536-record boundary is crossed.
  - **Pipelined `-1 RTT` `secure-v2` handshake** (#611, #655): `0.9.0`
    initiators coalesce `[initiatorPreface (16 B) | Noise Msg 1 frame (34 B)]`
    into one 50-byte initial write, and `0.9.0` responders coalesce
    `[responderPreface (16 B) | Noise Msg 2 frame (98 B)]` into one 114-byte
    reply when Msg 1 is already buffered (retaining a non-deadlocking sequential
    responder path for fragmented or sequential streams). Both endpoints must
    run `0.9.0` for `secure-v2` wire interoperability; mismatched peers fail
    closed without plaintext downgrade.

### API, Protocol, and Cryptography

- Add additive `0.9.0` API ergonomics across `p2p-core` and `p2p-transport-lan`
  (#610, #655): `P2pSession.collectIncomingWhileOpen`, Swift/Apple snapshot and
  state-name helpers (`pendingFileOffersSnapshot`, `stateName`/`kitStateName`,
  `advertisingStateName`, `discoveryStateName`, `networkPathStatusName`),
  cross-platform `sendFile(file, mimeType)` on JVM/Android and
  `sendFile(filePath, mimeType)` on iOS with `@Throws(Exception::class)` Swift
  ergonomics, 3-arg
  `durableFileDestination(targetPath, stagingDirectoryPath, minimumFreeSpaceBytes)`
  on iOS, diagnostic `toString()` on `P2pSessionProfile`, `BoundedReconnect`,
  `PayloadBudget`, and privacy-redacted `ProvisioningContext`, plus value
  `equals`/`hashCode` on `BoundedReconnect`.
- Deliver `-1 RTT` pipelined `secure-v2` handshakes, iOS CryptoKit slice-based
  AEAD acceleration with zero intermediate ciphertext copies, and `p2p-core`
  `jvmAndroidMain` source-set consolidation (#611, #655).
- Harden `secure-v2` cryptography (#612, #655): implement unconditional Noise
  Rev. 34 §11.3 periodic `Rekey()` across transport ciphers with automated
  independent Python/JVM/Android ART/iOS `x86sim` interoperability tests,
  validate all 14 RFC 7748 low-order X25519 points, and route `MessageId.random`
  and session/protocol randomness through platform CSPRNG
  (`PlatformSecureRandom`).

### Transport, Portability, and Reliability

- Deliver Wave 3 throughput, latency, and scaling improvements (#627),
  decompose internal monoliths and deduplicate JVM/Android LAN socket transport
  (#609, #653), and update embedded JmDNS to `3.6.3-p2pkit.410.9` (async
  non-blocking `requestServiceInfoAsync`, per-key listener deduplication,
  `forceQuery` refresh, bound `NetworkInterface` exposure for link-local IPv6
  scoping, `setNoAutoRename(true)` on rapid rebind, and fail-closed multicast
  socket binding; #615).
- Fix Windows Winsock `WSAECONNRESET` close/drain race (#634, #643 in #645),
  preserve buffered `CLOSE` classification under dispatcher load and ping-write
  failures (#645), and resolve deterministic same-direction session arbitration
  races (#652 in #645).
- Improve platform portability and host-test coverage (#613, #655): handle
  macOS/iOS root-owned system prefix aliases (`/var`, `/tmp`, `/etc`), Android
  SELinux `EACCES` ancestors and `/data/data/<pkg>` rewrites, and Windows Dev
  Drive volume mount points / 8.3 short paths in `durableFileDestination` and
  sample staging helpers; reduce `profile_win32.c` nested stack frames via a
  gated scratch arena; add `IosNetworkPathObserver` tests, offline Robolectric
  SDK 35 `AndroidSecureIdentityStorage` and `p2p-rpc` loopback host tests, and
  live Darwin `AppleRpcLoopbackTest`.
- Fix concurrency, lifecycle, and rollback bugs (#655):
  - File transfer cancellation/rollback and non-cancellable watchdog
    terminalization in `FileTransferDispatcher`, `FileTransferWatchdogs`, and
    `OutgoingFileTransferImpl` (#646, #654).
  - `RpcHostEngine` (`RpcHostEngineRecordStore` / `RpcHostEngineExecutor`)
    closing-host guard preventing authorization and reply attempts after host
    closure (#647).
  - `AndroidNetworkProvisioningManager` (`AndroidProvisioningStateStore` /
    `AndroidHotspotController`) tokenized retained hotspot cleanup ownership
    preventing double-claim or dropped cleanup across concurrent system stops
    (#648).
  - `AndroidLanDataTransport` dial `CancellationException` propagation on
    socket-open failure and `IosLanDataTransport` /
    `IosLanNativeListenerController` start/rebind `Result` failure propagation
    (#649).

### Tooling, Samples, and CI

- Harden `scripts/prepare-api-candidate.py` with DarwinKit
  `DARWINKIT_IOS_ALL_ACTIVE=1` lenient verification mode and
  `p2p-transport-lan` module support (#650 in #655), and align sample staging
  path checks with Android SELinux `EACCES` ancestors and Windows Dev Drive /
  8.3 short paths (#651 in #655).
- Improve sample reliability and UITA LiveUI qualification (#645): fix CLI
  connect/reconnect command flakes, harden Android/Desktop UI/iOS sample
  transfer states, directional labels, and screenshot settlement, and refine
  published-consumer checks.
- Complete pre-release audit hardening and CI infrastructure refresh
  (#656–#662, #664): fix `recover-maven-central.yml` DarwinKit checkout paths
  and loopback multicast parity, admit Linux/DarwinKit `dependency-generate` in
  `run-ci-terminal-component.py` (#664), and upgrade all Linux Apple
  qualification, publication, and recovery workflows to DarwinKit `v1.2.5`
  (#656); harden core
  concurrency/cipher cleanup and non-cancellable transfer failure settlement
  (#657, #662), portability, iOS fd cancellation cleanup, and Swift `@Throws`
  interop (#658, #662), transport/RPC/native lifecycle (#659, #662), and sample
  reliability/off-EDT diagnostics (#660, #662); and add the `0.9.0` migration
  guide alongside refreshed protocol, security, and release documentation
  (#661).

## 0.8.0-rc16 — development release candidate (2026-12-17)

- Migrate the published Maven Central namespace across all five library modules
  from `io.github.apdelrahman1911` to `io.github.p2pkit` and update POM
  organization metadata to `P2pkit` (`https://github.com/p2pKit`), keeping all
  artifact IDs and `dev.p2pkit.*` Kotlin/Android packages unchanged. Historical
  releases (`<= 0.8.0-rc15`) remain immutable under `io.github.apdelrahman1911`.
  [PR #582](https://github.com/p2pKit/P2pKit/pull/582)
- Deliver Wave 2 data-plane, transport, and RPC optimizations: pooled
  single-collector raw pump segments and batched in-place AEAD processing,
  zero-copy `FILE_DATA` chunk handling with 256 KiB buffered durable file sinks
  across JVM/Android/iOS, a shared non-blocking `OP_ACCEPT` selector in JVM and
  Android LAN transports, O(1) bounded eviction for completed idempotent
  `RpcHost` responses, and single-release `RpcWire` body lease handling.
  [PR #584](https://github.com/p2pKit/P2pKit/pull/584)
- Fix iOS sample keyboard wait starvation and header reflow churn, and add an
  independent Python `secure-v2` peer interoperability and negative protocol
  test suite.
  [PR #569](https://github.com/p2pKit/P2pKit/pull/569)
- Add hosted stress/scale/hostile-wire qualification (`stress-qualification.yml`),
  multi-platform UITA LiveUI qualification (`uita-qualification.yml`) across
  Desktop Linux, Desktop Windows, Android, and iOS simulator, and migrate
  hosted Apple/iOS/macOS qualification onto `ubuntu-24.04` via DarwinKit
  `v1.1.5`.
  [PR #570](https://github.com/p2pKit/P2pKit/pull/570),
  [PR #580](https://github.com/p2pKit/P2pKit/pull/580),
  [PR #581](https://github.com/p2pKit/P2pKit/pull/581),
  [PR #583](https://github.com/p2pKit/P2pKit/pull/583),
  [PR #585](https://github.com/p2pKit/P2pKit/pull/585)

Published on Maven Central under `io.github.p2pkit` from immutable tag
`v0.8.0-rc16` (source `6c2f5ffa1a5e5e4b4d9d7fd310419564df4af910`, deployment
`8116bd3e-6fca-4182-9fbb-63e4614ada1a`, publisher `50059030158/1`) with all
242 published payload and `.asc` signature files across 21 coordinates verified
byte for byte against the retained signed bundle (`17121221420`) and isolated
live consumer builds passing (`50072970135`, artifact `17124699777`). See the
[release record](docs/releases/0.8.0-rc16.md).

## 0.8.0-rc15 — development release candidate (2026-12-15)

- Optimize the hot data plane across wire encoding/decoding, SHA-256 hashing,
  AEAD encryption/decryption, file transfer buffering, and LAN TCP framing,
  while reducing per-message allocations and lock contention.
- Fix concurrency, security, and platform correctness issues across
  `p2p-core`, `p2p-transport-lan`, `p2p-rpc`, and Apple/Android/JVM
  implementations, including bounded session/transfer state handling,
  constant-time verification hygiene, and additive iOS durable file
  transfer parity (`durableFileDestination` and `P2pSession.sendFile(filePath)`).
- Tighten CI/build verification and add regression coverage for the
  correctness, security, and throughput fixes.
  [PR #566](https://github.com/p2pKit/P2pKit/pull/566)

Published on Maven Central from immutable tag `v0.8.0-rc15` (source
`830107806988c6b2602176935ce284ee9e662422`, deployment
`3fac1ebb-b8eb-4f59-bb40-6280b41d1f62`) with all 726 published files (242
payload/signature files and 484 checksums across 21 coordinates) verified byte
for byte against the retained signed bundle (`16826857537`) and isolated live
consumer builds passing (`49506176006`, artifact `16863900738`). See the
[release record](docs/releases/0.8.0-rc15.md).

## 0.8.0-rc14 — development release candidate

- Keep the Android sample's authenticated room session active during a native
  file-picker request. If the session disconnects or selection expires, the
  sample requires a fresh selection after reconnecting. The hosted Android
  and iOS test verified byte-exact transfers, including delayed selections.
  [PR #564](https://github.com/p2pKit/P2pKit/pull/564)
- Add development workloads for mixed phone and Mac client capacity, TCP
  slow consumers, and sustained mixed faults. Add an unplugged battery
  recorder to the Android and iPhone development apps. Physical qualification
  remains tracked in [#525](https://github.com/p2pKit/P2pKit/issues/525).
  [PR #563](https://github.com/p2pKit/P2pKit/pull/563)

## 0.8.0-rc13 — development release candidate (2026-11-19)

- Add `RpcHost.reloadTrustFromStore()` for application-owned trust updates
  ([#560](https://github.com/p2pKit/P2pKit/issues/560)). The running Host reads
  its configured store, retires removed peers and keeps unchanged Clients on
  their existing connections. The application still owns business and device
  approval. See the [trust refresh example](docs/rpc/security-and-deployment.md#refresh-host-trust-after-an-external-commit).

Published on Maven Central with signed-original, remote byte and clean-consumer
verification. See the [release record](docs/releases/0.8.0-rc13.md).

## 0.8.0-rc12 — development release candidate (2026-11-07)

- Add opt-in `RpcClient.callWithAcceptance` (#543): a suspendable application
  callback validates and durably persists a decoded terminal reply before its
  matching Receipt. Expose immutable request, Host and procedure association
  through `RpcResultAcceptance`; preserve existing automatic-Receipt APIs.
- Acceptance failures and cancellation before acceptance send no Receipt and
  cause no automatic acceptance retry or handler reinvocation. Fence queued
  Receipts against cancellation and connection-generation changes; retain the
  existing Host authorization, bounded cache, tombstones and retry policy.
- See the [usage and recovery contract](docs/rpc/durable-result-acceptance.md).

Published and verified from immutable `v0.8.0-rc12`, source
`4c25bf28a9c1561c129387b7c6786425b18e0f98`. All fourteen original main components,
four application producers, the dry run and protected Maven publication passed.
Remote verification matched 242 files and completed isolated consumer builds;
see the [release record](docs/releases/0.8.0-rc12.md). Separate sample delivery
awaits owner evidence review. Installed phone-test apps and saved results remain unchanged.

## 0.8.0-rc11 — development release candidate (2026-11-03)

- Expose immutable `RpcHost.localIdentity` and `RpcClient.localIdentity` from the
  actual factory-owned authenticated-v2 Kit (#540): AppId, local PeerId,
  fingerprint, canonical pairing QR and actual local device name. Readback is
  available after creation without discovery, advertising, enrollment or connection.
- Add optional `deviceName` configuration for both roles so applications can
  preserve a retained display name alongside their protected identity store.
  Preserve the existing role defaults, factory signatures, authentication,
  encryption, admission limits, capacity profiles and Apple deployment baseline.
- The snapshot contains public facts only. It grants no trust or application
  authority and does not replace native/SDK association verification.

Published and verified from immutable `v0.8.0-rc11`, source
`f4685604b726c0896711d437383accded235cba2`. All fourteen original main components,
four application producers, the dry run and protected Maven publication passed.
Remote verification matched 242 files and completed the isolated consumer gate;
see the [release record](docs/releases/0.8.0-rc11.md). Frozen application delivery
awaits its separate owner evidence review. The installed phone-test applications
and saved results retain their existing lab source. Physical qualification remains separate.

## 0.8.0-rc10 — development release candidate (2026-11-02)

- Add opt-in exact RPC physical-session provenance for application integration
  (#531, #534). `registerScopedWithPhysicalSession()` exposes the authenticated
  incoming connection at login verification. Scoped authorization retains the
  original physical session and identifies the current operation or disclosure
  destination separately; `tryNotifyScopedFrom()` supplies an explicit origin.
- Expose SDK-owned `RpcPhysicalSession` capabilities with immutable peer and
  generation, observed connectivity, closure state and awaited exact-session
  cleanup. Retain the original close result and deadline; an incomplete teardown
  is not reported as successful merely because the transport is closed.
- Preserve existing API/ABI signatures, application-session revocation,
  authentication, encryption, conservative execution outcomes, admission limits,
  bounded resources, `host128()`, `host256()` and ordinary defaults. This additive
  integration API does not replace application credential verification.
- Correct the complete pinned Windows Temurin version identifier used by CI
  and its owned-JDK regression guard, retaining the same supplier archive and
  checksum.

Published and verified from immutable `v0.8.0-rc10`, source
`c22762af6c9a62728528d49ccca1fa4b28089712`. All fourteen original main components,
four application packages, the dry run and protected Maven publication passed.
Remote verification matched 242 files and completed the isolated consumer gate;
see the [release record](docs/releases/0.8.0-rc10.md). Separately approved delivery
published the frozen sample apps, with all seven complete anonymous downloads
matching the original hashes. The installed manual-test
applications and their saved results remain bound to their separate lab source.
Physical 128/256-client qualification
in #525, battery/thermal measurements and other existing external validation
remain incomplete. This is a development prerelease, not stable/production READY.

## 0.8.0-rc9 — unpublished attempt (2026-11-02)

The immutable rc9 tag retains the API changes selected for rc10 above. Its
publisher stopped at `freeze-applications` with `Missing manual owner PR
authorization`, before signing or upload. The required unedited owner comment
must follow successful PR checks and precede merge; it cannot be supplied
retroactively. Retain the tag, original failed attempt and successful main-source
qualification separately. See the [attempt record](docs/releases/0.8.0-rc9.md).
Rc10 requires fresh source/version qualification and approval.

## 0.8.0-rc8 — development release candidate (2026-10-30)

- Add opt-in immutable application-session RPC authorization for shared trusted
  devices (#528). Preserve the verified original login/resource through execution,
  retained controls and queued success/error/notification disclosure; awaited
  revocation fences new commitments without changing legacy device-only routes,
  the wire, or existing capacity profiles. Applications still validate credentials
  and own private presentation and durable business recovery.
- Add the opt-in `host256()` profile and shared socket readiness I/O: idle
  connections suspend without reserving a blocking reader per client. Preserve
  `host128()`, ordinary defaults, original socket ownership, authentication,
  encryption, backpressure and bounded cleanup. Prepare the source-bound Mac
  Android/iPhone campaign; physical 256-client capacity, energy and 30-minute
  stress qualification remain open in #525.
- Add optional selected-outbound-route SPI and per-session protection status.
  Retain at most64 exact numeric routes for originally authorized secure
  outgoing sessions, outside the untrusted discovery budgets. Fence original
  transport/session ownership, revocation, stop/restart and bounded recovery;
  permit fallback only after clean probe refusal. This addresses known-peer
  protection, not unknown-peer discovery fairness or guaranteed connectivity.
- Correct the modified private JmDNS producer's TXT-readiness predicate:
  SRV/address-only state no longer publishes a premature resolved clone or
  suppresses the still-needed TXT question. A received empty TXT is still
  DNS-SD data and remains subject to the application's metadata validation.
  The current private producer is `.410.8`; published rc7 retains `.410.7`.
  Deterministic regressions identify a real cause class for #516 without
  claiming the exact interleaving of its archived macOS timeout was observed.
- Update the reviewed generated dependency graph to Guava 33.7.2 and retain
  the unfiltered advisory policy. Upgrade OpenTelemetry's Swift-export build
  dependencies to the upstream 1.67.0 W3C tracestate parsing fix
  (CVE-2026-118259); these dependencies are not added to the SDK runtime graph.
  Keep iOS keyboard issue #520 unresolved and
  explicitly deferred rather than treating a successful retry as its repair.

Published and verified from immutable `v0.8.0-rc8`, with matching frozen
APK/MSI/ARM64-DMG/DEB delivery; see the [release record](docs/releases/0.8.0-rc8.md).
The main qualification retains the original source cleanup failure and selects
a genuine unchanged-source replacement without rebuilding the four applications.
The original cause remains unknown. These changes do not retrospectively
qualify failed runs or complete physical/installed-application campaigns.
This remains a prerelease, not stable/production READY.

## 0.8.0-rc7 — development release candidate (2026-10-23)

Published and verified on Maven Central from immutable `v0.8.0-rc7`, with
separately approved delivery of the matching frozen APK/MSI/ARM64-DMG/DEB.
Both original publisher attempts succeeded; all seven complete anonymous
public downloads matched the recorded hashes.

Release source is `bc3a28e8e381b49585fb697160cb954bc642ea29`, bound by immutable
`v0.8.0-rc7`. Its main qualification explicitly combines thirteen successful
original-main components with an unchanged-source Intel replacement; the
original failed run is not relabeled. See the
[release record](docs/releases/0.8.0-rc7.md) for qualification, protected
publication, matching frozen applications and verified delivery scope.
Earlier release binaries and their evidence remain unchanged.

### Runtime and data ownership

- Retain application-message payload/backlog ownership across prompt cancellation
  (#488), Android URI sources across hashing cancellation (#487), queued inbound
  sockets/admission leases when collectors cancel (#489), and Android receive
  reservations before wrapper handoff (#492).
- Withdraw the old JmDNS handle's peers during whole-link rebind (#490), and keep
  Android optional SAF descriptor/size lookup off Main (#491).
- Replace filename-only sample cleanup with exclusively leased staging and proven
  abandoned-owner reconciliation (#495). Completed files keep their legitimate
  names; concurrent writers retain their staging. Add backward-compatible JVM
  and Android durable-destination overloads for an app-owned staging directory,
  and bind the Android sample to its Android factory rather than a JVM facade.
- Bound remote service-type/DNS-cache retention in the modified private JmDNS
  producer `.410.7` (#503), retaining source/patch/license/SBOM provenance. This is
  resource bounding, **not** a fix for hostile discovery-budget squatting (#120).
- Move large iOS sample preset generation/hash/readback off MainActor; Stop
  cancels and joins owned preparation before allowing replacement (#497).
- Protect the Android sample's API24–32 window with `FLAG_SECURE` for its full
  lifetime (#479). This intentionally also disables foreground screenshots,
  recording and non-secure displays on those APIs; API33+ keeps its existing
  task-preview-only policy. Synthetic API24 (`13d62b6`) and API32 (`aafce4f6`)
  witnesses have accepted original Recents/lifecycle/capture evidence. This is
  not natural-credential, physical-device or all-OEM acceptance.

### Tests, tooling and release reliability

- Retain native process ownership instead of signalling a potentially recycled
  process-group number during platform cleanup (#494).
- Require actual Running status in the iOS startup UI test (#498); retire Apple
  fixtures after setup/assertion failures (#502), and always join SessionStore
  test readers after mutation failures (#500).
- Bound Central HTTP phases by the original publisher-job deadline without
  retrying ambiguous uploads (#493); admit exact historical published-consumer
  contracts including their original private JmDNS version (#496).
- Align documented local release preflight and RPC controls with the maintained
  modular CI graph (#501), and correct stale current-operation guidance (#499).
- Add an independently selectable API24/API32 task-preview witness. Its genuine
  captures must be reviewed; a green harness is not privacy/OEM acceptance.

### Remaining limitations

High-severity discovery admission issue #120 remains open: untrusted advertised
addresses/fingerprints do not establish a fair or trusted origin. Added tests
retain this limitation and verify the existing explicitly pinned manual route;
they do not claim a hostile-LAN repair. Independent interoperability (#133),
physical/OEM/AWDL/Doze/network campaigns, actual iPhone backup observations (#291),
and remaining installed Windows W01–W11 coverage (#462) remain incomplete. This
candidate is not stable/production READY. No failed test or historical release
attempt is promoted to a pass by these repairs.

## 0.8.0-rc6 — development release candidate (2026-10-21)

Published and verified from immutable `v0.8.0-rc6`, source
`3ef2c6155abd66292011c3775b30fb71d280e9c7`, with matching frozen APK/MSI/DMG/DEB.
The original Maven workflow's final artifact upload failed after Central
publication and remote checks passed; separate protected read-only recovery
passed before application delivery. No Maven republishing or application rebuild
occurred. See the [release record](docs/releases/0.8.0-rc6.md) for original failures,
recovery evidence, approvals and all seven anonymous-download hashes.

- Preserve cancellation and local-close ownership when a session router receives
  a buffered generic close error; do not report normal teardown as a new
  `routeEvents failed` warning.
  Active transport errors, unclean remote EOF and typed authentication/protocol
  failures retain their existing handling. No warning allowlist or timeout change.
- Add deterministic JVM and Android-host cancellation/active-error/EOF/security
  controls, retaining the real secure receive accounting and recovery tests.
- Include the merged, verified dependency maintenance from PR #481: CycloneDX
  3.4.1, kotlinx-io 0.9.1, SLF4J 2.0.19, updated build-tool dependencies and pinned
  Actions, with the complete generated lock/integrity graph.
- Synchronize iOS UI-test keyboard input character by character and target the
  actual sample Done control, retaining exact text and keyboard-dismissal checks.
- Retain all current Windows RPC, installed-lifecycle and physical-device
  qualification limitations. This release does not claim those campaigns passed.

## 0.8.0-rc5 — development release candidate (2026-10-20)

Published and verified on Maven Central from immutable `v0.8.0-rc5`, source
`c8cca6db4d36dff61242c9e02b3bd0f4cb4eb5a9`, with the same-source frozen
Android APK, Windows x64 MSI, macOS ARM64 DMG and Linux x64 DEB. See the
[release record](docs/releases/0.8.0-rc5.md) for exact-source qualification,
separate protected approvals and all seven verified public-download hashes.
This remains a development prerelease, not complete installed, physical-device
or independent-audit qualification. Earlier releases remain immutable.

- Correct Android, CLI and Desktop diagnostics that inferred an optional file
  feature from a secure connection without observing feature negotiation.
- Preserve Android password sensitivity across join-result UI changes and mask
  before submission while retaining failed-retry input. Rendered/lifecycle
  acceptance remains separately tracked; this source repair is not a runtime pass.
- Disable Android sample recents screenshots on API33+ without blocking normal
  foreground screenshots. API24–32 receive no task-preview suppression; retain
  the [legacy preview limitation](docs/security/model.md#android-sample-credential-previews).
- Support verified lock-only dependency refreshes through the documented direct
  preparer, while preserving exact unchanged XML and verification-policy checks.
- Canonicalize the optional RPC multicast diagnostic's Python interpreter before
  allocating work; preserve invalid-input and actual primitive-admission guards.
- Clarify provisioning constructor compatibility, process-wide Android join
  routing, canonical SDK setup and external-validation status references.
- Correct operational-limit source citations and add narrowly scoped drift checks.
- Add bounded Windows Back-cleanup progress diagnostics without changing resource
  ownership, close order, provider behavior or time limits.
- Add a controlled actual authenticated-v2 PING/PONG RTT diagnostic. The recorded
  JVM loopback comparison showed no consistent TCP_NODELAY speedup; the separate
  synthetic TCP probe's benefit is not a measured protocol improvement.
- Prepare focused Android UI and Apple acceptance routes.
  Compilation, model and loopback results are not physical-device,
  actual installed-Windows, independent-peer or complete real-LAN qualification.

## 0.8.0-rc4 — development release candidate (2026-10-20)

Published and verified on Maven Central from immutable `v0.8.0-rc4`, source
`ba27d15eccfdc56756e6a2da4708a11e40bef690`. The same-source frozen Android APK,
Windows x64 MSI, macOS ARM64 DMG and Linux x64 DEB are publicly available.
See the [release record](docs/releases/0.8.0-rc4.md) for exact-source qualification,
separate protected approvals and all seven public-download hashes. Publication
does not complete the installed-Windows or external-device qualification below.

- Connect the productive Windows installed-provider path and retain original
  runtime/module/JNI ownership, protected storage, cleanup and admission checks.
  Windows LAN selection uses verified native IP-interface observations without
  weakening competing-interface or unknown-ownership refusal.
- Repair Android API24–29 accepted-socket setup without hidden APIs: a small
  NDK JNI helper creates/accepts nonblocking, close-on-exec sockets atomically,
  retaining the existing Network binding and descriptor leases. Android AAR/APK
  source builds require NDK `29.0.14206865`; the producer targets API24 and all
  four Android ABIs. Actual kernel/JNI controls cover Android10/API29 arm64 only.
- Preserve JVM17 library bytecode, the Windows sample's pinned JDK21 native
  runtime contract, application/MSI identity, protocol and persisted-data formats.
- The owner reported successful manual Windows/Android use on 2026-10-19 against
  the incoming installed pair. The Back deadline failure and zero fully accepted
  automated UI cycles remain; W01–W11, typed errors, revocation, interruption and
  full installed lifecycle qualification are incomplete. See the
  [exact-source handoff](docs/maintenance/windows-android-rpc-handoff-20261019.md)
  and [current Windows scope](docs/rpc/windows-release-scope.md).
- Remove the mandatory calendar-based Maven Central token-rotation deadline.
  Existing credentials remain usable while valid; compromise, exposure,
  revocation or provider requirements still require action. Authentication,
  namespace access, signing, protected approvals and integrity gates are unchanged.
- Strengthen the Apple post-transfer-cancellation fixture to observe a request
  and reply before teardown, with both subscriptions established before sending
  and both sessions still connected. The existing receive bound is unchanged;
  a completed local send alone is no longer mistaken for remote receipt.
- Make Swift UI Start-input recovery recognize late acknowledgements before
  issuing its one bounded retry; retain the readiness and no-duplicate-start checks.
- Required exact-source CI, Apple ABI/native checks, immutable artifact freezing
  and protected publication controls remain mandatory. No ABI baseline is changed
  to turn the earlier unavailable Apple-toolchain result into a pass.

## 0.8.0-rc3 — development release candidate (2026-10-18)

Published and verified on Maven Central from immutable `v0.8.0-rc3`, source
`db5d6c01e9a5f0c46fdb51ed0d885a5a394bbe5c`. The matching frozen Android APK,
Windows x64 MSI, macOS ARM64 DMG and Linux x64 DEB are publicly available.
See the [release record](docs/releases/0.8.0-rc3.md) for exact-source qualification,
publication and complete anonymous-download verification. This is not productive
Windows RPC or installed-application qualification.

- Retain main's Kotlin 2.4.20/security dependency outputs and macOS execution
  fixes while integrating the newer RPC Windows native/controller work.
- Add bounded installed-admission failure-stage diagnostics. Existing source,
  module, native ownership and cleanup checks remain; failure still exits nonzero.
- Preserve original-process Windows supervision and its six successful control
  results. The actual installed admission failed; the new diagnostic has not yet
  been qualified against a newly installed application.
- Repair the reconnect test's transient-StateFlow observation ordering without
  changing library behavior, deadlines, attempt limits or success assertions.
- Windows public protected-provider integration and sample RPC Host/Client remain
  unavailable. W01–W11 and other real installed/device/network acceptance remain
  open; this development candidate must not be presented as their completion.
  See the [current Windows scope](docs/rpc/windows-release-scope.md).

## 0.8.0-rc2 — release candidate (2026-10-17)

Published to Maven Central from immutable `v0.8.0-rc2`, source
`bd98deeb6ab44b5f5126d88742aa69b57f290c32`. The same-source frozen APK,
Windows x64 MSI, macOS ARM64 DMG and Linux x64 DEB are available in the
[development sample prerelease](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.8.0-rc2).
See the [release record](docs/releases/0.8.0-rc2.md) for exact approvals,
qualification, signed bundle, Central deployment and public-download hashes.

- Replace the undocumented internal Central namespace preflight with a bounded,
  authenticated request to the documented exact-namespace deployments API.
  This check reports token authentication and accepted namespace-query access,
  not namespace `VERIFIED` state. Actual Central publication and remote
  byte/consumer verification subsequently passed.
- Publish the combined Foundation/RPC changes described under the rc1 history
  below, including the 0.8-only discovery, admission and queue changes. RPC adds
  six coordinates to the existing fifteen. Its section is part of the existing
  samples rather than a separate application-release pipeline.
- Fresh same-source modular qualification, native ARM64/Intel simulator checks,
  and all four app builds passed. Separate protected Maven and post-build sample
  approvals were recorded; all seven public release assets passed complete
  anonymous-download hash verification. No rc1 artifacts were relabeled as rc2.
- Windows sample RPC Host/Client remains technically unavailable; protected
  loader/profile integration and real Windows runtime qualification are not
  completed. Physical-device, hostile-network, independent interoperability and
  professional-audit scopes remain open. Publication is not a production-readiness
  claim; the existing Kotlin advisory exception is not a remediation.

## 0.8.0-rc1 (tagged, not published)

The combined Foundation/RPC changes and subsequent release-admission repairs were
merged into `main`. Immutable `v0.8.0-rc1` points to
`8700583a5ae5aeaf5c77edee2a3ed4f5bd9a2d2c`. Maven
[run38941438027/1](https://github.com/p2pKit/P2pKit/actions/runs/38941438027)
failed the internal namespace API preflight with HTTP401 before signing or upload.
The existing tag, failed run and accepted source-bound qualification are preserved;
rc1 is not described as a published Maven release. The behavior notes below remain
applicable to its rc2 successor, without implying new qualification or approval.

### RPC prerelease target — 0.8.0-rc1

- The owner requests retaining the existing Windows RPC implementation and MSI while
  accepting post-release real Windows runtime qualification as a known prerelease risk.
  This is not a Windows functionality exclusion or a security-check waiver.
- **Windows limitation:** the RPC section and native components are present, but Windows
  sample Host/Client remains unavailable because secure native loading and production
  protected-profile integration are incomplete. Other Windows sample functionality is
  retained. The shared JVM RPC library is distinct from this sample-owned native backend.
- Standard-user protected-profile, actual JNI/provider and installed-application lifecycle
  tests are not passed. See [issue #462](https://github.com/p2pKit/P2pKit/issues/462) and the
  [owner decision and exact limitations](docs/rpc/windows-release-scope.md). Existing
  fail-closed controls remain intact; no unsafe loading/storage fallback is enabled.
- `0.8.0-rc1` is the intended prerelease, **not an already published version**. Required
  combined-source checks, Foundation approvals and canonical artifact freezing still apply.

### Audit-origin Android provisioning address snapshots — reserved for 0.8.0+

- #282: Android manual connection information and hosted-network snapshots now
  share one IO-dispatched all-interface scanner. Usable IPv4 is retained and
  portable non-link-local unicast IPv6 candidates are included, so dual-stack
  consumers can see additional addresses and IPv6-only snapshots need not be
  empty. Sender-local IPv6 zones and deprecated site-local IPv6 are excluded.
  A snapshot is not proof of peer reachability: LAN-only route admission and
  fingerprint-pinned authentication are unchanged. Physical IPv6/OEM
  qualification remains pending.
- This integrated but unreleased behavior expansion is **not approved for a 0.7 release** and
  is not part of published RC3. Honor the 0.8.0+ target or obtain an explicit
  owner release decision; no version/tag/publication authorization is implied.

### Audit-origin discovery tightening — reserved for 0.8.0+

- #229: JVM/Android decode original DNS-SD TXT bytes rather than JmDNS's
  normalized property map. Malformed UTF-8 in a consumed field rejects the
  complete record, including earlier duplicate values; empty/boolean values
  stay empty and trailing NULs reach the existing semantic rejection checks.
  Unknown fields remain ignored, and correctly encoded Unicode (including
  literal U+FFFD) remains valid. Valid peers, security profiles and the wire
  format are unchanged. JVM/Android invalid re-resolutions still withdraw their
  old route.
- #356: Apple reads the original bounded TXT bytes for both native dictionary
  and buffer records. Unknown NUL-containing keys cannot supply or overwrite
  canonical fields, and valid fields after those keys remain readable.
  Failed access, truncated framing and malformed consumed values reject the
  whole record. Absent records and valid Unicode/empty/duplicate-value behavior
  stay compatible. This decoder change does not change discovery cache lifecycle.
- #332 (Apple follow-up): a non-admissible current-browser re-resolution now
  withdraws that native service's prior cache, endpoint and relay ownership.
  Invalid TXT cannot select another peer for removal; retired callbacks cannot
  delete replacement ownership. Repeated rejection is idempotent and valid
  recovery publishes a fresh Found lifecycle. Existing dial/session ownership,
  manual endpoints and independent advertising remain unaffected.
- This integrated audit-origin change is unreleased, **not** part of published RC3 and
  **not approved for a 0.7 release**. The current snapshot version label does
  not override #229's 0.8.0+ requirement. A release must honor that target or
  obtain an explicit owner decision before changing it; no version/tag or
  publication authorization is implied here.

### Audit-origin receive-backlog accounting — reserved for 0.8.0+

- #145: receive admission no longer creates UTF-8 arrays just to measure text
  or metadata. The unchanged 64-message/8 MiB caps now use an approximate
  retention-policy charge: 512 bytes/message, two bytes/text UTF-16 code unit
  (or actual binary payload length), and 256 bytes/metadata pair plus two
  bytes/key and value code unit. Recorded ownership is released on delivery,
  failed-send rollback and terminal drain; defensive binary copies remain.
- This tightens admission, not the wire format or public ABI. A legal 4 MiB
  ASCII message alone exceeds the budget by 512 bytes and fails the receiving
  session. See [operational limits](docs/reference/limits.md). The estimate is
  not an exact platform or whole-session heap bound. This integrated but unreleased change is
  **not approved for a 0.7 release**; honor the 0.8.0+ target or obtain a new
  explicit owner decision. No version/tag/publication is authorized here.

## 0.7.0-rc3 — release candidate (2026-08-09)

This candidate preserves the RC2 public API and secure-v2 wire format while
incorporating the post-RC2 dependency, LAN recovery, sample-diagnostics, and
repository-hardening work. It is intended to be the exact artifact set used
for the remaining real-world and independent validation campaigns.
It was published from immutable tag `v0.7.0-rc3` under the verified
`io.github.apdelrahman1911` Maven Central namespace.

### LAN reliability

- Selects and owns routable JVM/Android LAN bindings deterministically,
  including Android selected-network socket routing, bounded JmDNS creation,
  serialized rebind cleanup, and metadata-free service removal.
- Hardens Apple browser-generation endpoint ownership, listener/browser path
  recovery, foreground coalescing, peer-to-peer/cellular policy symmetry, and
  terminal write-ready cleanup.
- Adds deterministic lifecycle, callback-race, removal, path-rotation,
  cancellation, and recovery regression coverage without treating simulator
  or host checks as physical-device evidence.

### Toolchain and distribution

- Updates to Kotlin 2.4.10 while retaining and inspecting the iOS 14 library
  deployment floor across every XCFramework slice.
- Updates Kotlin serialization, AndroidX/Compose, and Desktop Compose with
  locked dependency graphs, verification metadata, canonical serialization
  vectors, ABI checks, and cross-host Desktop packaging coverage.
- Keeps the verified `io.github.apdelrahman1911` namespace, signed Central
  bundle shape, provenance, SBOM, isolated-consumer, and immutable-tag gates.
- Rebuilds release signatures with daemon and build-cache reuse disabled so a
  prior disposable key or maintainer key rotation cannot contribute stale
  signatures to a Central bundle.

### Validation status

Android and Apple physical-device validation, two-machine hostile-network
testing, CLI fault injection/headful Desktop observation, independent
secure-v2 interoperability, and professional cryptographic audit remain
pending. Publishing this release candidate does not mark any of those areas
complete or claim production readiness.

## 0.7.0-rc2 — release candidate (2026-08-06)

This candidate preserves the `0.7.0-rc1` API, protocol, and implementation and
corrects only its unpublished Maven release identity. All artifacts now use
the owner-verified Central Portal namespace `io.github.apdelrahman1911`. The
`v0.7.0-rc1` tag remains immutable and was not published after Central rejected
the former unowned namespace during validation.

Published to Maven Central under `io.github.apdelrahman1911`. Android and Apple
physical-device validation, two-machine hostile-network testing, CLI
fault injection/headful Desktop observation, independent secure-v2
interoperability, and professional cryptographic audit remain explicitly
pending external evidence.

## 0.7.0-rc1 — release candidate (2026-08-04)

Remote Maven Central publication is not asserted by this source state.

### Security

- Authenticated protocol v2 is the default:
  `Noise_XX_25519_ChaChaPoly_SHA256` with persistent X25519 identities.
- Default authorization is fail-closed
  `PeerAuthorizationPolicy.RejectUnknown`.
- Added typed fingerprints, AppId-bound pairing QR text, exact per-connect
  pins, global pinned authorization, and an explicit-risk same-AppId admission
  policy.
- Authenticated messages and file-transfer control/content are protected by
  the secure record layer. Failed authentication never downgrades to plaintext.
- Secure and deprecated plaintext peers use separate discovery namespaces:
  `_p2pkit2._tcp`/protocol 2 and `_p2pkit._tcp`/protocol 1.
- Android secure identity uses Keystore-wrapped no-backup storage after
  `P2pKitAndroid.initialize`; iOS uses a device-only Keychain item. JVM hosts
  must provide a protected `JvmSecureIdentityStore`.

### Reliability and API behavior

- Retained independent advertising/discovery feature states and explicit
  transport capabilities.
- Hardened startup rollback, cancellation, reconnect, stop, file-transfer
  durability, parsing bounds, queue bounds, and session bookkeeping.
- Authenticated peers negotiate an application-message metadata envelope and
  durable SHA-256 file commit protocol.
- Public collection-valued models now expose immutable snapshots.
- Public API additions preserve the existing entry points; deprecated
  plaintext and legacy file APIs remain for an explicit migration period.

### Distribution

- Versioned as new `0.7.0-rc1` artifacts; existing `0.6.x` artifacts must not be
  overwritten.
- All four library modules produce Central-shaped POMs, sources, Dokka
  documentation, Gradle metadata, ABI baselines, dependency locks, and SBOM
  evidence.
- A credential-gated script builds a signed/checksummed Central Portal bundle
  without performing a remote upload.

See [`docs/guides/migrating-to-0.7.md`](docs/guides/migrating-to-0.7.md) before upgrading.

## 0.6.x

Legacy LAN protocol v1 line. Artifacts from this line are immutable.
