# Repository guidance

P2pKit is a Kotlin Multiplatform local-network P2P library for Android API 24+,
JVM 17/Desktop, and iOS. Authenticated protocol v2 is the fail-closed default.
The current source version is `0.9.2` (unreleased) and the latest verified
Maven Central publication is `0.9.1` under `io.github.p2pkit` (migrated from
`io.github.apdelrahman1911` after `0.8.0-rc15`; historical releases
`<= 0.8.0-rc15` remain immutable under `io.github.apdelrahman1911`). Published
artifacts are immutable.

## Repository map

- `library/p2p-core` — API, protocol, security, sessions, durable transfer.
- `library/p2p-rpc` — optional typed organization-LAN RPC.
- `library/p2p-transport-lan` — JmDNS/Bonjour and TCP implementations.
- `library/p2p-network-provisioning-*` — optional platform sidecars.
- `samples/` — Android, JVM CLI, Desktop UI, KMP, iOS, and diagnostics apps.
- `docs/` — current public/maintainer docs; `docs/archive/` is historical only.
- `scripts/` — release, security, publication, consumer, and repository gates.

Physical paths are mapped in `settings.gradle.kts`; do not change Gradle project
names or Maven artifact IDs merely to reorganize files.

## Core commands

```bash
scripts/tests/check-repository-layout.sh
scripts/tests/check-osv-lockfile-coverage.sh
scripts/tests/check-markdown-links.sh
scripts/check-release-metadata.sh
./gradlew check --console=plain
git diff --check
```

Hosted CI runs all fourteen modular components on `ubuntu-24.04` (using pinned
DarwinKit `v1.2.5` for Apple/iOS/macOS qualification, Maven publication, and
recovery, with zero `macos-*` runners) and `windows-2025`. On a local macOS
workstation, `scripts/run-release-gate.sh` remains available as the local
macOS release-gate entrypoint. Focused tasks retain their original project
names, for example `:p2p-core:jvmTest`,
`:p2p-transport-lan:iosSimulatorArm64Test`,
`:p2p-network-provisioning-android:testAndroidHostTest`, and
`:iosApp:runIosSimulator`.

## Compatibility and security constraints

- Published tags, coordinates, artifacts, API baselines, and release history
  are immutable. Never move historical tags, `v0.8.0-rc2`, or `samples-v0.8.0-rc2`.
- Do not retroactively change the published releases’ API or wire protocol.
- Keep JVM, Android, and Apple transport/protocol behavior aligned.
- Never downgrade after authenticated-v2 failure or weaken identity checks.
- Surface typed failures and preserve cancellation. Do not weaken assertions,
  extend timeouts to hide failures, or skip required gates.
- Samples' detailed diagnostics are test-only and must not expose secrets,
  payload contents, credentials, keys, or personal device identifiers.
- Use exact, bounded tests for lifecycle, concurrency, retry, cleanup, and
  durable transfer changes.

## Apple configuration

The maintained XcodeGen project is `samples/iosApp/project.yml`. Its
`NSLocalNetworkUsageDescription`, secure `_p2pkit2._tcp` Bonjour declaration,
and XCFramework provenance phase are load-bearing. The generated `.xcodeproj`
is ignored and must not become a source of truth.

## Current documents

- `docs/architecture/specification.md` — maintained API/protocol contract.
- `docs/security/model.md` — threat model and limitations.
- `docs/guides/migrating-to-0.9.md` — `0.8.x` to `0.9.0` migration and `secure-v2` wire-compatibility guide.
- `docs/testing/local.md` — automated checks.
- `docs/validation/` — physical, hostile-network, independent, and audit execution handbooks.
- `docs/releasing/checklist.md` — release process.
- `docs/releases/0.9.1.md` — latest immutable publication evidence.

Use the [canonical external-validation status table](docs/validation/README.md#current-status)
for all six campaign states; do not promote them from compilation or simulator results.

The owner-authorized July review corpus is historical and lives under
`docs/archive/remediation/2026-07/`. Do not treat archived status or test logs
as current evidence and do not edit them to describe later runs.
