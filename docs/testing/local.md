# Local testing

Use JDK 17 (with JDK 21 available if running Gradle 9 on a JDK 21 daemon) and
the checked-in Gradle wrapper. Because `--dependency-verification strict` is
required and Gradle toolchain auto-download repositories are intentionally not
configured, point Gradle at your pre-installed JDK 17 when the daemon runs on
another JDK (for example, `ORG_GRADLE_JAVA_INSTALLATIONS_PATHS=/path/to/jdk-17`
or `JAVA_HOME=/path/to/jdk-17`). macOS with the configured Xcode toolchain is
required for Apple targets and the complete release gate.

Continuing the September audit on a new Mac? Start with the [Mac handoff](mac-handoff.md).
`main` contains the consolidated work; no retired audit branch or private build products are required.

The shell checks require Bash, Git, and Ruby with its standard library (`ruby --version`).
Ruby is used by both the Markdown-link and repository-layout policy checks. Install it if absent on Linux/Windows;
run `.sh` commands in Bash (for example, Git Bash on Windows), with Ruby available on `PATH`.

JVM file-transfer regressions require real symbolic links in `java.io.tmpdir`.
Use a symlink-capable temporary filesystem. On Windows/JDK 17, use NTFS and a
test-process token with `SeCreateSymbolicLinkPrivilege` (for example, an elevated
console for an account granted the **Create symbolic links** right). Developer
Mode alone is insufficient with JDK 17. Missing prerequisites fail the required
test with the original platform cause; they must not be treated as passed or
silently skipped coverage.

Fast project checks:

```bash
scripts/tests/check-repository-layout.sh
scripts/tests/check-osv-lockfile-coverage.sh
scripts/tests/check-markdown-links.sh
scripts/check-release-metadata.sh
./gradlew check --console=plain
git diff --check
```

Keep this six-command list aligned with `CONTRIBUTING.md` and the protected `CLAUDE.md` core commands.
The link checker resolves relative file targets in tracked, non-archived Markdown; it does not validate external
URLs, anchors, or fenced code. `git diff --check` checks unstaged changes; also use `git diff --cached --check`
when reviewing staged changes. Run `./gradlew --stop` after checks, including failure, and preserve reports before cleaning
only your disposable generated outputs.

The CI/release wrapper `scripts/check-git-whitespace.sh [<base> <head>]` checks the committed range, index and worktree.
Three immutable, pre-policy archives have exact-path formatting exceptions in `.gitattributes`; its helper
`scripts/check-archive-whitespace.sh` verifies their SHA-256 in all three layers. The dependency-update range gate
enforces the same integrity check. Plain `git diff --check` honors the attributes but does **not** verify those hashes.
Do not normalize or replace these historical bytes to satisfy a check, or extend the exceptions to new archived material.
If an older checkout converted their line endings, compare with a fresh checkout without overwriting local changes.

Release-shape checks:

```bash
scripts/check-sbom.sh
scripts/check-publish-artifacts.sh
scripts/check-published-consumers.sh
./gradlew :p2p-core:checkKotlinAbi \
  :p2p-transport-lan:checkKotlinAbi \
  :p2p-rpc:checkKotlinAbi \
  :p2p-network-provisioning-android:checkKotlinAbi \
  :p2p-network-provisioning-desktop:checkKotlinAbi
./gradlew :p2p-core:checkAndroidAbi \
  :p2p-transport-lan:checkAndroidAbi \
  :p2p-rpc:checkAndroidAbi \
  :p2p-network-provisioning-android:checkAndroidAbi
./gradlew :p2p-core:dokkaGeneratePublicationHtml \
  :p2p-transport-lan:dokkaGeneratePublicationHtml \
  :p2p-rpc:dokkaGeneratePublicationHtml \
  :p2p-network-provisioning-android:dokkaGeneratePublicationHtml \
  :p2p-network-provisioning-desktop:dokkaGeneratePublicationHtml
```

The complete macOS gate is `scripts/run-release-gate.sh`. It includes module
tests, Android lint/host tests, Apple simulator tests, ABI, strict Dokka,
publication artifacts, isolated consumers, SBOM, Swift warnings-as-errors, and
release-XCFramework provenance.

## Optional RPC library and samples

`:p2p-rpc` is a published optional library; `:p2p-sample-rpc` supplies shared
application and diagnostic code, not another Maven library. Use the matching
core/LAN/RPC version from [`LATEST_PUBLISHED_VERSION`](../../gradle.properties)
and its [immutable release record](../README.md#test-and-release). Earlier
[implementation checkpoints](../rpc/implementation-status.md) remain dated
history, not current publication or qualification status.

Current checks live in modular CI. Follow the [RPC verification requirements](../rpc/qualification.md)
and [external status](../validation/README.md#current-status) for remaining
change-affected or real-device work. Productive Windows loading/profile support
is implemented; complete installed-standard-user qualification remains open in
[#462](https://github.com/p2pKit/P2pKit/issues/462). Do not equate that evidence gap
with an absent implementation, or claim hosted component tests satisfy it.
Regenerate dependency inputs only through the maintained writer, review all
fourteen tracked locks and integrity changes, and verify the frozen result.

## Kit diagnostic teardown

Kit/session/lifecycle regressions should observe soft failures as well as their primary result.
Use the common-test `withTestKit` scope and **install its supplied `RecordingLogger`** in the
existing legacy or authenticated fixture. Nest scopes for multiple kits. The scope stops each
kit and checks every WARN/ERROR after stop, including failed construction, body failure and
cancellation. It preserves the primary failure and attaches teardown/diagnostic failures as
suppressed evidence. Additional collectors, raw connections and identity stores still need
explicit, ordered cleanup; a timed-out stop is a failure, not proof that resources drained.

Do not throw from logger callbacks to fail a test: production deliberately isolates callback
exceptions. Record first, then assert outside that boundary. Do not overwrite a custom logger
whose behavior is under test; compose recording before delegation or keep an explicit reviewed
alternate assertion. Authenticated-v2 and strict-invariant fixture guards must stay enabled.
Expected warnings need an explicit `verifyDiagnostics` assertion of exact entries, levels,
causes and finite counts. A stopped retry episode can permit an ordered prefix of its
source-defined attempt budget; never derive that budget from the observed logs. Accepting
arbitrary repeats or a broad substring hides regressions. INFO/DEBUG are not failures. Keep
positive typed failure and runtime-termination assertions as well.

Core kit callers use the scope for lifecycle, session/ownership/recovery, secure integration,
transfer, permissions, identity and JVM storage tests. Existing backlog, mixed-profile and
terminal-acceptance suites retain their own post-stop nets; this does not add the new scope's
failure aggregation to those unchanged methods. Direct protocol/store/dispatcher tests still
own their component-specific diagnostics and runtime cleanup, not an artificial kit scope.

LAN, Desktop provisioning and sample suites use small module-local `KitTestDiagnostics`
adapters because core's test fixtures are not published. Install the supplied recorder on the
actual kit, register construction before calling the factory, and always call `finish` from
the existing teardown owner. It attempts every kit stop and every diagnostic check; deliberate
logger delegates record before forwarding. Preserve explicit lifecycle stop assertions and
caller-owned socket, settings, collector, store and file cleanup.

Adoption is not universal. Preserve these explicit exceptions rather than changing the
behavior under test or claiming a textual creator count as executed coverage:

- `LoggerIsolationTest` keeps its exact NoOp-identity method; the throwing-logger method
  instead composes recording before its delegate. Do not globally replace fixture defaults.
- Failed-builder/secure-construction rollback tests may return no kit; their typed cause,
  release and key-erasure assertions remain authoritative.
- KMP `PairingDemoTest` exercises public default/pinned factories without a logger seam.
  `KmpConsumerLoopbackTest` records the same underlying JVM factory through an internal seam,
  not every public-factory invocation. Do not add public test-only API or substitute builders.
- `KmpCallsiteSmokeTest` stores uninvoked factory references; `IosLanDiagnosticTest` is an
  explicitly ignored manual capture, not an automated diagnostic-net pass.

Source adoption/review is not runtime qualification. Share affected suites with the next
relevant module/platform cycle; investigate unexpected logs rather than broadening allowances.
Common-test JVM/Native results remain separate from filtered Android-host execution,
physical-device, hostile-network, independent interoperability and cryptographic validation.

## Android ABI graph verification

`scripts/check-android-abi-guard.sh` runs a strict Gradle dry-run of the four Android library modules' `check` tasks and
requires their compiler, ABI extraction and comparison tasks in the realized graph. It does not execute those
tasks or replace a real `check`/ABI comparison. Configure the SDKs below first, and stop Gradle afterward even
on failure. Full CI and `scripts/run-release-gate.sh` each invoke this unflagged command explicitly once.

`scripts/tests/check-kotlin-toolchain-policy-test.sh` now runs only the static ABI policy and its mutation fixtures;
it is not the graph probe. Static policy rejects removal, `--static-only` downgrade, comments, duplication or
ignored failure at either full-mode call site. Keep the explicit commands when reorganizing either gate.
Run `scripts/tests/check-android-abi-guard-policy-test.sh` for these no-Gradle fixture checks.

## Android SDK setup

The compile SDKs are separate inputs in [the version catalog](../../gradle/libs.versions.toml).
Install **both** for `./gradlew check` or Android sample builds; installing only the library platform is insufficient.

| Consumer | Catalog key | Compile platform | SDK Manager package |
| --- | --- | --- | --- |
| Libraries and shared KMP sample | `android-compileSdk` | Android SDK Platform 36 | `platforms;android-36` |
| Android app sample | `android-sample-compileSdk` | Android SDK Platform 37 | `platforms;android-37.0` |

The runtime minimum remains **Android API 24+** (`android-minSdk`); a compile SDK is not a device minimum.
The [agent guide](../../AGENTS.md) and contributor entry points link here rather than duplicating these prerequisites.
Use this table for sample and repository-wide checks. The device/emulator validation matrix is separate from these
build requirements; installing a platform does not verify that Android runtime.

Install Android SDK Command-line Tools (latest) through Android Studio's SDK Manager or the Android command-line
tools distribution. Set `ANDROID_HOME` to that SDK directory, then review/accept the licenses and install the platforms:

```bash
export ANDROID_HOME="/absolute/path/to/Android/sdk"
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$ANDROID_HOME" --licenses
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$ANDROID_HOME" \
    "platforms;android-36" "platforms;android-37.0" "platform-tools" "ndk;29.0.14206865"
```

In Windows PowerShell, set `$env:ANDROID_HOME` and invoke `sdkmanager.bat` with `&`; do not paste Bash continuations.

Android LAN application/AAR builds also require NDK `29.0.14206865` in this SDK:
the installation command above includes it. Shared CI setup also installs it for
Android, compatibility, consumers, dependency generation and Maven publication/recovery.
The pinned native socket producer keeps the
API 24 minimum and packages all four Android ABIs; see the
[socket helper and device controls](../../library/p2p-transport-lan/src/nativeInterop/androidSockets/README.md).
AGP selects the Build Tools version and can install it with accepted licenses and network access. Preinstall those
tools before an offline build. The sample's package ID is `platforms;android-37.0`, not `platforms;android-37`;
no manual directory rename or symlink is required. Keep `sdk.dir` in untracked `local.properties`, if present, pointed
at the same SDK; it takes precedence over `ANDROID_HOME`. Remove conflicting deprecated `ANDROID_SDK_ROOT` settings.
Do not commit machine-specific SDK paths or copy another device's credentials/caches.

Verify with `./gradlew :p2p-sample-android:assembleDebug --console=plain`; run `./gradlew --stop` afterward,
including on failure. `scripts/tests/check-repository-layout.sh` also checks the setup table, installation command,
and contributor/validation links against the catalog and CI installer. This documentation-consistency check does
not replace the independent dependency/toolchain approval tripwires.

## JVM host coverage

Run the library suites without requesting Apple/Android tasks:

```bash
./gradlew :p2p-core:jvmTest :p2p-transport-lan:jvmTest \
  :p2p-rpc:jvmTest :p2p-sample-rpc:jvmTest \
  :p2p-network-provisioning-desktop:test --continue --no-build-cache \
  --dependency-verification strict --max-workers=2 --no-parallel --console=plain
./gradlew --stop
```

On Windows PowerShell, use `.\gradlew.bat` and one command line instead of
Bash continuations. The symlink prerequisites above still apply; do not skip
tests when a runner lacks them. Stop Gradle after failures as well as success.

The Windows CI worker uses the Java 17 and Java 21 installations selected by
`actions/setup-java`. After restoring the optional dependency cache,
`scripts/setup-ci-component.sh` writes `org.gradle.java.installations.fromEnv`
with `JAVA_HOME_17_X64,JAVA_HOME_21_X64` into that job's Gradle home and disables
automatic JDK detection/download there. This prevents a cached or separately
auto-provisioned JDK from replacing the selected tools. Missing installations
fail setup; existing user configuration is not overwritten. Other hosts and
local Gradle configuration are unchanged. Strict dependency verification,
fail-on-deprecation, and the Windows packaging supplier-archive comparison
remain required; no toolchain repository or unverified download is added.

The maintained [`CI`](../../.github/workflows/ci.yml) all-component route runs
JVM library/sample tests on Linux and Windows and the shared macOS gate, alongside
separate native and packaging components. See the
[CI scope policy](../../CONTRIBUTING.md#ci-scope-policy): all fourteen components
are required even for documentation changes. Manual component selections and
diagnostics are intentionally narrower and cannot independently pass the final
`complete-gate`. Same-source valid results can be reused through the maintained
aggregation, not by reusing a different commit's XML or inferring a pass from a
merge with an identical tree.

Each component retains its actual reports/logs inside encrypted
`ci-evidence-*` artifacts for fourteen days, with source, environment, run/attempt
and hashes in the manifest. Setup/compilation failure can leave no test reports
and remains a failure. Inspect actual tasks, counts and skips: a configured
workflow or another host's pass is not execution evidence. The current task,
report and aggregation contracts are in `scripts/ci_component.py`,
`scripts/ci_evidence.py` and their focused tests.

## Platform execution evidence

On macOS with JDK 17, Xcode, and the configured Android SDKs, use:

```bash
python3 scripts/run-platform-tests.py full
# Native Intel Mac only; not an arm64/Rosetta substitute:
python3 scripts/run-platform-tests.py ios-x64
```

The full profile runs `./gradlew check --console=plain` with strict dependency
verification, task reruns, build/configuration caches disabled, two workers,
and no parallel tasks. Shared dependency caches remain available.
Both simulator architectures share the network-test serialization service.
The Intel and ARM profiles each request four native test tasks: core, LAN, RPC
and the RPC sample. Modular CI executes these on their matching native hosts.
Its required `macos-shared` profile runs original `check` on the macOS 15 Intel/Xcode 26.3 replacement candidate,
excluding only those eight tasks with explicit `-x` arguments because both
native lanes are separately mandatory. All 16 shared tests and non-test `check`
dependencies remain required. The standalone `full` profile is unchanged;
`ios-x64-tests.yml` also provides a secret-free weekly/manual Intel job. See the
[release foundation](../releasing/release-foundation.md) for replacement qualification requirements
and the preserved macOS 26 JVM multicast failure.
Keep failures blocking; a configured workflow is not hosted execution evidence.

The caller-managed Intel `intel-bootstatus` command has a 600-second work ceiling
for cold simulator startup, increased from 300 seconds after a hosted cold start
reported completion just before that deadline but did not exit within it. This
operational headroom is not permission to accept a readiness message instead of
actual exit 0, closed output, and fresh Booted readback. Other caller-managed
commands and the shared FULL simulator route retain a 120-second per-command
work ceiling. The existing Darwin retirement allowances are 120 seconds for
TERM and 120 seconds for KILL (other backends retain 15 and 5 seconds); these
bound cleanup, not successful work. The separate
[private exec-gate startup allowance](darwin-process-ownership.md#internal-startup-allowance)
does not extend these command or cleanup budgets.
Actual Booted readiness and owned Shutdown retirement remain required. This
command budget changes no test timeout or assertion; one measured cold start is
neither a reliability guarantee nor Native test qualification.

Reports live in `build/reports/platform-tests/<invocation-token>/`:
`invocation.json` binds the command to the commit/tree and complete tracked diff;
`execution.json` records Gradle task outcomes and actual passed/failed/skipped
test events; `summary.json` includes the final verdict, source recheck and
per-target limitations. Review and stage new source files before invoking the
gate: untracked nonignored inputs or source changes during execution fail it.
CI, release verification and dry-run uploads retain this directory. Each required
task must freshly execute nonzero successful cases; old XML, cache hits,
no-source results and dry-runs cannot satisfy the gate. Skipped case counts
remain visible, including the intentionally ignored Apple LAN diagnostic.

Review changes to `gradle/platform-test-policy.json` together with target/task
changes; never remove an entry to silence a missing suite. The script regressions
exercise model/outcome mutations and fake-wrapper failure/cancellation paths,
not Kotlin execution. The driver stops Gradle in `finally` and uses bounded
TERM/KILL escalation to drain its owned process groups, even if a wrapper exits
before its workers. Separately detached helpers are outside that group guarantee;
callers must track and stop their own survivors. Preserve evidence and any outputs
needed by dependent consumer validation before deleting disposable build directories.

The report distinguishes the other-host simulator slice, device-only
`iosArm64`, compilation-only metadata, and separately run Swift tests. Android
host/shadow tests do not run ART. The sample's dependency-free
`LanPermissionRuntimeInstrumentation` is one targeted API37 case, invoked by
`scripts/run-android-art-smoke.py` with an owned JVM CLI and raw-socket control.
It checks an outstanding real permission request across Activity recreation,
completed-result UI, retained VM/process/default-manager grant observation, and
actual authenticated traffic. Android retains default `RejectUnknown` plus an exact
manual/per-connect fingerprint pin; the maintained CLI uses its disclosed
sample-only `AcceptAnyAuthenticatedSameApp` policy, not symmetric pinning.
It requires actual pregrant socket denial; a gateway exemption is not a pass.
Assembly/source review is not execution, and this is not a general device suite. Core's
intentional `*AndroidHostTest` filter still excludes its common suite because
host stubs are not an Android runtime. JVM/native common-test passes do not
substitute for unexecuted Android runtime/catalog cases. See
[validation status](validation-status.md#kotlin-target-execution-and-structural-gaps).

The historical optional `audit-android-art.yml` workflow runs only after a reviewed change to
that workflow on `audit/complete-2026-09-04` with `[audit-art]` in the pushed head
commit message. Hold the shared audit execution lease before requesting it.
A skipped job is not runtime evidence and does not replace any required gate.
This audit-branch trigger is dormant after main consolidation; do not recreate the branch
or fabricate an Actions event to run it. A future hosted relocation requires separate review.

## iOS launcher cleanup and recovery

`./gradlew :iosApp:runIosSimulator` and `:iosApp:runIosUiTests` require Python 3
alongside Xcode/XcodeGen. They share a process-owned launcher lock. Successful
runs remove their automatic `ios-run.*`/`ios-ui-run.*` directories; failures,
`KEEP_IOS_RUN_ARTIFACTS=1`, and caller-owned `IOS_RUN_DIR` directories retain evidence.
SIGINT/SIGTERM preserve failure status and release ownership after foreground work
ends. A signal sent only to Bash is deferred while its foreground command runs;
it does not release a lock underneath an active build.

Dead launcher locks are reclaimed only after both the recorded launcher and its
mutating foreground worker have exited. Unknown, malformed, or live owners fail
closed: stop the relevant launchers/build workers, inspect the records, then remove
only `samples/iosApp/build/.ios-launch.lock/{pid,worker}` and the empty lock directory.
The empty `.ios-launch.lock.guard` file is intentional: Python's standard-library
kernel lock serializes metadata recovery without the nonstandard `flock` command.
Never unlink that guard or remove the build directory while a launcher is running.

`scripts/tests/run-ios-app-test.sh` drives both real shell entry points with fake
macOS tool boundaries, including repeat runs, failure/signal cleanup, stale/live
owners, simultaneous recovery, and external output directories. These lifecycle
tests do not constitute a simulator build, UI execution, or device validation.

On macOS, `./gradlew :iosApp:checkIosProjectGeneration` uses real XcodeGen and
`xcodebuild -list` in a disposable source fixture. It verifies the application,
UI-test, and release callers' generated schemes, product names, and load-bearing
configuration without building or booting a simulator. CI and the release gate
run this separately from the fake-tool lifecycle tests.

## Stream-delivery regression matrix

`FakeConnectionPair()` preserves exact write boundaries by default. Opt in to
`WireDelivery.Fragmented(seed = 138)` or `WireDelivery.Coalesced()` for stream
coverage; `forEachWireDelivery` runs all three and prints the selected mode
and seed. Coalescing drains only queued writes, never waits for a full batch,
and caps reads at 8 KiB. Write logs and byte order are unchanged.

Fixture contract tests pin byte conservation, deterministic fragments, queued
coalescing, bounds, EOF, and error propagation. Selected Noise transport,
envelope, session, file-transfer, and authenticated kit integration cases run
the same assertions under every mode. Run them with
`./gradlew :p2p-core:jvmTest :p2p-core:iosSimulatorArm64Test --console=plain`.
These are in-process tests, not kernel short-write/backpressure, independent
interoperability, real filesystem durability, or physical-network evidence.

## Frozen wire compatibility checks

The [secure-v2 golden suite](wire-goldens.md) consumes committed synthetic hex independently of the live encoder,
then checks the production encoder against the same bytes. It covers the composed handshake/HELLO/message prefix,
four envelope variants and both kit-level v1/v2 rejection directions. Common suites run on JVM/Native; selected
Android-source wrappers run on the host JVM. See that guide for focused commands, exact provenance and the policy
against automatically refreshing fixtures. These are regression checks, not independent or device interoperability.

## Authenticated kit fixtures

Use `commonTest/.../testfixtures/createSecureTestKit` for new secure session
tests. It uses the production builder, real platform cryptography, synthetic
in-memory identity storage, explicit peer authorization, and strict session
invariants. The older `createTestKit` intentionally defaults to plaintext v1;
it is not representative of the shipped security default. Copy fake raw writes
with `CopyingRawConnection` so production buffer wiping cannot mutate queued
fixture bytes. Own kits with the diagnostic scope (or an existing equivalent teardown),
and clear stores owned by the test after terminal stop.

`SecureSessionLifecycleTest` gates all four authenticated simultaneous-open
setups before registration, verifies the surviving wire and actual losing
cipher-array wipes, and covers cancellation, outgoing-only reconnect, fresh
epochs, disabled reconnect, and terminal shutdown under all three wire modes.
`KitStrictInvariantsTest` proves the secure fixture's store invariant net.
Run these alongside `SecureSessionIntegrationTest` with the core JVM/native
command above. Provider-internal key erasure, OS identity persistence, physical
network behavior and independent cryptographic assurance are not established
by these synthetic tests.

## Failure assertion precision

Prefer `assertFailsWith`/`assertIs` plus the error's classification fields and
original cause over diagnostic wording. For `P2pError.FileTransferFailed`, pin
`kind`, `phase`, `retryability`, and `transferId`; when a fixture supplied a
cause, compare its identity. Do not duplicate that contract with a substring
of the same cause message.

Do not remove strings mechanically: parser field/packet-family discriminators,
non-disclosure assertions, explicit timeout/cleanup reason contracts, and
intentional logger diagnostics remain meaningful when no typed alternative
exists. A broad `ProtocolError` or `IllegalArgumentException` alone may not
identify the failed check. Do not change public error ABI just to simplify tests.

## Android diagnostic compatibility

The shared sample diagnostics use the pinned Kotlin clock's API-24/25 fallback,
not unguarded `java.time`. UTC evidence naming uses Kotlin's ISO parser while
preserving leap-second/end-of-day normalization and the invalid-input epoch fallback.
NIO file APIs are isolated behind an availability check. Android 24/25 replaces
same-directory evidence through checked POSIX-backed `File.renameTo`, without
deleting the original first; JVM/API-26+ retains the existing NIO provider policy.
No extra desugaring dependency or higher minimum SDK is required. Diagnostic ZIPs
do not promise power-loss durability or atomic publication on every NIO provider.

```bash
./gradlew :p2p-sample-diagnostics:test :p2p-sample-android:lintDebug \
  :p2p-sample-android:assembleDebug --console=plain
```

Missing-class tests exercise actual recorder/export code, failures and repeated replacement;
classloader-local SDK stubs also execute the pinned Kotlin clock's 24/25 branches.
These are host models, not ART. POSIX rename replacement is exercised on supporting
hosts; other hosts assert failure preserves existing bytes rather than skipping.
Inspect packaged call sites and the API guard when changing this boundary. On a
real API24/25 runtime, enable test diagnostics, record a session, export twice and
verify both ZIP checksums and the second export's new events. Repeat on API26+.
Keep that runtime/device validation pending until actually executed.

## Android diagnostic composition tests

```bash
./gradlew :p2p-sample-android:testDebugUnitTest \
  --tests 'dev.p2pkit.sample.android.DiagnosticCompositionTest' --console=plain
```

This suite runs the screen's production snapshot bridge in a real Compose
`Composition`/`Recomposer`, with explicit virtual frames and one collector. It
covers event-only and session-only invalidation, summary refresh, filters,
pause/resume, successful harness clearing without another event, source replacement,
disposal/re-entry and a 20,000-event burst against a bounded recorder. Separate
clear tests preserve failure/retry behavior; source assertions connect the bridge
to the actual screen. Do not substitute an unread delegated local for the revision
key or cache history without invalidating successful clears.

Robolectric supplies API35 tracing/snapshot services in the Android unit-test JVM.
These tests use the configured Gradle daemon JVM; Java17 source/target compatibility
does not select the test fork's runtime. Add `--info` to inspect the actual test-executor
command. The framework is locked/checksummed, an explicit test input, and resolved offline at test runtime;
the test fork is bounded to 1 GiB with a two-minute task deadline. This is host
Compose/snapshot evidence, **not rendered Android UI, ART, physical-device behavior
or frame timing**. On a device, leave the viewer untouched while traffic arrives,
then verify pause, filter changes, resume, clearing and reopening separately.

## Android framework-adapter tests

Run `./gradlew :p2p-network-provisioning-android:verifyAndroidAdapterTests --console=plain`
for the provisioning adapter tier, also required by the module's `check` task.
The tests instantiate the production `WifiManagerWrapperImpl`, handles, and
ownership helpers; Robolectric framework shadows deliver controlled callbacks
and record native calls. Hotspot credentials and lifecycle run on APIs 26/29
and 30/35; Wi-Fi joining, cancellation, binding ownership, and cleanup run on
APIs 29/30/35. The gate rejects missing, empty, failed, or skipped suites and
missing SDK execution markers. The host-test task has a two-minute deadline
enforced by Gradle outside the test JVM; an uninterruptible monitor deadlock
fails the task and terminates the fork, including stuck coroutine/fixture teardown.

Framework JARs are pinned in the version catalog, resolved through Gradle's
locks/checksums, and registered as test inputs. Robolectric's runtime resolver
is offline; it cannot fetch unverified SDKs. API 35 is the newest selected host
SDK compatible with the JDK 17 test toolchain (API 36 requires Java 21).
These are host/shadow tests, not ART, Binder, radio, OEM, permission-revocation,
or physical-device evidence. The broader runtime/target matrix remains tracked
in [#157](https://github.com/p2pKit/P2pKit/issues/157); permission-error mapping
is a separate correction in [#195](https://github.com/p2pKit/P2pKit/issues/195).

## Dependency updates

### Independent pin expectations versus fixture inputs

Positive version/checksum literals in policy gates are deliberate **tripwires**, not stale copies. A source-only
bump must fail until the maintainer independently reviews the new artifacts and updates the matching expectation.
Never calculate an expected value from the file being checked; that would turn the approval check into a tautology.
Counterparts are named by stable keys/sections, not line numbers that drift during updates:

| Independent gate | Counterpart to review and update together |
| --- | --- |
| `scripts/tests/check-kotlin-toolchain-policy-test.sh` | `gradle/libs.versions.toml`: `kotlin`, `binary-compatibility-validator` |
| `scripts/check-host-toolchain-verification.py` | Catalog `kotlin`/`agp`, reviewed AGP/AAPT2 version pair, and all current Native/AAPT2 host classifiers in `gradle/verification-metadata.xml` |
| `scripts/check-gradle-wrapper.sh` | `gradle/wrapper/gradle-wrapper.properties`: URL/distribution checksum; reviewed wrapper JAR and both launchers |
| `scripts/tests/release-workflow-test.sh` | `scripts/install-xcodegen.sh`: version/archive checksum; `build.gradle.kts`: Netty and both jsoup floors; Android sample's Netty lock |

`scripts/tests/release-workflow-test.sh` checks every active `io.netty` lock entry, not a list of historical bad versions.
It compares numeric `major.minor.patch.Final` values with an independently supplied floor; unknown qualifiers fail
closed for review. The separate positive HTTP pin still requires the reviewed version in the lock.

Consumer generation and fake XcodeGen binaries instead use versions as **inputs**. The consumer guard recognizes the
maintained expanding root-build heredoc and requires Kotlin/AGP input variables, rejecting numeric plugin pins elsewhere
too. Review the guard when changing that generator's shape. XcodeGen's normal fixture input follows the sourced installer;
a second synthetic version exercises the same assertions without today's pin. Its independent release tripwires remain
in the release-workflow test. Run `ruby scripts/tests/check-version-input-policy-test.rb`
for deterministic future-version/negative controls (also called by the toolchain policy); it performs no Gradle build.
These are static source/lock and synthetic installer checks, not dependency resolution or publisher authentication.

The isolated consumer's build tools use `scripts/consumer-buildscript.gradle.kts`
before its plugin requests. Exact constraints come from a data copy of the reviewed
root `buildscript-gradle.lockfile`; unused root plugins are not pulled into this
smaller graph. Unknown modules and changed selections fail during classpath
resolution, before plugin application. Only the buildscript classpath is affected,
not the published library dependencies being tested. Audit mode also binds the
copied lock and generated root recipe before/after compilation. Root lock/floor
and checksum review still applies; a checksum for an older tool is not permission
to bypass this version binding. Changes to this policy require an actual strict
consumer configuration check, not only the shell fixture's synthetic success.

### Reviewed update workflow

Dependency and wrapper updates remain fail closed. A version-catalog change
must carry reviewed SHA-256 verification metadata; a wrapper change must carry
the complete wrapper plus its pinned distribution and file checksums.
[Automatic Dependabot PR generation is paused](../releasing/dependency-maintenance-context.md#manual-updates-while-dependabot-automation-is-paused);
maintainers prepare deliberate updates instead. AGP and the Gradle wrapper remain
one compatibility unit, and their Dependabot group is retained for reviewed
resumption. `ruby scripts/tests/check-dependabot-policy-test.rb` checks the parsed
version-PR pause, disabled rebasing and retained group; the existing dependency
policy test runs it too. It does not query GitHub or establish repository security
settings or queue state.

From a dedicated update branch, generate candidates and independently verify
every newly admitted artifact against its repository bytes and publisher
provenance before committing. This maintainer workflow requires `curl`, `gpg`, `gpgconf`,
an authenticated GitHub CLI (`gh`), and Python 3:

```bash
scripts/prepare-dependency-update.sh origin/main
```

The complete writer retains the genuine Dokka compatibility configurations
`dokkaJavadocPlugin` and `dokkaHtmlRuntime`. After every required check, current
Dokka HTML and SBOM task succeeds, each Dokka subproject's
`resolveDokkaMigrationLocks` task resolves its own configurations under Gradle's
project execution lock. Disabled compatibility tasks are only realized, not
executed. Invalid configuration roles and selection of an owner task without
`resolveAndLockAll` fail before execution. No graph is cleared, unlocked or
replaced with synthetic empty entries; no lockfile is hand-edited. Review all
fourteen tracked locks and newly generated integrity metadata.

The artifact-review workspace follows `${TMPDIR:-/tmp}`; an unusable selected directory fails rather than silently
moving downloads to another volume. Its small GPG home is separately created under `${P2PKIT_GPG_TMPDIR:-/tmp}`.
Both parent directories must already exist. Choose a short GPG root: its physical path, random directory name and
longest standard agent socket must be at most 102 bytes: libassuan's strict guard reserves two bytes in macOS/BSD's
104-byte Unix-socket field. Long or space-containing artifact paths remain usable without regressing macOS GPG. For example:

```bash
TMPDIR=/large-volume/tmp P2PKIT_GPG_TMPDIR=/short/tmp scripts/prepare-dependency-update.sh origin/main
```

Normal completion, errors and handled HUP/INT/TERM signals remove the workspace and stop workers belonging to the
review keyring before removing it. If worker shutdown fails, the invocation fails and reports the retained keyring
path for an explicit `gpgconf --homedir <path> --kill all` retry; remove that directory after shutdown succeeds.
SIGKILL/power loss cannot run shell cleanup. These paths contain public artifacts/keys, not a personal secret keyring.

The reviewer also compares an authoritative repository SHA-256 sidecar when
one is published. Maven Central does not publish such a sidecar consistently,
so the normal path requires both an exact match between downloaded bytes and
the committed SHA-256 and a valid detached signature whose issuer identity
matches the independently retrieved public key. If a v4 signature supplies
only its 64-bit issuer key ID, the reviewer requires one exact matching
primary key or subkey and reports the full fingerprint established by
cryptographic verification. A narrowly pinned entry in
`gradle/plugin-provenance-policy.txt` may instead authorize a canonical Gradle
plugin JAR whose GitHub SLSA attestation matches the exact repository, release
tag, workflow, and source commit. Unsigned plugin marker and module metadata is
parsed fail closed and must bind to that trusted JAR and the locked dependency
graph. The script uses an isolated temporary keyring and never adds broad
artifact/key trust to Gradle metadata.

The plugin validator rejects empty input and reads at most one byte beyond
each limit before parsing: marker POMs 64 KiB, module metadata 1 MiB, and
attestation results 8 MiB. The dependency-policy tests cover exact limits,
oversized/growing files, bounded reads, and stream cleanup on failure.

Dependency submission explicitly passes `--dependency-verification strict`:
the pinned Gradle action otherwise disables verification for its entire build.
The injected graph plugin's JAR, module metadata, and POM are checksum-listed
after detached-signature review. When updating that action, review its injected
tooling as well; never disable verification to accommodate new artifacts.
`scripts/tests/release-workflow-test.sh` enforces the strict argument policy.
Local graph generation is not evidence of successful GitHub API submission.

When a direct artifact lookup finds no file, the reviewer can use that
component's checksum-listed, detached-signed `.module` as a locator. It accepts
only an unambiguous local file or sibling-version file within the same
repository, group, and module; metadata is limited to 1 MiB. Both the locator
and the relocated artifact must independently pass checksum and signature
verification. Remote artifact URLs, ambiguous paths, and unsigned locators
are not supported.

KMP's logical JAR/KLIB filenames additionally require their exact metadata
SHA-256 and a local, same-extension filename in the original publication
directory. A child metadata file referring to a KMP root is not sufficient:
the reviewer separately authenticates that checksum-listed root from the
same repository, group and version, then verifies its reciprocal child
publication and matching variant attributes. Root chains, external URLs,
cross-module artifact paths and aliasing into another version fail closed.
Common metadata can use its own authenticated root. This narrowly bounded
publication relationship does not expand the unsigned-plugin exception above;
the actual aliased artifact still requires its own detached signature.

Before pushing, inspect the complete lock and metadata diff and run:

```bash
scripts/check-dependency-update.sh <base-commit> <head-commit>
scripts/run-release-gate.sh
```

The current modular CI dependencies component checks dependency-verification
integrity, lockfile coverage and writer policy, and strict dependency floors.
Those current-state checks do not inspect the complete base-to-head update range
and are not equivalent to `check-dependency-update.sh`: maintainers must run that
range-aware command above before pushing. Candidate generation is deliberately
not automatic: newly downloaded checksums are not trusted until the maintainer
review succeeds.

### Hosted candidate generation without changing the controller

[`Prepare dependency update candidate`](../../.github/workflows/dependency-update-candidate.yml)
is a separately dispatchable maintainer operation, not a release/cache-bootstrap
prerequisite. It accepts five exact lowercase commit/tree inputs:
`controller_sha`, `controller_tree`, `candidate_sha`, `candidate_tree` and
`dependency_base_sha`. The controller must match the actual workflow SHA; the
maintained `scripts/dependency_update.py` verifies both checkouts and base/candidate
relationships. Review source/floor changes before generation. Do not substitute
an old audit lock writer or choose `latest` output.

The hosted job uses **macOS 15 Intel**, the maintained setup and JDK21/JDK17
routing, full-history separate controller/candidate checkouts, and a
**10,800-second command budget** inside a 210-minute job. It runs the complete
`prepare-dependency-update.sh` writer. Only the admitted tracked lockfiles and
`gradle/verification-metadata.xml` may change; source injection, unknown output,
missing provenance or failed cleanup remains an error. There is no automatic
whole-generator retry.

The current `ci_evidence.py` wrapper checks the configured public recipient and
records source/run/attempt and hashes. On generation failure as well as success,
the workflow attempts to retain protected original reports in encrypted
`dependency-evidence-<run>-<attempt>` artifacts for fourteen days. Upload failure
or absent originals must be reported honestly. Only successful generation emits
the separate `dependency-candidate-<run>-<attempt>` patch and safe JSON. Failed
evidence is not a successful candidate. Private keys and publication credentials
are never inputs to dependency resolution.

Before adoption, independently inspect the **complete** generated diff, all
fourteen locks and verification records, and attribute each new signer to its
actual publisher using trusted public material. A downloaded key matching a
signature or a newly written checksum alone is not publisher authentication.
Use exact artifact IDs/digests and the patch hash; review necessary private
originals through the protected evidence procedure. Then integrate the reviewed
source/floor/lock/checksum set through a normal PR and run range-aware dependency
checks and required CI. Generation does not itself authorize a merge or release.

The former C1/H1/C2/H2 registrations, expiring bootstrap exceptions, custom cache
provider and before-upload custody chain are **retired**. They are neither
current generation requirements nor tests that subsequently passed. Their dated
failure records remain historical; do not revive them to perform an update.

Toolchain updates must curate foreign-host artifacts as well as the updating machine's resolved graph.
The pre-build Kotlin policy requires all four Kotlin/Native host archives (Linux x64, macOS arm64/x64,
Windows x64) and all three AAPT2 classifiers (Linux, macOS `osx`, Windows), with independently pinned
Kotlin and AGP/AAPT2 versions. Run `python3 scripts/check-host-toolchain-verification.py` and
`python3 scripts/tests/check-host-toolchain-verification-test.py` after curation. The checker enforces
complete, unambiguous exact SHA-256 records; it does not authenticate an arbitrary well-formed hash.
Every newly added archive still needs the byte/signature review above, and host execution remains a
separate gate. Preserve reviewed historical artifacts and strict verification; do not disable Native
tasks or checksum verification to work around an incomplete current-host refresh.

Kotlin 2.4.20's built-in ABI validator also covers the four AGP KMP Android
targets, using `api/android/` alongside the existing JVM/KLIB baselines.
The separate `checkAndroidAbi` tasks retain the BCV metadata-aware view in
`api/android-bcv/`, including published compiler-generated symbols omitted by
the built-in format. Both comparisons remain mandatory. Android declarations
such as `P2pKitAndroid`, the URI file-transfer helper, and LAN/provisioning
entry points cannot change silently. An intentional Android API change needs
manual review of both generated views; the affected module's `updateAndroidAbi`
task writes only the BCV baseline, never the built-in Android baseline.

The supplemental `checkJvmPublicConstants` and `checkAndroidPublicConstants`
tasks inspect compiled fields on baselined public owners, closing Kotlin-metadata
blind spots without freezing all Kotlin-internal bytecode. They run under each
applicable ABI check and module `check`; a full JDK with `javap` is required.
`./gradlew checkPublicConstantAbiPolicy` (or
`bash scripts/tests/check-public-constant-abi.sh`) exercises real compiled
positive/negative fixtures. See the [constant ABI policy](../compatibility.md#jvm-family-constant-abi-checks)
before changing any retained legacy symbol. Constant values and cross-platform
wire behavior still need their own tests; these are signature checks.

To revalidate the latest published artifacts rather than the source snapshot:

```bash
P2PKIT_CONSUMER_REPOSITORY_URL=https://repo.maven.apache.org/maven2 \
  scripts/check-published-consumers.sh --latest-published
```

Automated success is not physical-device or hostile-network evidence. See
[validation status](validation-status.md).
