# Exact-source library and development application releases

## Status and trust boundary

The owner approved replacement of the custom bootstrap architecture on
2026-10-15. The modular replacement completed genuine hosted qualification and
protected publication for [`0.8.0-rc2`](../releases/0.8.0-rc2.md) on 2026-10-17.
A passing source/model test alone is still not a platform build.

Dependency Cache Bootstrap, C1/H1/C2/H2, recipient activation windows, recursive
custody proofs and global runner reservations are **retired release prerequisites**.
Their old implementation and historical failures remain in Git history. They are
not reported as passing. Routine CI uses GitHub's source/run/job/artifact identity;
there are no owner VPS commands or special approval windows for routine tests.
Final protected main merge, tag, signing and publication approvals remain required.

The current source version and latest verified library publication is
**`0.9.2`** under `io.github.p2pkit`, source
`be43395471a7b9983379c11658070949e7ff1f4e`, tree
`f4696d777d63a16fab21d7672d1217c34b9857ba` (hosted CI, publication, and
recovery run on `ubuntu-24.04` with pinned DarwinKit `v1.2.5` and
`windows-2025`, with zero `macos-*` runners). Its
[release record](../releases/0.9.2.md) binds all fourteen required main
components ([52381798984/2](https://github.com/p2pKit/P2pKit/actions/runs/52381798984/attempts/2)),
dry run ([52391376146/1](https://github.com/p2pKit/P2pKit/actions/runs/52391376146)),
protected Maven ([52391602227/1](https://github.com/p2pKit/P2pKit/actions/runs/52391602227),
remote byte comparison and complete isolated live consumer builds), and
separately approved sample delivery
([52396039246/1](https://github.com/p2pKit/P2pKit/actions/runs/52396039246),
`samples-v0.9.2`, `403,806,162` anonymously verified bytes across all seven
original assets). Installed phone tests remain separate.

Historical **`0.9.1`** ([release record](../releases/0.9.1.md), source
`1b3d9918815c8b7904ce909faf7b14802b70af12`, Main qualification
[52236950730/1](https://github.com/p2pKit/P2pKit/actions/runs/52236950730),
protected Maven [52242075258/1](https://github.com/p2pKit/P2pKit/actions/runs/52242075258),
sample delivery [52246750392/1](https://github.com/p2pKit/P2pKit/actions/runs/52246750392)),
**`0.9.0`** ([release record](../releases/0.9.0.md), source
`896a82e847344da01fb6d5e11ef16d5d0a1f95ff`, Main qualification
[51979557186/2](https://github.com/p2pKit/P2pKit/actions/runs/51979557186/attempts/2),
protected Maven [51985974098/1](https://github.com/p2pKit/P2pKit/actions/runs/51985974098),
sample delivery [51989346150/1](https://github.com/p2pKit/P2pKit/actions/runs/51989346150))
and **`0.8.0-rc16`** ([release record](../releases/0.8.0-rc16.md),
source `6c2f5ffa1a5e5e4b4d9d7fd310419564df4af910`, Main qualification
[50053202559/1](https://github.com/p2pKit/P2pKit/actions/runs/50053202559),
protected Maven [50059030158/1](https://github.com/p2pKit/P2pKit/actions/runs/50059030158),
live consumers [50072970135/1](https://github.com/p2pKit/P2pKit/actions/runs/50072970135))
remains immutable under `io.github.p2pkit`.

Historical **`0.8.0-rc15`** ([release record](../releases/0.8.0-rc15.md),
source `830107806988c6b2602176935ce284ee9e662422`, publisher `49371226792/2`,
live consumers `49506176006`) and **`0.8.0-rc13`**
([release record](../releases/0.8.0-rc13.md), source
`a8f846a55f12212fb54d1365ecb445a3665e4f6f`, tree
`ad1152349bbb40300a08f96ad129ddb1fb755b8c`, protected Maven
[44450733359/1](https://github.com/p2pKit/P2pKit/actions/runs/44450733359))
remain immutable under `io.github.apdelrahman1911`.

Historical **`0.8.0-rc10`**, source
`c22762af6c9a62728528d49ccca1fa4b28089712`, tree
`4f5f6d27b9aa0c0729bd5be30e033e361edc0d12`. Its
[release record](../releases/0.8.0-rc10.md) binds all fourteen successful original
main components, four application packages, dry run and protected Maven
[41391027354/1](https://github.com/p2pKit/P2pKit/actions/runs/41391027354).
The original publisher passed 242-file remote comparison and complete isolated
consumer builds. Independent inspection verified 121 signatures across 21
coordinates; its publication-build SBOM contains 88 components.
Separately approved [sample delivery](https://github.com/p2pKit/P2pKit/actions/runs/41394743465)
published the frozen applications at the same source. Independent complete
anonymous downloads verified all seven original hashes, without rebuilding.
That release's bookkeeping set `LATEST_PUBLISHED_VERSION=0.8.0-rc10` and
retained the rc10 source version without selecting a next snapshot.
The installed phone campaign remained separate.

The immutable [rc9 attempt](../releases/0.8.0-rc9.md) failed before signing/upload
because its release PR lacked the required pre-merge owner approval comment.
Rc10's exact comment was posted under explicit human authorization after checks
passed and before merge, then independently admitted by the maintained validator.
The old tag and failure remain unchanged.

The historical [rc8 record](../releases/0.8.0-rc8.md) binds source
`6c85fdc2977386e572830c243f9aa8bb17d84ec3` and its successful Maven
[41028814149/1](https://github.com/p2pKit/P2pKit/actions/runs/41028814149).
Separately approved delivery
[41035118810/1](https://github.com/p2pKit/P2pKit/actions/runs/41035118810)
published its [sample prerelease](https://github.com/p2pKit/P2pKit/releases/tag/samples-v0.8.0-rc8).
All seven complete public downloads matched the original hashes. Those are rc8
delivery facts, not an rc10 delivery or physical-device result.

The rc8 aggregate
[41028216266/1](https://github.com/p2pKit/P2pKit/actions/runs/41028216266)
passed all fourteen components and 125 commands while retaining all four original
applications unchanged. The original source component in
[41023086404/1](https://github.com/p2pKit/P2pKit/actions/runs/41023086404)
failed with `COMMAND/CLEANUP DRAIN_DEADLINE`; the cause remains unknown. Its genuine
same-source source-only replacement
[41026343627/1](https://github.com/p2pKit/P2pKit/actions/runs/41026343627)
passed. This replacement does not change the original failure or claim its
cause was fixed.

The earlier [rc7 release record](../releases/0.8.0-rc7.md) retains the
actual same-source main selection, separate protected approvals and immutable
public library/application bytes. Its failed original main run remains failed;
the accepted aggregate selects thirteen successful siblings and the
unchanged-source Intel replacement without rebuilding the four applications.
The earlier [rc6 record](../releases/0.8.0-rc6.md) retains its original Maven
final-upload failure and successful separate read-only recovery, without Maven
republishing or application rebuilding. Those are rc6 facts, not an assumed
rc7 or rc8 publication outcome or recovery path.
Later source requires its own exact-source gates; neither earlier release
evidence nor subsequent bookkeeping results replace the published originals.

Historically, combined [PR #466](https://github.com/p2pKit/P2pKit/pull/466),
release-admission [PR #467](https://github.com/p2pKit/P2pKit/pull/467), and the
rc2 preflight/version repair [PR #468](https://github.com/p2pKit/P2pKit/pull/468)
merged through their separately authorized protected process, preserving
both Foundation history (`6014595493b59e57a1a17fc3c67d378ca5accbbe`) and agreed
RPC history (`68d470189773d56d939c0add0a39ef929739e7bb`) with integration fixes.
This replaced the earlier separate Foundation-first landing plan; it does not
change [RPC PR #463](https://github.com/p2pKit/P2pKit/pull/463)'s status or authorize
any further merge.

Immutable `v0.8.0-rc1` remains at main commit
`8700583a5ae5aeaf5c77edee2a3ed4f5bd9a2d2c`. Its Maven
[run38941438027/1](https://github.com/p2pKit/P2pKit/actions/runs/38941438027) failed
before signing/upload because the internal namespace preflight returned HTTP401.
The rc2 release used the reviewed supported-API preflight repair described in
[the Maven release guide](maven-central.md); it did not alter the old tag or
reclassify its failure. Exact main `bd98deeb6ab44b5f5126d88742aa69b57f290c32`
passed its own fourteen-component/four-application qualification and dry run.
Maven [38986454729/1](https://github.com/p2pKit/P2pKit/actions/runs/38986454729)
and sample [38993901743/1](https://github.com/p2pKit/P2pKit/actions/runs/38993901743)
then succeeded after separate exact-source/tag, frozen-set and evidence approvals.
The release record binds the original artifacts and public download hashes.

Every future release still requires its own exact source/version and 14-lockfile
graph checks, exact-head merge authorization, actual-main qualification, four
application artifacts and separate tag/Maven/sample approvals. Historical
rc1/rc2/rc3 artifacts do not qualify rc4; rc4 artifacts likewise cannot qualify
a different source or later release.

## Independent components

`ci.yml` calls `ci-component.yml` with these independently selectable components
(zero `macos-*` runners; hosted Apple/iOS/macOS execution uses `ubuntu-24.04`
with pinned DarwinKit `v1.2.5`):

| Component | Responsibility / runner |
| --- | --- |
| source | Repository, workflow, version and release-contract controls / `ubuntu-24.04` |
| dependencies | Locks, SHA-256 integrity, approved dependency floors / `ubuntu-24.04` |
| jvm-linux, jvm-windows | Real library JVM tests / `ubuntu-24.04`, `windows-2025` |
| android | Android unit tests, build and native APK inspection / `ubuntu-24.04` |
| apple-arm64 | Four native Apple ARM64 test tasks + `x86sim` iOS Simulator / `ubuntu-24.04` + DarwinKit `v1.2.5` |
| macos-shared | Original aggregate `check`, delegating only eight native test tasks to the two mandatory Apple lanes / `ubuntu-24.04` + DarwinKit `v1.2.5` |
| apple-x64 | Actual `iosX64` execution, not cross-compilation / `ubuntu-24.04` + DarwinKit `v1.2.5` |
| desktop-linux, desktop-windows, desktop-macos | Desktop tests and DEB/MSI/ARM64-DMG packaging / `ubuntu-24.04`, `windows-2025`, `ubuntu-24.04` + DarwinKit `v1.2.5` |
| security | Pinned unfiltered OSV scan / `ubuntu-24.04` |
| compatibility | API/ABI, strict Dokka, SBOM, publication, XCFramework and Swift / `ubuntu-24.04` + DarwinKit `v1.2.5` |
| consumers | Complete isolated published-coordinate JVM/Android/KMP/iOS consumers / `ubuntu-24.04` + DarwinKit `v1.2.5` |

All fourteen components are mandatory for the same source. The `macos-shared`
profile runs the original `check` with `-x` for exactly four ARM64 and four Intel
native test tasks, each required in its matching Apple component. It retains all
16 JVM/Android-host test tasks and the non-test dependencies of `check`, including
BuildInfo reproducibility, Android SDK-matrix verification and plugin checks.
The three profiles cover all 24 portable policy tasks; the two already separate
opt-in bundle/JNI tasks remain honestly unqualified here. No task is disabled and
the standalone `full` profile is unchanged.

**Linux DarwinKit `v1.2.5` host baseline (replacing retired `macos-*` CI runners):**
Starting in `0.8.0-rc16` (DarwinKit `v1.1.5`) and upgraded to pinned DarwinKit
`v1.2.5` in `0.9.0` (#656), all hosted Apple/iOS/macOS qualification lanes,
`publish-maven-central.yml`, `recover-maven-central.yml`,
`prepare-api-candidate.yml`, `dependency-update-candidate.yml`,
`rpc-io-validation.yml`, and `uita-qualification.yml` run on `ubuntu-24.04`
with zero `macos-*` runners. Loopback multicast (`ip link set dev lo multicast on`)
is enabled on multicast-dependent lanes (`apple-arm64`, `consumers`,
`macos-shared`, `published-consumers-diagnostic`, `publish-maven-central`, and
`recover-maven-central`). Java 21 (daemon/runtime) and Java 17 (library
toolchain) remain configured explicitly on each lane. New current-source
results from all fourteen components and all four application artifacts (18
frozen inputs total) remain mandatory.

*Historical macOS runner transition (retired in `0.8.0-rc16`):* Earlier `0.8.0`
candidates ran Apple lanes on GitHub-hosted `macos-14` (retired 2026-11-02),
`macos-15-intel` (Xcode 26.3), and `macos-26` ARM64 runners. The prior macOS 26
FULL [run](https://github.com/p2pKit/P2pKit/actions/runs/38823809770) failed
actual JmDNS close tests with `NoRouteToHostException`; that historical failure
is not reclassified as passed. Those retired `macos-*` CI runner records
remain preserved in the `0.8.0-rc2` through `0.8.0-rc15` release records.

List exact commands without executing them:

```bash
python3 scripts/ci_component.py android --list-commands
```

Run one component locally with the required tools installed:

```bash
python3 scripts/ci_component.py jvm-linux
```

Dispatch independently against a branch whose HEAD is the reviewed source:

```bash
gh workflow run ci.yml --ref YOUR_BRANCH -f component=desktop-windows
```

Run `gh workflow run ci.yml --ref YOUR_BRANCH -f component=bundle-diagnostic` for the existing disposable-key signed-bundle test alone.

The 0.8+ Central bundle contains exactly 121 signed originals across 21 coordinates: 117 dependency artifacts plus the pinned Kotlin plugin's four root `-kotlin-tooling-metadata.json` sidecars (core, LAN, RPC, Android provisioning). Each original retains its signature and four checksums: 726 files. Exact filenames, bounded JSON objects, signatures and hashes are checked; equal-count substitutions are refused. Historical 0.7 bundles remain 15 coordinates / 84 originals, and the isolated-consumer dependency verification allowlist remains 117—not the four tooling sidecars.
Run `gh workflow run ci.yml --ref YOUR_BRANCH -f component=jmdns-diagnostic` for only the existing real-resource JmDNS close tests on `ubuntu-24.04`.
Run `gh workflow run ci.yml --ref YOUR_BRANCH -f component=published-consumers-diagnostic` for the complete maintained `--latest-published` consumer checks against fixed public Maven Central on `ubuntu-24.04` via DarwinKit `v1.2.5`; this downloads dependencies but does not publish.
The required `consumers` component still checks locally produced current-source coordinates; the remote diagnostic cannot replace it.
These optional diagnostics retain encrypted evidence but cannot aggregate/complete qualification or publish; the full required components remain unchanged.

Use `component=all` for a full qualification. Main pushes and PRs run the full
matrix. Each component has its own job, reports and artifacts. A failure does
not cancel other jobs. GitHub's **Re-run failed jobs** is supported; no repository-
wide exclusive queue is required. The standalone source, Desktop and Intel
wrappers are focused developer checks; final aggregation selects `ci.yml` results.
On a same-run retry, collection automatically preserves each untouched successful
component's original attempt and pairs its application with that same attempt.
It selects the latest execution, not the latest success: a newer failed, skipped
or incomplete component cannot fall back to an older pass. A qualifier-only retry
can reuse all unchanged originals. GitHub may copy successful job records into
that attempt with new job IDs but the original execution times, steps and runner.
Collection follows such copies only when the authenticated attempt records and
immediately preceding execution match exactly and the execution finished before
the new attempt began. It never falls back merely because an artifact is absent.
Collection uses the current run attempt; already frozen selections are revalidated
without being silently reselected.

For PR execution, GitHub's embedded run/PR association can retain an older base
SHA after `main` advances. Qualification checks the actual tested merge's two
ordered parents and exact PR head. If its first parent differs from that cached
base, exact-commit API comparisons must prove recorded-base → actual-base →
current-main ancestry. This does not replace the original job, artifact-digest,
manifest source/workflow SHA, version and tree checks. PR evidence still cannot
qualify a main release. A stale association is not rewritten or treated as proof
that a different commit was tested.

The plan reports reasonable external wall limits (30–180 minutes per component,
plus 10 minutes for evidence/upload). No special CPU20, initializer120 or
before-upload handshakes apply. Real timeouts, test failures, unknown owned-process
cleanup and corrupt dependencies still fail. Do not raise a timeout to mask a
functional deadlock.

## Dependencies, evidence and retries

Standard `gradle/actions/setup-gradle` caching is optional and read-only outside
main. Build-cache and affected executable Kotlin/Gradle script-cache entries are
excluded. A cache miss downloads through the approved repositories under strict
Gradle locks and checksum verification. It is not a qualification failure.

`ci_evidence.py` captures the actual command and reports privately, retains owned
process cleanup, checks the source before/after, and writes a small public
manifest. It encrypts logs/reports to the **existing public key** in
`.github/ci-evidence-recipient.asc`. Independently configured repository variables
`CI_EVIDENCE_RECIPIENT_SHA256` and `CI_EVIDENCE_RECIPIENT_FINGERPRINT` pin that key.
CI has no private key or passphrase. The retired policy's authorization dates do
not govern routine tests; the real cryptographic key expiry still applies.

Darwin-host CI runs (historical macOS CI and local Darwin executions) use the
explicit `GITHUB_HOSTED_DARWIN_MARKER_DOMAIN_V1` cleanup boundary; current
hosted CI runs on `ubuntu-24.04` Linux (with DarwinKit `v1.2.5`) and
`windows-2025`. On Darwin hosts, that boundary retains positive inherited
markers, pipe capabilities, observed original-parent ownership, identity-scoped
signaling, original child waits and closed capture pipes. A new same-user
process with no ownership proof and only an unobserved original parent is not
part of that observed domain. The receipt records a cumulative
`outsideDomainObservations` count (capped at one million), not a claim that
those lifetimes are unrelated or retired. Every later census can still
establish ownership. Traced ancestry, unreadable environments, malformed
markers, leaked native rights and uncertain known-child cleanup still fail. The
strict audit/RPC supervisor itself is unchanged.

This ordinary hosted policy trusts reviewed commands to preserve their ownership
markers; it is not containment of malicious detached/marker-erasing work. Known
Gradle/simulator cleanup remains required, while other delegated system services
belong to their explicit platform lifecycle and the disposable GitHub VM. The
qualifier requires this exact boundary on fresh macOS receipts; historical
whole-host failures are not relabeled as successes. Public-only GPG separately
uses bounded original-child/pipe ownership on Darwin with agent/network helper
startup disabled; it never upgrades a failed command into qualification.

Standard immutable Actions artifacts retain the manifest/ciphertext for 14 days
from upload. Public app artifacts are separate and unencrypted. Reports include
source/tree/version, command/tools, OS/architecture, run/attempt, completion,
cleanup and file hashes. Genuine failed-task evidence is retained too. Missing
or unreadable evidence is not success. Public diagnostics contain safe task names
and result codes, never private log text.

`ci_qualification.py` validates all fourteen successful component jobs and four
application producers. It compares exact source/tree/version, host, workflow,
run/attempt, job completion, original artifact metadata and downloaded digests.
There is **no fixed job-step count**. Failed overall matrix runs may still supply
individually successful jobs, with their original attempt IDs. PR merge-source
results remain premerge evidence, not main release evidence.

To aggregate successes from separate same-source runs without rerunning them, supply the
`qualification_selection` dispatch input. It is the machine-readable selection
from a previous qualification (or `ci_qualification.py collect`), with only the failed
component's run/attempt/artifact/digest and its app artifact, if any, replaced.
Each selector is revalidated; it is not an approval or an arbitrary success flag.
Missing, failed, expired, stale-source and wrong-platform selections fail closed.
Source changes require fresh compatible results; never combine different commits.
If more than one complete qualification exists for the exact release source,
select one explicitly with the public repository variable
`RELEASE_QUALIFICATION_BINDING`: JSON containing `runId`, `runAttempt`,
`artifactId`, and its `digest` (`sha256:…`). The verifier checks that original
against the release source; it never chooses floating latest-main. Clear/update
this optional selector for a different release. Once frozen, the record's binding
wins and cannot be changed through the variable.
If artifacts expired, rebuild/requalify before publication rather than silently
reselecting after Maven.

## One release identity and protected publication

1. Develop normally from main. Preserve APIs, samples, MainKt, Windows components
   and all product functionality. Select canonical `VERSION_NAME` in the final
   release PR (`0.9.0` includes documented Owner-approved `secure-v2` wire
   upgrades; see the [0.8.x-to-0.9.0 migration guide](../guides/migrating-to-0.9.md)).
   Leave `LATEST_PUBLISHED_VERSION` unchanged until remote publication is verified.
2. Pass PR checks and obtain the owner's exact-head PR authorization. Use the
   protected history-preserving merge process. The actual main merge message
   must contain case-sensitive **`[release ci]`** for publication.
   After every required PR check passes and before merge, the owner must post a
   new, unedited comment on that PR containing exactly
   `/p2pkit approve-pr <full-final-head-SHA>`. `approved_pull()` in
   [`publish-sample-release.py`](../../scripts/publish-sample-release.py) checks
   the author, exact head and timestamps. Chat authorization or a post-merge
   comment cannot substitute for this recorded event. The dry run verifies
   qualification/identity but does not check this publication admission rule.
3. Qualify that exact main commit. Build and inspect APK, Windows x64 MSI,
   macOS ARM64 DMG and Linux x64 DEB from the same source/version. Use the existing
   [canonical package encoding](application-versions.md), not release titles or
   historical preview files. Ordinary CI may build packages without authorizing
   their publication.
4. Run the secret-free **Release dry run** for that exact main SHA/version. It
   revalidates the completed qualification, ancestry and coordinate absence;
   it does not rebuild all already-qualified components.
5. Obtain separate owner authorization for immutable `v<VERSION_NAME>` at that
   exact commit. Never move or replace the tag. A tag push begins Maven preflight.
6. `freeze-applications` verifies all four original bundles and the source-bound
   qualification and records one immutable `release-application-set.json` **before
   signing or Maven upload**. `verify-release` rechecks qualification and identity
   without rebuilding the application set.
7. At protected `maven-central`, the owner reviews the frozen set and submits its
   exact challenge: `APPROVE_APPLICATION_SET <run>/<attempt> <frozen-JSON-SHA256>`.
   The publisher revalidates readiness after approval and before irreversible
   upload. It rebuilds/signs/inspects the Maven bundle at the same source/version,
   generates its actual publication-build SBOM and verifies remote bytes/consumers.
   Signed Maven bytes are not claimed identical to an unsigned verification build.
8. After Maven succeeds, **Development sample Releases** reuses the frozen app
   bytes. The owner reviews the main-run evidence and separately approves the
   protected `sample-development-release` stage. Publish only then, preserving
   the development/prerelease classification and `samples-v<VERSION_NAME>` tag at
   the same source. Verify all four complete public downloads anonymously against
   recorded SHA-256 hashes.

## Partial failure and recovery

A failed component can be rerun independently. A successful Maven upload cannot
be rolled back or blindly retried. If upload status is ambiguous, use the existing
**Recover Maven Central verification** read-only recovery procedure to reconcile
original deployment/bundle evidence. Do not upload again or retag.

If Maven succeeded but application publication failed, resume **Development sample
Releases** with the original Maven run/attempt and frozen artifact/hash. It must
reuse the same qualified app bytes, revalidate surviving evidence and require the
existing final approval. No application rebuild/substitution is allowed after
Maven. Existing draft/asset idempotency checks remain enforced. See the
[release checklist](checklist.md) for publication contents and limitations.

No local model, source-only CI, accepted Windows risk or historical preview is a
substitute for an actually required gate. Published rc2/rc3 Windows RPC retains
its unavailable productive-provider behavior. The rc4 provider is implemented,
but the source/artifact-bound incoming manual report, Back deadline failure,
zero fully accepted automated UI cycles and partial W01–W11 remain distinct
from publication. See the [Windows scope](../rpc/windows-release-scope.md);
no unsafe load or inferred installed-runtime pass is permitted.

For focused published-POM discovery diagnosis, dispatch CI with `component=consumers-pom-diagnostic`.
This runs the original source-local POM smoke and cleanup on `ubuntu-24.04` via
DarwinKit `v1.2.5`, not the required complete consumer gate or release
qualification. Its existing 60-minute build envelope and 30-second discovery
assertion are unchanged; a passing diagnostic does not establish the cause of
the intermittent failure tracked in [#516](https://github.com/p2pKit/P2pKit/issues/516).

For [#520](https://github.com/p2pKit/P2pKit/issues/520), dispatch
`component=apple-keyboard-diagnostic`. This selects the existing English and
German manual-Host/Port UI methods on the pinned iOS simulator, without rerunning
unrelated compatibility tests. It keeps actual keyboard input, the five-second
readiness assertion, exact field values and dismissal checks. Its XCTest stdout,
cached introduction preflight and failure-only accessibility snapshot are private
encrypted evidence, not physical-device qualification. The local failed
`.xcresult` is not included in the existing uploaded report globs.
Neither diagnostic can replace or extend the
fourteen required release components. A retry passing is not a causal fix.
