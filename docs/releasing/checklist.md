# Release checklist

This checklist applies to each future non-snapshot release. It does not authorize
a tag or Maven Central publication. The current source version and latest
verified library publication is [`0.9.2`](../releases/0.9.2.md) under
`io.github.p2pkit`, source `be43395471a7b9983379c11658070949e7ff1f4e`, tree
`f4696d777d63a16fab21d7672d1217c34b9857ba`. Main qualification
[52381798984/2](https://github.com/p2pKit/P2pKit/actions/runs/52381798984/attempts/2)
passed all fourteen mandatory components and four application producers on
`ubuntu-24.04` (using pinned DarwinKit `v1.2.5`, zero `macos-*` runners) and
`windows-2025`. Protected Maven
[52391602227/1](https://github.com/p2pKit/P2pKit/actions/runs/52391602227)
validated 121 signed originals across 21 coordinates, published deployment
`833a3ae0-8c79-4bd4-8a6f-1967720aab26`, and passed remote byte comparison and
isolated live consumer builds directly against Maven Central. Separately
approved [sample delivery 52396039246/1](https://github.com/p2pKit/P2pKit/actions/runs/52396039246)
published `samples-v0.9.2` with all seven original assets anonymously
download-verified (`403,806,162` bytes). Installed phone tests retain their
own source and artifacts.

Historical [`0.9.1`](../releases/0.9.1.md) under `io.github.p2pkit` (source
`1b3d9918815c8b7904ce909faf7b14802b70af12`, Main qualification
[52236950730/1](https://github.com/p2pKit/P2pKit/actions/runs/52236950730),
protected Maven [52242075258/1](https://github.com/p2pKit/P2pKit/actions/runs/52242075258),
deployment `0d8448e2-d451-4a3f-becc-3efe93efc311`, sample delivery
[52246750392/1](https://github.com/p2pKit/P2pKit/actions/runs/52246750392)),
[`0.9.0`](../releases/0.9.0.md) under `io.github.p2pkit` (source
`896a82e847344da01fb6d5e11ef16d5d0a1f95ff`, Main qualification
[51979557186/2](https://github.com/p2pKit/P2pKit/actions/runs/51979557186/attempts/2),
protected Maven [51985974098/1](https://github.com/p2pKit/P2pKit/actions/runs/51985974098),
deployment `e670c899-6efb-439e-ae55-7dad1a9383df`, sample delivery
[51989346150/1](https://github.com/p2pKit/P2pKit/actions/runs/51989346150))
and [`0.8.0-rc16`](../releases/0.8.0-rc16.md) under `io.github.p2pkit`
(source `6c2f5ffa1a5e5e4b4d9d7fd310419564df4af910`, Main qualification
[50053202559/1](https://github.com/p2pKit/P2pKit/actions/runs/50053202559),
protected Maven
[50059030158/1](https://github.com/p2pKit/P2pKit/actions/runs/50059030158),
deployment `8116bd3e-6fca-4182-9fbb-63e4614ada1a`, live consumers
[50072970135/1](https://github.com/p2pKit/P2pKit/actions/runs/50072970135))
remains immutable.

Historical publications under `io.github.apdelrahman1911` remain immutable:
[`0.8.0-rc15`](../releases/0.8.0-rc15.md) (source
`830107806988c6b2602176935ce284ee9e662422`, publisher `49371226792/2`, live
consumers `49506176006`) and [`0.8.0-rc13`](../releases/0.8.0-rc13.md) (source
`a8f846a55f12212fb54d1365ecb445a3665e4f6f`, Main qualification
[44444580051/2](https://github.com/p2pKit/P2pKit/actions/runs/44444580051/attempts/2),
protected Maven
[44450733359/1](https://github.com/p2pKit/P2pKit/actions/runs/44450733359)).

Historical [`0.8.0-rc10`](../releases/0.8.0-rc10.md), source
`c22762af6c9a62728528d49ccca1fa4b28089712`.
Original main qualification
[41386131129/1](https://github.com/p2pKit/P2pKit/actions/runs/41386131129)
passed all fourteen components and four application producers. Protected Maven
[41391027354/1](https://github.com/p2pKit/P2pKit/actions/runs/41391027354)
passed 242-file remote comparison and complete isolated consumer builds.
Independent inspection verified all 121 signatures across 21 coordinates.
Separately approved [sample delivery](https://github.com/p2pKit/P2pKit/actions/runs/41394743465)
passed, publishing the frozen applications at the same source. Independent full
anonymous downloads verified all seven original hashes; installation and
physical-device scope remain governed by their own campaigns.
The [rc9 attempt](../releases/0.8.0-rc9.md) failed before signing/upload; its
missing pre-merge approval cannot be supplied retroactively.

Historical [rc8](../releases/0.8.0-rc8.md) retains its verified library and sample
publication with complete anonymous-download hashes.
The rc8 aggregate
[41028216266/1](https://github.com/p2pKit/P2pKit/actions/runs/41028216266)
passed all fourteen components and 125 commands, retaining all four original
applications unchanged. Original source component
[41023086404/1](https://github.com/p2pKit/P2pKit/actions/runs/41023086404)
failed with `COMMAND/CLEANUP DRAIN_DEADLINE`; its cause is unknown. The aggregate
selects the genuine same-source source-only replacement
[41026343627/1](https://github.com/p2pKit/P2pKit/actions/runs/41026343627), not a
reclassification of that failure. Later source requires its own qualification.

The earlier [rc7 record](../releases/0.8.0-rc7.md) retains its failed original
Intel job, successful same-source replacement and verified immutable public bytes.
The earlier [rc6 record](../releases/0.8.0-rc6.md) retains its original Maven
evidence-upload failure and successful separate recovery as rc6 history;
that recovery is not inferred for rc7 or rc8.
The incoming manual Windows/Android report remains a separate, limited result;
publication does not extend its installed-application coverage.
Retain the [Windows qualification limits](../rpc/windows-release-scope.md),
including the Back deadline failure and incomplete automated lifecycle coverage.

Before selecting a version, review the unreleased behavior notes. The integrated
audit's [#229 discovery-admission tightening](https://github.com/p2pKit/P2pKit/issues/229)
and its related [#356 Apple TXT decoder correction](https://github.com/p2pKit/P2pKit/issues/356)
and [#332 Apple invalid-resolution withdrawal](https://github.com/p2pKit/P2pKit/issues/332),
as well as [#145 receive-backlog admission tightening](https://github.com/p2pKit/P2pKit/issues/145)
and [#158 LAN inbound-queue depth alignment](https://github.com/p2pKit/P2pKit/issues/158),
were reserved for **0.8.0+** and were included in the separately qualified rc2
release. Do not backport them into a 0.7 release without a new explicit owner
decision. Documentation and consolidation of audit history into `main` do not
authorize a subsequent release or replace its qualification.

1. Update `VERSION_NAME` to the exact non-snapshot version and update current
   docs/changelog. Keep `LATEST_PUBLISHED_VERSION` at the previous release until
   remote publication is verified.
2. Confirm a clean worktree and exact ancestry from `origin/main`.
3. Pass the modular `ci.yml` components and exact-source aggregation (running
   on `ubuntu-24.04` with pinned DarwinKit `v1.2.5` for Apple/iOS/macOS lanes
   and `windows-2025`, with zero `macos-*` runners), plus `git diff --check`.
   Retain genuine `build/reports/platform-tests/` evidence from the same-source
   `macos-shared`, `ios-arm64` (`apple-arm64`), and `ios-x64` (`apple-x64`)
   profiles: all 24 portable test tasks plus non-test `check` dependencies
   remain required across the three components. The arm64 gate cannot verify
   the published `iosX64` slice; no Intel execution may be inferred from
   cross-compilation. See the
   [platform coverage guide](../testing/local.md#platform-execution-evidence).
4. Require the component results for OSV, ABI, strict Dokka, SBOM, publication shape,
   isolated consumers, Swift warnings-as-errors, and XCFramework provenance.
5. Confirm `scripts/check-release-tag.sh v<VERSION_NAME>` and
   `scripts/check-maven-central-version.sh absent` pass.
6. Require the exact same-source/version four-platform application set and
   original encrypted evidence, then obtain explicit owner authorization for
   the exact tag and commit. Follow the [exact-source foundation procedure](release-foundation.md).
7. Push the immutable tag and allow the protected `maven-central` environment
   to perform signing, bundle validation, publication-build SBOM validation,
   provenance, and publication. The new secret-free `freeze-applications` stage
   must pass first; protected approval must include its exact attempt/set-hash
   challenge. Readiness is checked again immediately before irreversible upload.
8. Verify remote bytes, signatures, checksums, metadata, and isolated consumers.
9. After successful Maven verification, deliver the exact frozen APK/MSI/ARM64-DMG/DEB
   through the separately protected sample evidence-approval stage and verify
   every complete public download against its recorded hash. Do not rebuild or
   reselect applications after Maven.
10. Record the verified publication, update `LATEST_PUBLISHED_VERSION` and current
   documentation through a normal reviewed change. Open a next snapshot line only
   when separately agreed; publication bookkeeping selects no new version. Record the
   actual GitHub prerelease/release entry; do not create a duplicate sample release
   or rebuild published bytes. All earlier sample prereleases retain their own
   immutable bytes. Do not advance latest-published metadata before verification
   or invent the next snapshot version.

Never move or recreate an existing release tag, weaken a gate, put secrets in
the repository, or publish a snapshot.

## Which build each gate covers

`ci.yml` independently executes tests, ABI, Dokka, SBOM, local publication/consumers
and Apple/XCFramework checks. `verify-release` revalidates those exact-source
results and the frozen application set; it does not repeat all component builds.
The approved `publish-release` job separately rebuilds the exact source with
caches disabled; this signing isolation prevents stale key-specific signatures
from entering the bundle. The two builds are not claimed to be byte-identical.

The bundle builder checks the actual staged publication contents, signatures,
and checksums. Before upload, the publisher then regenerates its aggregate
CycloneDX SBOM without cached/up-to-date task outputs and validates both JSON
and XML. A generation or content failure blocks upload. Both files are retained
in `maven-central-publication-<tag>`, separately from verification-job evidence.
This SBOM describes the resolved library graph plus the explicitly identified
modified embedded JmDNS producer; it is neither an embedded Maven artifact nor
a scan of the ZIP's binary contents. Its private-producer JAR hash is not the
upstream JmDNS hash or an outer-publication hash; staged archive inspection
separately verifies the actual embedded members.

`scripts/check-sbom.sh` requires Python 3. It checks matching release identity,
component coordinates/hashes and dependency edges in the flat aggregate JSON
and CycloneDX 1.6 XML, including duplicate/unresolved references and contamination.
Inputs are limited to 16 MiB each before parsing; XML DTD/entity declarations
are rejected. Both formats must also match the reviewed vendor manifest,
actual source/resource/patch bytes, the owned producer JAR, upstream pedigree,
and LAN-to-embedded-to-SLF4J edges. Source/notice normalization is recorded in
the manifest; upstream archive hashes describe the original inputs. This is
not a full CycloneDX-schema or vulnerability scan.

OSV scans every populated Gradle lock plus the explicitly admitted
`library/p2p-transport-lan/vendor/jmdns/upstream.cdx.json`. That small inventory
is bound to the verified vendor manifest and retains real upstream Maven
advisory identity; it is not the modified component's runtime SBOM. The pinned
scanner supports the explicit `--sbom` input (deprecated upstream in favor of
`-L`). Repository advisory filters are disabled; a local
lifecycle patch does not establish remediation of upstream advisories.

Remote byte comparison and isolated consumers run **after** publication; they
cannot roll back an immutable Central release. XCFramework checks cover a
separate source-built Apple output, not the Maven bundle. A secret-free dry run
does not execute the protected publisher; record that job's exact SHA and
evidence on the next authorized release rather than inferring it from CI.

## Archive license policy

For future candidate builds, the root `Jar`/`BundleAar` rules copy the repository
`LICENSE` rather than maintaining per-module legal text. The existing
`scripts/check-publish-artifacts.sh [existing-repo-dir]` gate enforces:

| Artifact class | Required content / inspection |
| --- | --- |
| Main JVM and KMP-metadata JARs; nine native `-metadata.jar` archives; Android AARs | Exactly one `META-INF/LICENSE`, byte-identical to repository `LICENSE`. |
| Every publication's `-sources.jar` and Dokka `-javadoc.jar`, including iOS coordinates | The same single canonical embedded license, in addition to the existing source/index checks. |
| Nine Kotlin/Native main `.klib` and three LAN `-cinterop-p2pkit_nw.klib` archives | Explicit **embedded-license-check exemption**: not produced by `Jar`/`BundleAar`, and not rewritten. The gate requires each archive to exist and be readable, plus the sibling POM's Apache-2.0 metadata; the nine main KLIBs also require identity checks. It prints `EXEMPT`, not an embedded-license pass. |
| Source-built `P2pKitShared.xcframework` | Separate Apple output, not an artifact in this Maven publication set. Its provenance/minimum-OS checks do not certify license embedding. A redistributor must separately include the applicable license/notice material. |

The current source configuration, including RPC published since `0.8.0-rc2`,
requires 75 archives for a complete Apple-enabled publication (produced in CI on
`ubuntu-24.04` via pinned DarwinKit `v1.2.5`, or locally on macOS): 63
license-covered JARs/AARs and 12 explicitly exempt KLIBs, across 21 publication
coordinates. Each release record binds its actual inspected publication. This
configured shape alone is not inspection evidence for a later source or
qualification of unfinished RPC runtime behavior.
The immutable historical four-library set remains 54 archives (45 covered, nine exempt) across 15 coordinates;
no RPC coordinate is inferred for those historical 0.7 releases.
Every checked publication produces success, failure or an explicit KLIB
exception; missing, changed or duplicate license entries in a covered JAR/AAR
fail the gate. Omission of the nine current-source iOS publication rows on a
host without DarwinKit or macOS Apple tooling is a host execution limitation,
**not** that license exception or a complete release pass. Retain a complete
21-coordinate inspection (via hosted `ubuntu-24.04` + DarwinKit `v1.2.5` or
macOS) before release.

This describes packaging/check scope, not legal advice or a waiver of Apache-2.0
redistribution obligations. A vendored KLIB without its POM is not promised to
carry license text. Include the repository license and applicable notices when
redistributing; do not infer compliance from `EXEMPT`. Previously published RC
artifacts/tags remain immutable; their embedded contents require their own byte
inspection and are not inferred from today's build rules.
