# Validation status

## Verified release scope

Use [`LATEST_PUBLISHED_VERSION`](../../gradle.properties) and its immutable
[release record](../README.md#test-and-release) for published evidence. The
current source version and latest verified publication is
[`0.9.2`](../releases/0.9.2.md) under `io.github.p2pkit`, source
`be43395471a7b9983379c11658070949e7ff1f4e`, tree
`f4696d777d63a16fab21d7672d1217c34b9857ba`.
Main qualification [52381798984/2](https://github.com/p2pKit/P2pKit/actions/runs/52381798984/attempts/2)
passed all fourteen mandatory components and four application producers on
`ubuntu-24.04` (with pinned DarwinKit `v1.2.5`, zero `macos-*` runners) and
`windows-2025`. Protected Maven
[52391602227/1](https://github.com/p2pKit/P2pKit/actions/runs/52391602227)
passed original signed-bundle validation (121 signed originals across 21
coordinates, CycloneDX 1.6 SBOM), published deployment
`833a3ae0-8c79-4bd4-8a6f-1967720aab26`, and passed remote byte comparison plus
complete isolated live consumer builds directly against Maven Central. Separate
sample publisher [52396039246/1](https://github.com/p2pKit/P2pKit/actions/runs/52396039246)
delivered the exact frozen originals as `samples-v0.9.2` at
`2026-12-28T22:17:19Z`; all seven anonymous public downloads matched their
original hashes (**403,806,162 verified bytes**). These results do not qualify
the installed phone tests or other physical scope.

Historical [`0.9.1`](../releases/0.9.1.md) under `io.github.p2pkit` (source
`1b3d9918815c8b7904ce909faf7b14802b70af12`, Main qualification
[52236950730/1](https://github.com/p2pKit/P2pKit/actions/runs/52236950730),
protected Maven [52242075258/1](https://github.com/p2pKit/P2pKit/actions/runs/52242075258),
sample delivery [52246750392/1](https://github.com/p2pKit/P2pKit/actions/runs/52246750392)),
[`0.9.0`](../releases/0.9.0.md) under `io.github.p2pkit` (source
`896a82e847344da01fb6d5e11ef16d5d0a1f95ff`, Main qualification
[51979557186/2](https://github.com/p2pKit/P2pKit/actions/runs/51979557186/attempts/2),
protected Maven [51985974098/1](https://github.com/p2pKit/P2pKit/actions/runs/51985974098),
sample delivery [51989346150/1](https://github.com/p2pKit/P2pKit/actions/runs/51989346150))
and [`0.8.0-rc16`](../releases/0.8.0-rc16.md) under `io.github.p2pkit`
(source `6c2f5ffa1a5e5e4b4d9d7fd310419564df4af910`, Main qualification
[50053202559/1](https://github.com/p2pKit/P2pKit/actions/runs/50053202559),
protected Maven [50059030158/1](https://github.com/p2pKit/P2pKit/actions/runs/50059030158),
live consumers [50072970135/1](https://github.com/p2pKit/P2pKit/actions/runs/50072970135))
remains preserved.

Historical records under `io.github.apdelrahman1911` remain preserved:
[`0.8.0-rc15`](../releases/0.8.0-rc15.md) (source
`830107806988c6b2602176935ce284ee9e662422`, publisher `49371226792/2`, live
consumers `49506176006`), [`0.8.0-rc13`](../releases/0.8.0-rc13.md) (source
`a8f846a55f12212fb54d1365ecb445a3665e4f6f`, Main qualification
[44444580051/2](https://github.com/p2pKit/P2pKit/actions/runs/44444580051/attempts/2),
protected Maven
[44450733359/1](https://github.com/p2pKit/P2pKit/actions/runs/44450733359)),
and the historical [rc10 record](../releases/0.8.0-rc10.md) (with separately
approved sample delivery and complete anonymous-download verification).

The [rc9 attempt](../releases/0.8.0-rc9.md) preserves its original runner failure,
missing private failure artifact and publisher refusal before signing/upload.
Rc10's success does not retroactively approve or reclassify that attempt.

### Historical rc8 publication boundary

The historical verified record is [`0.8.0-rc8`](../releases/0.8.0-rc8.md), release source
`6c85fdc2977386e572830c243f9aa8bb17d84ec3`, tree
`87d0eac4969dccb978207fa9be85882f1d22339a`.
Aggregate [41028216266/1](https://github.com/p2pKit/P2pKit/actions/runs/41028216266)
selects all fourteen mandatory components: thirteen successful originals from
main run `41023086404/1` and unchanged-source source replacement `41026343627/1`.
The original source job remains failed with `COMMAND/CLEANUP`, `DRAIN_DEADLINE`
and unknown cleanup; it receives **zero qualification credit**. The replacement
is a genuine successful execution, not a confirmed cause or repair of that failure.
The four original application artifacts were reused without rebuilding.

Selected manifests record **125 genuine expected command outcomes**, all exit zero,
complete captures and known cleanup; **2,993 hashed report entries** are not a
count of unique or decrypted test events. Scoped-authorization report rosters
are retained across seven task/platform lanes. No private rc8 testcase counts
are inferred from older rc7 counts or public hashed rosters.

Protected Maven [41028814149/1](https://github.com/p2pKit/P2pKit/actions/runs/41028814149)
passed with 121 signed originals, 21 coordinates, 726 bundle members, the genuine
242-file remote-byte PASS and complete isolated remote-consumer marker. Its
original 88-component publication-build CycloneDX JSON/XML and final archive are
retained. Inner consumer `command.log`/`result.json` were not uploaded; completion
and cleanup are established by the actual successful step/marker under the
unchanged source-enforced contract, not invented separate receipts.
Separate sample publisher
[41035118810/1](https://github.com/p2pKit/P2pKit/actions/runs/41035118810) delivered
the exact frozen originals as `samples-v0.8.0-rc8` at `2026-10-30T09:49:01Z`.
All seven complete anonymous public downloads matched their original hashes:
**365,258,462 verified bytes**. The [rc8 record](../releases/0.8.0-rc8.md) retains
the full roster and approval. These checks do not establish physical/installed qualification.

### Historical rc7 publication boundary

The historical verified record is [`0.8.0-rc7`](../releases/0.8.0-rc7.md), release source
`bc3a28e8e381b49585fb697160cb954bc642ea29`, tree
`1640bade9fd47504f2400ee1df44d4303697dd99`.
Accepted aggregate `39879254089/1` selects thirteen successful components from
actual main run `39863595940/1` and unchanged-source Intel replacement
`39864735586/1`. The original run, its Intel job `120120189650` and its derived
complete gate remain **FAILURE**. The observed runtime-enumeration command
timeout has no established underlying cause and receives no native-test credit;
a successful replacement does not prove that cause repaired.
All four frozen applications came from the original main producer attempt;
the aggregate reused those originals without rebuilding them.

Original protected publisher `39908887966/1` succeeded with 121 signed files
across 21 coordinates and 726 bundle members. Its genuine original log records
the 242-file remote-byte PASS, complete isolated remote-consumer marker and full
88-component signing-build SBOM validation. A distinct later read-only check
also matched all 242 current Central files against that signed bundle; it did
not rerun consumers. The inner consumer `command.log`/`result.json` were not
uploaded or independently retained: evidence is the actual successful step and
marker under the unchanged source-enforced completion/cleanup contract, not
separately retained inner cleanup/task receipts.

Separate protected sample publisher `39914877731/1` delivered the exact frozen
four-application set as `samples-v0.8.0-rc7` on `2026-10-23T07:54:10Z`.
Independent complete anonymous downloads passed for all seven public assets,
including notices, manifest and checksums: **364,059,569 verified bytes**.
Their byte counts and SHA-256 values match the approved originals. Delivery and
static package inspection do not establish installed-app, provider, physical
device or hostile-network qualification.

### Historical rc6 publication boundary

The [rc6 record](../releases/0.8.0-rc6.md) remains bound to source
`3ef2c6155abd66292011c3775b30fb71d280e9c7`. Its exact-source fourteen-component
qualification, four frozen applications, signed Maven originals and complete
anonymous download hashes are recorded there—not inferred from later `main`.
The rc6 publisher's final upload failed; its distinct read-only recovery and
subsequent application publication succeeded. The missing original rc6 final
publication/SBOM archive was not reconstructed or called retained. That archive
limitation and recovery must not be transferred to rc7.

Earlier [rc2](../releases/0.8.0-rc2.md) and
[0.7.0-rc3](../releases/0.7.0-rc3.md) evidence stays historical. No release certifies
subsequent source changes or completes the
[six external campaigns](../validation/README.md#current-status).
Windows sample Host/Client and installed loading/provider integration are
implemented; full W01–W11 qualification remains incomplete. See the
[precise Windows scope](../rpc/windows-release-scope.md).

## Informational automated history (not release or campaign evidence)

The final post-RC3 executable audit tree
`588421f59efd1bcb4cc7d3b7e1205b1ab28b4f85` (PR #103 head
`056708dfcda85d6b4aa9073c156ba386e17803b4`) passed complete gate
[31715657369](https://github.com/p2pKit/P2pKit/actions/runs/31715657369),
dependency review, both OSV contexts, and macOS/Linux/Windows Desktop sample
packaging and sample test checks.
It merged as `fbba43328df19cf72956df7417886361b335a570` with an identical tree.
That historical cross-host task list did not run the library JVM suites on
Windows/Linux. It is neither a published release nor substitute evidence for
those library tests or the campaigns below.

## Maintained hosted coverage and limits

The modular `ci.yml` workflow uses `ci-component.yml`; the current commands and
host assignment are maintained in `scripts/ci_component.py`. All fourteen
mandatory components execute on `ubuntu-24.04` (using pinned DarwinKit `v1.2.5`
for Apple/iOS/macOS qualification, XCFramework/Swift checks, publication, and
recovery, with zero `macos-*` runners) and `windows-2025`.
`complete-gate` requires their actual successful aggregation, including on
ordinary documentation PRs. A focused component pass is not complete
qualification. Hosted stress/scale (`stress-qualification.yml`), 4-platform
UITA LiveUI (`uita-qualification.yml`), and automated independent pure-Python
`secure-v2` interop suites across JVM, Android ART emulator, and iOS `x86sim`
provide additional automated coverage.

The recorded `0.9.2` selection has actual same-source results for all
fourteen components from main run `52381798984/2`. They must not be reused as
a pass for later changed source. Deterministic callbacks, loopback TCP,
emulators/simulators, and hosted multicast still do not establish
physical-network coverage.
Release rc8 implemented known-route protection for #120, not fair unknown-peer
discovery or guaranteed connectivity. **Stable/production remains NOT_READY**;
#525 physical mobile capacity/energy/stress, #462 formal installed Windows and
independent/physical campaigns remain incomplete. #520 investigation is deferred.

## Kotlin target execution and structural gaps

`scripts/run-platform-tests.py` checks fresh, nonzero test events against
`gradle/platform-test-policy.json`. The `macos-shared`, `ios-arm64` and `ios-x64`
profiles together retain the complete portable task inventory and non-test
`check` dependencies. Cached XML, dry runs and cross-compilation are not native
execution. See [platform execution evidence](local.md#platform-execution-evidence).

### Historical rc7 testcase inventory (not rc8 counts)

These previously retained counts describe rc7 only. Historical rc8 evidence is
summarized above without decrypting or inventing private testcase counts.

| Target / suite | Historical rc7 scope and remaining limitation |
| --- | --- |
| JVM | rc7 Linux: 1,975 PASS; Windows: 1,952 PASS. The distinct macOS shared gate has 3,212 PASS across its host-test inventory, not 3,212 additional unique library controls. |
| Android | rc7 Android component: 933 PASS, plus original debug APK inspection. Host JVM/stub/Robolectric tests are not ART or physical-device execution. Earlier source-bound instrumentation/privacy witnesses retain their own source/run identities. |
| `iosSimulatorArm64` | rc7 native ARM64 component: 1,225 PASS and 1 existing diagnostic SKIPPED (1,226 events); the skip is not a pass. |
| `iosX64` | Same-source replacement `39864735586/1`: 1,225 PASS and 1 existing diagnostic SKIPPED (1,226 events). Original Intel job failed before qualifying native tests; ARM64 cross-compilation is not Intel execution. |
| `iosArm64` | Device target still requires external hardware and real device-test execution. |
| KMP metadata | Compilation/publication checks, not a runtime test target. |
| Swift sample | rc7 compatibility originals: 99 unit and 24 UI cases, zero failures/errors/skips, on iOS 26.5 simulator. Sample deployment floor 15.0 and library XCFramework floor 14.0 are not physical minimum-OS test results. |
| Desktop samples | rc7 Linux: 156 PASS; Windows: 298 PASS; macOS: 156 PASS. Original DEB/MSI/DMG packaging and static metadata inspection do not establish installed-app or provider execution. |

Counts are per selected component, not a sum of unique controls. Focused cases,
source-expectation rows and repeated report projections are not additional
tests. Main consumers used unsigned local rc7 coordinates and 21 required task
outcomes; signature skips in that mode are not failed signatures or remote
Maven verification. Protected remote consumers belong to the separate release
publication evidence.

Earlier `0.8.0-rc2` through `0.8.0-rc15` releases used retired GitHub-hosted
`macos-14` / `macos-15-intel` (Xcode 26.3) / `macos-26` runners. Starting in
`0.8.0-rc16` (DarwinKit `v1.1.5`) and upgraded to pinned DarwinKit `v1.2.5` in
`0.9.0`, all hosted Apple/iOS/macOS qualification, Maven publication, and
recovery run on `ubuntu-24.04` with zero `macos-*` runners (including Linux
`x86sim` iOS Simulator execution for `apple-arm64`). Do not revive retired
`macos-*` runner configurations or confuse historical macOS 26 JVM multicast
failures with current-source results. New source/toolchain changes still need
matching hosted qualification. Publication does not remove structural or
physical-device limits.

## External campaign status

The [canonical six-area table](../validation/README.md#current-status) is the
sole current campaign-status record. Its CLI/Desktop partial status refers to
automated coverage, not completed fault injection or headful observation.
Android instrumentation authoring/ART execution and the target gaps above are
separate prerequisites, not evidence of physical-device campaign completion.

Follow the table's individual handbooks for equipment, steps, observations,
logs, evidence exports, pass/fail criteria and result templates. The
cross-platform tracker-ID procedures and logging matrix are in the
[test catalog](../validation/test-catalog.md). No host or simulator result may
stand in for the required external evidence.
