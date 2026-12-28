# Maven Central publication

P2pKit publishes under the owner-verified namespace `io.github.p2pkit`
(migrated from `io.github.apdelrahman1911` after `0.8.0-rc15`; historical
releases `<= 0.8.0-rc15` remain immutable under `io.github.apdelrahman1911`).
The protected workflow is
`.github/workflows/publish-maven-central.yml`; it is tag-triggered and uses the
`maven-central` GitHub Environment for irreversible publication.

Before the protected publisher can run, the secret-free application preflight
must freeze the matching four-platform main application/evidence set. Both
protected approval and the final pre-upload check revalidate its original
identity and retention. Both `.github/workflows/publish-maven-central.yml` and
`.github/workflows/recover-maven-central.yml` execute on `ubuntu-24.04` using
pinned DarwinKit `v1.2.5` (with zero `macos-*` runners and loopback multicast
enabled for consumer verification). See the
[exact-source release procedure](release-foundation.md) for owner challenge
comments, post-Maven application delivery and partial-failure boundaries.

The current source version and latest completed publication is
[`0.9.2`](../releases/0.9.2.md) under `io.github.p2pkit`, source
`be43395471a7b9983379c11658070949e7ff1f4e`. Protected Maven
[52391602227/1](https://github.com/p2pKit/P2pKit/actions/runs/52391602227)
ran on `ubuntu-24.04` via DarwinKit `v1.2.5` (zero `macos-*` runners) and
passed signed-original validation (121 originals across 21 coordinates,
CycloneDX 1.6 SBOM), uploaded deployment
`833a3ae0-8c79-4bd4-8a6f-1967720aab26` (`PUBLISHED`), and passed remote byte
verification plus complete isolated live consumer builds directly against Maven
Central. Separately approved
[sample delivery 52396039246/1](https://github.com/p2pKit/P2pKit/actions/runs/52396039246)
published `samples-v0.9.2` (`403,806,162` anonymously verified bytes across
seven assets); installed phone tests remain bound to their existing lab
products.

Historical [`0.9.1`](../releases/0.9.1.md) under `io.github.p2pkit` (source
`1b3d9918815c8b7904ce909faf7b14802b70af12`, publisher
[52242075258/1](https://github.com/p2pKit/P2pKit/actions/runs/52242075258),
deployment `0d8448e2-d451-4a3f-becc-3efe93efc311`, sample delivery
[52246750392/1](https://github.com/p2pKit/P2pKit/actions/runs/52246750392)),
[`0.9.0`](../releases/0.9.0.md) under `io.github.p2pkit` (source
`896a82e847344da01fb6d5e11ef16d5d0a1f95ff`, publisher
[51985974098/1](https://github.com/p2pKit/P2pKit/actions/runs/51985974098),
deployment `e670c899-6efb-439e-ae55-7dad1a9383df`, sample delivery
[51989346150/1](https://github.com/p2pKit/P2pKit/actions/runs/51989346150)) and
[`0.8.0-rc16`](../releases/0.8.0-rc16.md) under `io.github.p2pkit`
(source `6c2f5ffa1a5e5e4b4d9d7fd310419564df4af910`, publisher
[50059030158/1](https://github.com/p2pKit/P2pKit/actions/runs/50059030158),
deployment `8116bd3e-6fca-4182-9fbb-63e4614ada1a`, live consumers
[50072970135/1](https://github.com/p2pKit/P2pKit/actions/runs/50072970135))
remains immutable.

Earlier historical publications under `io.github.apdelrahman1911` remain
immutable, including [`0.8.0-rc15`](../releases/0.8.0-rc15.md) (source
`830107806988c6b2602176935ce284ee9e662422`, publisher `49371226792/2`, live
consumers `49506176006`), [`0.8.0-rc13`](../releases/0.8.0-rc13.md) (source
`a8f846a55f12212fb54d1365ecb445a3665e4f6f`, publisher
[44450733359/1](https://github.com/p2pKit/P2pKit/actions/runs/44450733359)),
the [rc10 record](../releases/0.8.0-rc10.md) (with separately approved sample
delivery and all seven complete download hashes), the
[unpublished rc9 attempt](../releases/0.8.0-rc9.md), and the
[verified rc8 release](../releases/0.8.0-rc8.md). Later source requires its own
qualification and protected approvals.

Required secrets and variables remain in the GitHub Environment and must never
be printed or committed. The workflow checks authenticated namespace-query access,
the exact tag/commit/version relationship, credential presence, signing-key
fingerprint, artifact signatures/checksums, bundle shape, SBOM, provenance,
and coordinate absence before upload.

Keep using existing Maven Central tokens while they remain valid; there is no
repository-imposed periodic rotation date or fourteen-day renewal window.
Rotate when required by compromise, exposure, revocation, the provider, or a
genuine operational need—not merely because a calendar deadline passed.
The legacy `MAVEN_CENTRAL_TOKEN_ROTATE_BY` variable is no longer consumed.
This does not guarantee indefinite provider validity or bypass actual
authentication/authorization, signing, protected approval, or integrity checks.
The separate fourteen-day retention policy for release evidence is unchanged.

Local secret-free verification:

```bash
scripts/run-release-gate.sh
scripts/check-maven-central-version.sh absent
```

The signed bundle builder may be run only with in-memory signing material and
the expected full fingerprint. It does not upload by itself. Publication must
remain in the protected workflow; do not invoke Portal mutation scripts merely
to test credentials.

## Authentication and namespace preflight

`scripts/check-maven-namespace-access.sh` uses the documented, read-only
[Central Publisher API](https://central.sonatype.org/publish/publish-portal-api/):
`GET /api/v1/publisher/deployments` with the exact namespace filter, page zero
and a page size of one. A successful response establishes that the token can
make that namespace-scoped query. It does **not** establish namespace
`VERIFIED` state, permission to publish a particular bundle, or publication.
Central's actual upload authorization, bundle validation, PUBLISHED status and
remote byte verification remain mandatory in the protected publisher.

The schema-2 `namespace-access.json` records only the source, time, namespace
and these limited access claims. `namespaceVerificationState: NOT_ASSERTED`
is deliberate; neither `state: VERIFIED` nor `tokenPublisherAccess: true` is
inferred from a read-only response. Raw API data and credentials are not
retained. Authentication/authorization errors, redirects, transport failures,
malformed responses and unexpected namespace results fail the check.

The former `/api/internal/publisher/namespace` endpoint is not part of the
documented Publisher API. A token accepted by the public API can receive HTTP
401 there. Do not rotate a working token solely because that internal endpoint
refuses it, and do not use browser cookies or fabricated responses as a fix.

Run focused, secret-free mocked controls locally:

```bash
bash scripts/tests/check-maven-namespace-access-test.sh
```

The existing **Verify Maven Central namespace** workflow also accepts
`operation=controls` for those same tests on a hosted runner, without an
environment or secrets. `operation=verify` remains the protected real check.
Mocked controls are not evidence of real Central access. The repaired checker
subsequently passed authenticated preflight in rc2 publication
[38986454729/1](https://github.com/p2pKit/P2pKit/actions/runs/38986454729), followed
by separately verified upload, PUBLISHED state and remote consumers. Its access
report still honestly recorded `namespaceVerificationState: NOT_ASSERTED`.

### Repairs after a release tag already exists

A publisher rerun uses its original immutable tag's workflow and source, not
a later repair on `main`. Do not move/recreate a tag, replace tagged files at
runtime, or relabel an older application set as a new source/version. The
read-only recovery workflow applies only after a retained PUBLISHED deployment;
it cannot repair a failure before signing or upload. A pre-publication source
repair therefore needs a separately approved release identity and matching
qualification, unless an explicit tag-preserving tooling path is independently
designed, reviewed and authorized. No such additional path is introduced here.

## Local signed bundle preparation

Use the [release checklist](checklist.md) for version, source and gate
requirements. This recipe requires a reviewed, authorized non-snapshot release
source. The builder rejects SNAPSHOT versions; do not change `VERSION_NAME`
just to try this recipe.

Inject these variables through an approved secret provider, without shell
tracing, secret literals in shell history, or checked-in credentials:

| Variable | Value |
| --- | --- |
| `ORG_GRADLE_PROJECT_signingInMemoryKey` | ASCII-armored private PGP signing key; use this **or** the base64 variable, never both. |
| `ORG_GRADLE_PROJECT_signingInMemoryKeyBase64` | Single-line base64 encoding of that key, as an alternative to the plaintext variable. |
| `ORG_GRADLE_PROJECT_signingInMemoryKeyPassword` | Non-empty password for the signing key. |
| `MAVEN_SIGNING_KEY_FINGERPRINT` | Expected complete public fingerprint (40 or 64 hexadecimal digits), not a short key ID. |

The protected workflow maps `MAVEN_SIGNING_KEY_B64` and
`MAVEN_SIGNING_PASSWORD` secrets to the base64-key and password variables above;
the expected fingerprint is its `MAVEN_SIGNING_KEY_FINGERPRINT` variable.
Portal credentials are not needed to build the local bundle.

Once those prerequisites are satisfied, run from the repository root, with no
other build running in the worktree:

```bash
scripts/build-central-portal-bundle.sh
```

The builder creates a fresh isolated local publication, verifies the signing
fingerprint, artifact signatures and publication shape, then generates
checksums and the bundle. It writes the versioned ZIP, SHA-256 manifest,
source-bound JSON summary and public-only signing certificate under
`build/central/`. The protected publisher retains this verified quartet before
upload and the original PUBLISHED deployment receipt before remote verification.
It never exports private signing material into those public artifacts.
The builder never uploads and does not replace the complete release gates or
authorize publication. Keep secret material out of logs and remove it from the
invocation environment afterward.

For an explicit `--latest-published` consumer check after a later release,
review its version-to-fixture mapping in `scripts/check-published-consumers.sh`.
The retained 0.7 RC2/RC3 contracts use upstream JmDNS without RPC under
`io.github.apdelrahman1911`; `0.8.0-rc2` through `0.8.0-rc15` use the qualified
embedded-LAN/RPC contract under `io.github.apdelrahman1911`; `0.8.0-rc16` uses
`io.github.p2pkit` with embedded JmDNS `3.6.3-p2pkit.410.8`; and `0.9.0`–`0.9.2`
use `io.github.p2pkit` with embedded JmDNS `3.6.3-p2pkit.410.9`.
Unknown versions fail rather than silently selecting a historical graph. This
mapping does not change the ordinary exact-source complete consumer gate used
during publication.

After publication, retain the deployment ID, bundle SHA-256, file counts,
workflow URL, source/tag SHA, and remote byte/consumer verification in a release
record. See [`0.9.2`](../releases/0.9.2.md) for the latest completed library
publication, and the [`0.9.1`](../releases/0.9.1.md),
[`0.9.0`](../releases/0.9.0.md),
[`0.8.0-rc16`](../releases/0.8.0-rc16.md),
[rc15](../releases/0.8.0-rc15.md),
[rc13](../releases/0.8.0-rc13.md), [rc8](../releases/0.8.0-rc8.md),
[rc7](../releases/0.8.0-rc7.md), [rc6](../releases/0.8.0-rc6.md), and
[0.7 RC3](../releases/0.7.0-rc3.md) records for immutable history. The rc6
final evidence-upload failure and successful separate read-only recovery remain
rc6 facts, not an inferred later recovery.
If an irreversible upload succeeds but verification fails, do not rerun the
publisher. Follow the separately protected [read-only recovery procedure](release-foundation.md#partial-failure-and-recovery)
using the original signed quartet, deployment receipt and frozen applications.
Missing or expired originals remain a HOLD; rebuilding is not recovery.
