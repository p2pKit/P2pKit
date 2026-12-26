# Current high-level API and protocol contract

This document is the maintained high-level contract for the current `0.9.0`
development line (and its preceding `0.7`/`0.8` authenticated-v2 lineage).
Public ABI files under each library module are the executable
binary-compatibility baselines. Kotlin's built-in Android view uses
`api/android/`; the separate BCV view in `api/android-bcv/` retains additional
published compiler-generated symbols. Both checks remain required.

The [July design record](../archive/remediation/2026-07/P2pKit-Spec.md) is frozen
historical rationale, **not a current normative specification**. Its dated
status and milestone language do not describe this checkout. Use the maintained
[0.8.x-to-0.9.0 migration guide](../guides/migrating-to-0.9.md) when upgrading
to `0.9.0` and the [0.6.x-to-0.7 migration guide](../guides/migrating-to-0.7.md)
for historical v1-to-v2 security-profile migrations.

A complete, candidate-bound byte-level secure-v2 specification is still required
for [independent interoperability](../validation/secure-v2-interoperability.md)
and [cryptographic review](../validation/cryptographic-audit-preparation.md).
Neither this high-level page nor the archive fills that gap. For current
implementation behavior, inspect the exact candidate's source and ABI baselines;
if they disagree with a maintained contract, report and resolve the discrepancy
before using it as an independent test oracle.

## Lifecycle

- One `P2pKit` instance owns its transports, sessions, peer registry, and
  provisioning integration.
- `start()` initializes the instance. Advertising and discovery have separate
  observable feature states and may be controlled independently.
- A failed feature start settles its bounded rollback once. Cancellation during
  failure settlement cannot discard the original failure or its retained-cleanup
  marker; the caller's cancellation carries that failure as suppressed evidence.
- `stop()` is terminal for the kit and is idempotent. Host collectors and
  sessions should be cancelled/closed before final teardown.
- Feature-stop cleanup is not infallible: the kit reports incomplete cleanup
  as `ConnectionFailed` and retains failed ownership for retry. JVM/Android
  LAN idle teardown attempts watcher retirement and cancels queued rebind work
  even if native handle cleanup fails. Multicast release is attempted after
  the JmDNS handle closes, independently of watcher unregistration success.
- JVM/Android rebind probes and lock acquisition remain cancellable; canceled
  pre-transaction work cannot replace a newer binding. Native close/recreate is
  protected from cancellation only after lifecycle ownership is acquired.
- Restartable low-level data transports use `stop()` to return to an idle state;
  permanent cleanup is owned by the enclosing kit lifecycle.
- JVM/Android LAN advertisements require a bound TCP port. Starting advertising
  while the listener is detached fails with `TransportStartFailed` without
  clearing independent discovery intent. A detached listener during a JmDNS
  rebind rejects the new record and retains both feature intents for bounded
  recovery (five retries, delayed 2/4/6/8/10 seconds). Availability is not
  guaranteed while detached or after retry exhaustion; a new network target
  or explicitly stopping and restarting a feature can trigger another binding
  attempt.
- Provisioning-manager `close()` is suspending, idempotent, and permanent.
- Android hotspot hosting and Wi-Fi joining can coexist. `state` describes
  the latest operation/resource publication; `networkState` describes the
  latest successfully published network resource, not a combined inventory.
  An OS stop/release invalidates only snapshots owned by that resource and
  emits a failure event without waiting for another OS acquisition to finish.
  The event does not acknowledge native cleanup: serialized cleanup may emit
  a subsequent `CleanupFailed`, and failed cleanup remains owned for retry.
  `stopLocalNetwork()` releases hotspots only and preserves a joined network's
  snapshots; joined bindings are released by system loss or manager/kit close.
- A successful Android join owns the **process-wide default network binding**,
  not just P2pKit sockets. New sockets without an explicit network binding and
  default DNS resolutions use that network; already-created sockets are not
  rerouted. An internet-less joined network can disrupt unrelated host-app
  traffic. There is no caller-controlled nonterminal leave operation; closing
  the manager releases the join but permanently disposes the manager. A second
  join while the first is active is refused. System-loss cleanup is a separate
  path, not an application leave API, and can report retained cleanup failures.
  This describes the existing contract, not a decision to add or reject the
  optional leave capability tracked in
  [#284](https://github.com/p2pKit/P2pKit/issues/284).

## Peer and session contract

- Public models expose deep snapshot values; callers do not receive mutable
  internal collections.
- Transport factories declare capabilities before creation. Unsupported
  features are not represented by ambiguous `null` success values. See the
  [custom transport contract](../guides/custom-transports.md) for profile
  propagation, resource-inert construction, cancellation, and raw-stream ownership.
- Incoming sessions and messages are hot streams. Subscribe before exposing a
  peer and attach collectors promptly. Prefer
  `P2pSession.collectIncomingWhileOpen`, which observes `session.state`
  concurrently and returns cleanly when the session reaches
  `ConnectionState.Closed` or `ConnectionState.Failed`.
- Only the outgoing owner reconnects. Clean close is terminal; interruption may
  enter bounded reconnect according to policy.
- Optional `P2pSession.protectedRouteStatus` describes a finite, process-local
  route retained only after the original outbound session is authenticated,
  locally authorized and registered. The optional transport SPI supplies the
  exact selected numeric route, not authority for copied discovery hints.
  Existing providers remain supported without this capability. See the
  [known-peer protection contract](../security/model.md#protected-routes-for-already-authorized-peers)
  for capacity, revocation, recovery grace and the limits on availability.
- SDK session terminal cleanup has one internal **8-second elapsed budget for
  controlled waits**, with individual CLOSE/resource/runtime waits capped at
  2 seconds and further limited by the remaining budget. Local close and remote
  terminal owners latch their deadline once; concurrent and later `close()`
  calls do not restart it. A follower can report typed `ConnectionFailed` for
  a still-pending transaction without replacing the owner's eventual result.
- The 8 seconds is not a hard whole-API wall-clock or native-release guarantee.
  Mandatory publication, no-post-terminal-message and accounting barriers are
  elapsed-accounted but not abandoned on expiry; dispatcher scheduling and
  inline host callbacks cannot be preempted. Cleanup owns raw close and file
  terminalization even when no observation allowance remains. Late work stays
  owned, a raw close is never retried concurrently, and timeout never proves
  a socket, cipher state or non-cooperative worker was actually released.

## Authenticated protocol v2

- Default handshake: `Noise_XX_25519_ChaChaPoly_SHA256`, rejecting all 14
  RFC 7748 low-order X25519 points and any all-zero Diffie-Hellman output.
- **Pipelined `-1 RTT` handshake (`0.9.0`)**: initiators coalesce
  `[initiatorPreface (16 B) | Noise Msg 1 frame (34 B)]` into one 50-byte
  initial write. Msg 1 carries only the initiator's ephemeral public key; the
  initiator never reveals its static key or `AppId` before validating
  `responderPreface` and authorizing the responder's static key. Responders
  validate `initiatorPreface` before creating Noise state, running X25519, or
  emitting any bytes, and coalesce
  `[responderPreface (16 B) | Noise Msg 2 frame (98 B)]` into a single
  114-byte write when Msg 1 is already buffered (falling back to sending
  `responderPreface` first if Msg 1 arrives later so sequential or fragmented
  peers never deadlock).
- **Unconditional periodic Noise Rev. 34 §11.3 `Rekey()` (`0.9.0`)**: every
  `65,536` encrypted transport records per direction
  (`NOISE_TRANSPORT_REKEY_INTERVAL_RECORDS = 65_536`, bounding each transport
  key to at most 1 GiB of plaintext at 16 KiB/record), both endpoints invoke
  Noise Rev. 34 §11.3 `Rekey()`
  (`k = ENCRYPT(k, maxnonce = 2^64 - 1, ad = empty, plaintext = zeros_32)[:32]`)
  while leaving the monotonic record nonce unchanged so `(k, n)` can never
  repeat. Because pre-`0.9.0` peers do not perform periodic `Rekey()`, **both
  endpoints must run `0.9.0` for `secure-v2` wire interoperability**.
- Persistent X25519 identity is AppId-bound; discovered names and TXT values
  are never identity proof.
- `MessageId.random` and session/protocol randomness are backed by the platform
  CSPRNG (`PlatformSecureRandom`: `java.security.SecureRandom` on JVM/Android
  and `SecRandomCopyBytes` on iOS).
- The authenticated message envelope binds protocol version, message type,
  sender/recipient identity context, message identifier, sequence/replay data,
  content length, and digest using a canonical encoding inside the secure
  record layer.
- Authentication, envelope validation, replay checks, and version negotiation
  fail closed. There is no automatic downgrade to plaintext protocol v1.
- `_p2pkit2._tcp` is the secure-v2 discovery namespace. Deprecated plaintext
  v1 uses `_p2pkit._tcp` and is isolated.

## Error handling

Use the [error and recovery guide](../guides/error-handling.md) for typed
operation failures, file-transfer dispositions, local-identity recovery, and
provisioning results. Cancellation, terminal disposal, and security rejection
are not blanket-retry signals.

### Swift error handling

With `Foundation` and `P2pKitShared` imported, a caught Swift `Error` can recover
the original Kotlin subtype through the existing nullable bridge property:

```swift
let typed = (error as NSError).kotlinException as? P2pError // inside catch
if let file = typed as? P2pError.FileTransferFailed {
    // Inspect file.kind, file.phase, file.retryability and file.transferId.
    // Keep this object if its diagnostic cause is needed; do not copy it.
    _ = (file.kind, file.phase, file.retryability, file.transferId)
}
if let identity = typed as? P2pError.LocalIdentityUnavailable {
    // Inspect identity.kind and identity.recovery; never reset automatically.
    _ = (identity.kind, identity.recovery)
}
```

Only `FileTransferFailed` has `retryability`: `.retrySameSession` permits a new
transfer after the condition clears on a still-connected session;
`.retryNewSession` needs a newly usable authorized session first;
`.retryAfterUserAction` waits for that action; `.notRetryable` does not authorize
an automatic retry. Failed handles never resume. Local identity recovery uses
its separate enum; explicit reset changes identity and requires trusted re-pinning.
Use the [complete Swift recipe and recovery tables](../guides/error-handling.md#swift-recover-the-original-kotlin-error)
and [reference sample helper](../../samples/iosApp/SampleP2pError.swift).

`connect` documents nine operational variants: `NoTransportAvailable`,
`TransportStartFailed`, `ConnectionFailed`, `SecurityConfigurationInvalid`,
`HandshakeRejected`, `AuthenticationFailed`, `AuthorizationRejected`,
`AuthenticatedIdentityMismatch`, and `VersionMismatch`; using a stopped kit
can instead throw lifecycle-misuse `IllegalStateException`. Not every caught
error is P2pError. Preserve the original error when unhandled, including
cancellation; never infer type/retry policy from localized text or a nested cause.
`FileTransferState.Failed.error` is already typed and needs no NSError round trip.
The published throws annotations/API are unchanged; actual generated-header and
native throwing-call tests are required evidence, not a source-only `try` check.

## File transfer

- Incoming offers remain in `pendingFileOffers` until accepted, rejected,
  cancelled, expired, or cleaned up by lifecycle limits.
- Transfer failures use structured `FileTransferFailed` categories suitable for
  Kotlin, Java, and Swift mapping. On Java, `getKind()`, `getPhase()`,
  `getRetryability()` and `getTransferId()` are ordinary callable getters;
  this narrow mapping contract does not promise a complete Java SDK. See
  [consumer-language and Java interop limits](../compatibility.md#consumer-languages-and-java-interop).
- The sender hashes the exact prepared byte snapshot before transfer. The
  negotiated `file-commit-sha256-v1` flow transmits length and SHA-256, streams
  bounded chunks, verifies at the receiver, flushes and atomically commits the
  destination, then sends the commit acknowledgement. JVM destinations fsync
  file content and atomically rename it. POSIX JVM hosts additionally fsync the
  parent directory; the public JDK exposes no equivalent directory barrier on
  Windows, so that platform cannot guarantee the rename survives sudden power
  loss.
- Built-in JVM/Android destinations create no staging file until `openSink`.
  During receipt, unverified content is stored in a randomly named
  `.p2pkit-*.part` **sibling** of the target to preserve same-filesystem atomic
  publication. JVM POSIX staging is created with `0600` permissions; other
  filesystems use JDK temporary-file defaults and the parent's access policy.
  Android requests `0600` before opening the payload stream and fails if that
  permission operation fails. Choose a trusted, application-controlled directory
  with effective access restrictions; Android internal app storage is preferred
  when external storage does not enforce the required permissions. Same-user
  indexers, backup agents and cloud-sync clients can still read partial content:
  a hidden name or owner-only mode is **not** a backup/sync exclusion. Avoid
  watched/synced destinations when premature consumption is unacceptable.
  Crashes after opening may leave staging files; reconcile only files the
  application can establish it owns, not arbitrary prefix matches.
- For authenticated SDK sessions, JVM/Android `sendFile(File[, mimeType])` and
  iOS `sendFile(filePath[, mimeType])` retain no descriptor while an offer is
  pending. After acceptance they recheck the reopened descriptor's length and
  SHA-256 before sending any payload, then rewind that same descriptor for
  streaming. This adds a full read within the source-open `offerTimeoutMillis`
  budget. It is not an immutable snapshot: in-place edits after verification can
  be transmitted before the streaming digest check rejects them. Keep sources
  immutable when disclosure of concurrent edits is unacceptable. On iOS,
  `durableFileDestination` (including the 3-argument app-owned
  `stagingDirectoryPath` overload) stages with `O_CREAT | O_EXCL | O_NOFOLLOW`
  (`0600`), flushes with `F_FULLFSYNC` (falling back to `fsync`), atomically
  renames, and fsyncs parent/staging directories.
- Duplicate/retry handling is transfer-ID based and must not create multiple
  committed outputs. SHA-256 detects corruption but is not authentication; the
  authenticated-v2 transport supplies authenticity.

## Operational limits

The [operational limits reference](../reference/limits.md) records current
values, source locations, scope and observable consequences for admission,
message/framing/reassembly, receive backlog, discovery and lifecycle deadlines.
It also distinguishes public configuration from internal policy. These bounds
do not promise a supported mesh size, total heap ceiling, hard whole-API shutdown
deadline or acknowledgement of remote application processing. The session's
aggregate controlled-wait policy is defined above; it is not a kit-wide stop
budget.

## Compatibility

Published releases (`0.7.0-rc2` through `0.8.0-rc16`) and their tags,
coordinates, artifacts, ABI baselines, and wire protocols are immutable.
`0.9.0` introduces intentional Owner-approved `secure-v2` wire-level upgrades
(pipelined `-1 RTT` handshakes and unconditional 65,536-record periodic Noise
`Rekey()`) requiring `0.9.0` on both endpoints for wire interoperability.
See [compatibility](../compatibility.md) and the
[0.8.x-to-0.9.0 migration guide](../guides/migrating-to-0.9.md).
