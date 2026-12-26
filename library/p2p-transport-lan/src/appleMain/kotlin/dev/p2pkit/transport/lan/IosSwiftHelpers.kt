package dev.p2pkit.transport.lan

import dev.p2pkit.core.FeatureState
import dev.p2pkit.core.NetworkPathStatus
import dev.p2pkit.core.P2pKit
import dev.p2pkit.core.P2pSession
import dev.p2pkit.core.P2pState
import dev.p2pkit.core.Peer
import dev.p2pkit.core.transfer.P2pFileOffer
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

/**
 * Swift-friendly snapshot accessors for the kit's reactive state.
 *
 * **Why:** Kotlin/Native erases generic type arguments when crossing the
 * ObjC bridge for `id`-typed properties. `kit.peers.value` (a
 * `StateFlow<List<Peer>>`) is exposed to Swift as `Any?`, requiring an
 * unchecked runtime cast at every call site.
 *
 * These extension functions return a concrete `List<T>`. Direct function
 * return types are not generic-erased; Kotlin/Native bridges `List<T>`
 * to `NSArray<T *>`, which Swift consumes as `[T]` without any cast
 * gymnastics. Use these from Swift for every poll/refresh:
 *
 * ```swift
 * let peers: [Peer] = IosSwiftHelpersKt.peersSnapshot(kit)
 * let sessions: [P2pSession] = IosSwiftHelpersKt.sessionsSnapshot(kit)
 * ```
 *
 * The helpers are pure read operations — no caching, no side effects.
 * They live in `:p2p-transport-lan`'s `appleMain` so the iOS framework
 * exports them as part of `P2pKitShared`; this avoids polluting
 * `:p2p-core`'s commonMain with iOS-shaped APIs.
 */
public fun P2pKit.peersSnapshot(): List<Peer> = peers.value.toList()

public fun P2pKit.sessionsSnapshot(): List<P2pSession> = sessions.value.toList()

/**
 * Swift-friendly snapshot of [P2pSession.pendingFileOffers].
 *
 * Same generic-erasure rationale as [peersSnapshot]: `session.pendingFileOffers`
 * is `StateFlow<List<P2pFileOffer>>`, whose `.value` bridges to Swift as `Any?`.
 * Returning a concrete `List<P2pFileOffer>` bridges directly to `[P2pFileOffer]`.
 */
public fun P2pSession.pendingFileOffersSnapshot(): List<P2pFileOffer> =
    pendingFileOffers.value.toList()

/**
 * Swift-friendly `ConnectionState.name`. Same generic-erasure trap as
 * [peersSnapshot]: `session.state` is `StateFlow<ConnectionState>`, and
 * reading `.value` from Swift returns `Any?` because the generic
 * argument erases to `id`. Swift then renders `"\(s.state.value)"` as
 * `"Optional(Connected)"` — the trailing `Optional(...)` wrapper makes
 * every `== "Connected"` filter in the sample fail silently, so a
 * healthy session is invisible to the Send button.
 *
 * Returning a non-nullable `String` direct from a Kotlin extension
 * function bypasses the bridge erasure entirely: Swift sees a plain
 * `String`, no Optional wrapper, no cast needed.
 */
public fun P2pSession.stateName(): String = state.value.name

/**
 * Swift-friendly stable variant name for [P2pKit.state] ([P2pState]).
 *
 * Returns `"Idle"`, `"Starting"`, `"Running"`, `"Stopping"`, `"Stopped"`, or
 * `"Failed"` (without embedding any error payload). Exported to ObjC/Swift as
 * `kitStateName` so it does not collide with `P2pSession.stateName()` on the
 * generated `IosSwiftHelpersKt` facade.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName(name = "kitStateName", swiftName = "kitStateName")
public fun P2pKit.stateName(): String = when (state.value) {
    P2pState.Idle -> "Idle"
    P2pState.Starting -> "Starting"
    P2pState.Running -> "Running"
    P2pState.Stopping -> "Stopping"
    P2pState.Stopped -> "Stopped"
    is P2pState.Failed -> "Failed"
}

/**
 * Swift-friendly stable variant name for [P2pKit.advertisingState] ([FeatureState]).
 *
 * Returns `"Idle"`, `"Starting"`, `"Active"`, `"Stopping"`,
 * `"PermissionRequired"`, `"Unsupported"`, or `"Failed"`.
 */
public fun P2pKit.advertisingStateName(): String = advertisingState.value.featureStateName()

/**
 * Swift-friendly stable variant name for [P2pKit.discoveryState] ([FeatureState]).
 *
 * Returns `"Idle"`, `"Starting"`, `"Active"`, `"Stopping"`,
 * `"PermissionRequired"`, `"Unsupported"`, or `"Failed"`.
 */
public fun P2pKit.discoveryStateName(): String = discoveryState.value.featureStateName()

/**
 * Swift-friendly stable variant name for [P2pKit.networkPathStatus] ([NetworkPathStatus]).
 *
 * Returns `"Unknown"`, `"Satisfied"`, or `"Unsatisfied"`.
 */
public fun P2pKit.networkPathStatusName(): String = when (networkPathStatus.value) {
    NetworkPathStatus.Unknown -> "Unknown"
    NetworkPathStatus.Satisfied -> "Satisfied"
    NetworkPathStatus.Unsatisfied -> "Unsatisfied"
}

private fun FeatureState.featureStateName(): String = when (this) {
    FeatureState.Idle -> "Idle"
    FeatureState.Starting -> "Starting"
    FeatureState.Active -> "Active"
    FeatureState.Stopping -> "Stopping"
    is FeatureState.PermissionRequired -> "PermissionRequired"
    is FeatureState.Unsupported -> "Unsupported"
    is FeatureState.Failed -> "Failed"
}
