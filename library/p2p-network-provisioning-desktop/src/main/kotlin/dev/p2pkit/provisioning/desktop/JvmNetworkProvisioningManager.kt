package dev.p2pkit.provisioning.desktop

import dev.p2pkit.core.ExperimentalP2pApi
import dev.p2pkit.core.NetworkProvisioningError
import dev.p2pkit.core.P2pLogger
import dev.p2pkit.core.Peer
import dev.p2pkit.core.PeerFingerprint
import dev.p2pkit.core.provisioning.JoinNetworkResult
import dev.p2pkit.core.provisioning.LocalNetworkConfig
import dev.p2pkit.core.provisioning.LocalNetworkResult
import dev.p2pkit.core.provisioning.ManualConnectionInfo
import dev.p2pkit.core.provisioning.ManualPeerRegistrar
import dev.p2pkit.core.provisioning.NetworkProvisioningEvent
import dev.p2pkit.core.provisioning.NetworkProvisioningManager
import dev.p2pkit.core.provisioning.NetworkProvisioningState
import dev.p2pkit.core.provisioning.NetworkState
import dev.p2pkit.core.provisioning.ProvisioningContext
import dev.p2pkit.core.provisioning.WifiCredentials
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.SocketException
import java.util.Collections
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * JVM desktop implementation of [NetworkProvisioningManager].
 *
 * JVM cannot host a Wi-Fi hotspot or programmatically join a Wi-Fi network —
 * those are Android-only capabilities. This manager surfaces those
 * limitations via `Unsupported` results, but does implement the
 * **manual-IP fallback** path: [getManualConnectionInfo] returns the local
 * non-loopback addresses and the LAN transport's TCP port so the user can
 * exchange a `host:port` out-of-band when mDNS is blocked, and
 * [createManualPeer] registers that pair as a synthetic peer the kit can
 * dial via the normal `connect(peer)` API.
 *
 * Network state ([networkState]) is polled from active `NetworkInterface`
 * instances every 5 s. JVM cannot reliably distinguish Wi-Fi from Ethernet
 * across all OS families, so we report [NetworkState.ConnectedToWifi] when
 * usable non-loopback addresses are present and [NetworkState.NoNetwork]
 * otherwise. Down, virtual, and link-local candidates are excluded; private
 * LAN addresses are ranked first. The SSID is always reported as `null`.
 * A failed scan reports [NetworkState.Unknown] and keeps retrying. Three
 * consecutive failures emit one [NetworkProvisioningEvent.Failed] and one
 * warning with the cause; a successful scan rearms that diagnostic. This
 * does not terminally fail the manager or turn ordinary cancellation into
 * a poll failure.
 */
@OptIn(ExperimentalP2pApi::class)
public class JvmNetworkProvisioningManager private constructor(
    private val ctx: ProvisioningContext,
    pollIntervalMillisInput: Long,
    private val addressScanner: NetworkAddressScanner,
    private val dispatcher: CoroutineDispatcher
) : NetworkProvisioningManager {

    private val pollIntervalMillis: Long = pollIntervalMillisInput.also {
        require(it > 0) { "pollIntervalMillis must be positive" }
    }

    /**
     * Creates the desktop provisioning sidecar. Polling must be positive so
     * the background loop cannot become a busy-spin or silently disable
     * cancellation fairness.
     */
    public constructor(
        ctx: ProvisioningContext,
        pollIntervalMillis: Long = DEFAULT_POLL_INTERVAL_MS
    ) : this(ctx, pollIntervalMillis, NetworkAddressScanner { collectNonLoopbackAddresses() }, Dispatchers.IO)

    /** Host-test seam for deterministic address/fatal-error coverage. */
    internal constructor(
        ctx: ProvisioningContext,
        pollIntervalMillis: Long,
        addressScanner: () -> List<String>,
        dispatcher: CoroutineDispatcher = Dispatchers.IO
    ) : this(ctx, pollIntervalMillis, NetworkAddressScanner(addressScanner), dispatcher)

    private val scopeJob = SupervisorJob(parent = ctx.parentJob)
    private val scope = CoroutineScope(dispatcher + scopeJob)
    private val lifecycleLock = Any()
    private var closeAttempt: CompletableDeferred<Throwable?>? = null
    private var closeSucceeded = false

    @Volatile
    private var closed: Boolean = false

    private val _state = MutableStateFlow<NetworkProvisioningState>(NetworkProvisioningState.Idle)
    override val state: StateFlow<NetworkProvisioningState> = _state.asStateFlow()

    private val _networkState = MutableStateFlow<NetworkState>(NetworkState.Unknown)
    override val networkState: StateFlow<NetworkState> = _networkState.asStateFlow()

    private val _events = MutableSharedFlow<NetworkProvisioningEvent>(
        replay = 0,
        extraBufferCapacity = 16,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    override val events: Flow<NetworkProvisioningEvent> = _events.asSharedFlow()

    init {
        scopeJob.invokeOnCompletion { finishClose() }
        // A public-coroutines cancellation observer begins the transition
        // while other owned children may still be inside non-cooperative I/O.
        // Completion alone is too late to represent that interval.
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                awaitCancellation()
            } finally {
                beginClose()
            }
        }
        scope.launch { pollNetworkLoop() }
    }

    override suspend fun startLocalNetwork(config: LocalNetworkConfig): LocalNetworkResult =
        runManagerOperation(::closedLocalNetworkResult) {
            if (isClosingOrClosed()) closedLocalNetworkResult()
            else LocalNetworkResult.Unsupported(
                "JVM desktop cannot host Wi-Fi hotspots; use Android for hosting."
            )
        }

    override suspend fun stopLocalNetwork(): Unit = runManagerOperation({}) {
        // No-op: nothing to stop on JVM.
    }

    override suspend fun joinLocalNetwork(credentials: WifiCredentials): JoinNetworkResult =
        runManagerOperation(::closedJoinNetworkResult) {
            if (isClosingOrClosed()) closedJoinNetworkResult()
            else JoinNetworkResult.Unsupported(
                "JVM desktop cannot programmatically join Wi-Fi networks; the user must use the OS network UI."
            )
        }

    override suspend fun getManualConnectionInfo(): ManualConnectionInfo? =
        runManagerOperation({ throw NetworkProvisioningError.ManagerClosed() }) {
            ensureOpen()
            val port = ctx.lanTcpPort() ?: return@runManagerOperation null
            val ips = withContext(dispatcher) { addressScanner.scan() }
            ensureOpen()
            if (ips.isEmpty()) return@runManagerOperation null
            ManualConnectionInfo(
                hostAddresses = ips,
                port = port,
                appId = ctx.appId,
                peerId = ctx.localPeerId,
                deviceName = ctx.localDeviceName,
                fingerprint = ctx.localFingerprint,
                pairingQr = ctx.localPairingQr
            )
        }

    @ExperimentalP2pApi
    @Deprecated(
        message = "Secure manual-IP connections require an expected fingerprint. Use the fingerprint overload.",
        replaceWith = ReplaceWith("createManualPeer(host, port, expectedFingerprint)")
    )
    override suspend fun createManualPeer(host: String, port: Int): Peer =
        runManagerOperation({ throw NetworkProvisioningError.ManagerClosed() }) {
            ensureOpen()
            ctx.logger.info("provisioning: createManualPeer")
            ctx.manualPeerRegistrar.registerManualPeer(host = host, port = port)
        }

    @ExperimentalP2pApi
    override suspend fun createManualPeer(
        host: String,
        port: Int,
        expectedFingerprint: PeerFingerprint
    ): Peer = runManagerOperation({ throw NetworkProvisioningError.ManagerClosed() }) {
        ensureOpen()
        ctx.logger.info("provisioning: createManualPeer with authenticated pin")
        ctx.manualPeerRegistrar.registerManualPeer(
            host = host,
            port = port,
            expectedFingerprint = expectedFingerprint
        )
    }

    /**
     * Terminally cancel owned operations and wait up to five seconds per close
     * attempt. Concurrent callers share that attempt and its result. A timed-out
     * native call is not interrupted or detached: its job remains owned, later
     * publications are suppressed, and another [close] can retry the join.
     * [NetworkProvisioningError.CleanupFailed] is reported after terminal state
     * is published. [NetworkProvisioningState.Closing] is transient; StateFlow
     * collectors are not guaranteed to observe every intermediate state.
     */
    override suspend fun close(): Unit = withContext(NonCancellable) {
        val acquired = withLifecycleLock {
            if (closeSucceeded) {
                null
            } else {
                val current = closeAttempt
                if (current != null && !current.isCompleted) {
                    current to false
                } else {
                    CompletableDeferred<Throwable?>().also { closeAttempt = it } to true
                }
            }
        } ?: return@withContext
        val (attempt, ownsAttempt) = acquired
        if (ownsAttempt) {
            val failure = try {
                beginClose()
                val joined = withTimeoutOrNull(PROVISIONING_CLOSE_TIMEOUT_MS) {
                    scopeJob.cancelAndJoin()
                    true
                } ?: false
                if (joined) null else NetworkProvisioningError.CleanupFailed(
                    "provisioning work did not stop within ${PROVISIONING_CLOSE_TIMEOUT_MS}ms; " +
                        "ownership retained for a later close retry"
                )
            } catch (failure: Throwable) {
                failure
            } finally {
                finishClose()
            }
            withLifecycleLock {
                if (failure == null) closeSucceeded = true
            }
            attempt.complete(failure)
        }
        attempt.await()?.let { throw it }
    }

    private fun beginClose() = withLifecycleLock {
        if (!closed) {
            closed = true
            _networkState.value = NetworkState.Unknown
            _state.value = NetworkProvisioningState.Closing
        }
    }

    private fun finishClose() = withLifecycleLock {
        if (!closed) {
            closed = true
            _state.value = NetworkProvisioningState.Closing
        }
        _networkState.value = NetworkState.Unknown
        _state.value = NetworkProvisioningState.Closed
    }

    private inline fun <T> withLifecycleLock(block: () -> T): T = synchronized(lifecycleLock, block)

    private inline fun commitIfOpen(block: () -> Unit): Boolean = withLifecycleLock {
        if (isClosingOrClosed()) false else {
            block()
            true
        }
    }

    private fun ensureOpen() {
        if (isClosingOrClosed()) throw NetworkProvisioningError.ManagerClosed()
    }

    private fun isClosingOrClosed(): Boolean = closed || !scopeJob.isActive

    private fun closedLocalNetworkResult(): LocalNetworkResult = LocalNetworkResult.Failed(
        NetworkProvisioningError.ManagerClosed()
    )

    private fun closedJoinNetworkResult(): JoinNetworkResult = JoinNetworkResult.Failed(
        NetworkProvisioningError.ManagerClosed()
    )

    /** Tracks the complete API call as manager-owned work until result delivery. */
    private suspend fun <T> runManagerOperation(
        closedResult: () -> T,
        block: suspend () -> T
    ): T {
        val operation = scope.async { block() }
        return try {
            operation.await()
        } catch (e: CancellationException) {
            withContext(NonCancellable) { operation.cancelAndJoin() }
            if (isClosingOrClosed()) closedResult() else throw e
        }
    }

    // --- internals --------------------------------------------------------

    private suspend fun pollNetworkLoop() {
        var consecutiveFailures = 0
        while (scope.isActive) {
            try {
                val ips = addressScanner.scan()
                consecutiveFailures = 0
                val snapshot = if (ips.isEmpty()) {
                    NetworkState.NoNetwork
                } else {
                    NetworkState.ConnectedToWifi(ssid = null, localIpAddresses = ips)
                }
                if (!commitIfOpen { _networkState.value = snapshot }) return
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                var debug = false
                var warn = false
                if (!commitIfOpen {
                        _networkState.value = NetworkState.Unknown
                        // Saturate at the threshold and publish at most once
                        // per failure streak, while terminal admission is held.
                        if (consecutiveFailures < POLL_FAILURE_THRESHOLD) {
                            consecutiveFailures += 1
                            debug = consecutiveFailures == 1
                            warn = consecutiveFailures == POLL_FAILURE_THRESHOLD
                            if (warn) {
                                _events.tryEmit(
                                    NetworkProvisioningEvent.Failed(NetworkProvisioningError.PlatformError(e))
                                )
                            }
                        }
                    }
                ) return
                // A host logger is outside the lifecycle lock. Its documented
                // nonblocking contract still applies during cancellation.
                if (debug) ctx.logger.debug("provisioning: network address poll failed; retrying")
                if (warn) ctx.logger.warn("provisioning: network address polling failed repeatedly; retrying", e)
            }
            delay(pollIntervalMillis)
        }
    }

    private companion object {
        // Already emitted as a public JVM field in RC2/RC3 despite this private
        // companion. The supplemental constant ABI/publication guards retain it;
        // do not remove it or use this visibility pattern for new internal values.
        const val DEFAULT_POLL_INTERVAL_MS: Long = 5_000
    }
}

internal fun interface NetworkAddressScanner {
    fun scan(): List<String>
}

/**
 * Collects addresses from active, non-virtual interfaces. Java does not
 * expose a portable default-route API, so the scan uses interface liveness
 * and address-family characteristics rather than claiming every stale
 * address as Wi-Fi. Socket failures are recoverable; fatal Errors and
 * cancellation are deliberately allowed to propagate.
 */
internal fun collectNonLoopbackAddresses(): List<String> {
    val interfaces = try {
        NetworkInterface.getNetworkInterfaces()?.asSequence().orEmpty()
    } catch (e: SocketException) {
        throw e
    }
    val candidates = mutableListOf<NetworkAddressCandidate>()
    for (nif in interfaces) {
        val active = try {
            nif.isUp && !nif.isLoopback && !nif.isVirtual && !nif.isPointToPoint &&
                !isExcludedDesktopProvisioningInterface(nif.name.orEmpty(), nif.displayName.orEmpty())
        } catch (e: SocketException) {
            continue
        }
        if (!active) continue
        val addresses = try {
            Collections.list(nif.inetAddresses)
        } catch (e: SocketException) {
            continue
        }
        for (addr in addresses) {
            toNetworkAddressCandidate(addr)?.let { candidates += it }
        }
    }
    return selectUsableNetworkAddresses(candidates)
}

internal fun isExcludedDesktopProvisioningInterface(name: String, displayName: String = ""): Boolean {
    val normalizedName = name.lowercase()
    if (EXCLUDED_DESKTOP_INTERFACE_PREFIXES.any(normalizedName::startsWith)) return true
    val normalizedDisplay = displayName.lowercase()
    return EXCLUDED_DESKTOP_DISPLAY_MARKERS.any(normalizedDisplay::contains)
}

private val EXCLUDED_DESKTOP_INTERFACE_PREFIXES: List<String> = listOf(
    "utun", "tun", "tap", "ppp", "ipsec", "awdl", "llw", "anpi",
    "docker", "br-", "virbr", "veth", "podman", "cni", "flannel", "calico",
    "vboxnet", "vmnet", "wg", "tailscale", "zt", "lo"
)

private val EXCLUDED_DESKTOP_DISPLAY_MARKERS: List<String> = listOf(
    "vethernet", "hyper-v virtual ethernet", "hyper-v virtual switch",
    "wsl", "docker", "vmware virtual ethernet", "virtualbox host-only",
    "tailscale", "wireguard", "tap-windows", "wintun", "loopback"
)

internal fun toNetworkAddressCandidate(addr: InetAddress): NetworkAddressCandidate? {
    if (addr.isLoopbackAddress || addr.isAnyLocalAddress || addr.isMulticastAddress) return null
    val host = addr.hostAddress ?: return null
    return when (addr) {
        is Inet4Address -> NetworkAddressCandidate(
            hostAddress = host,
            interfaceActive = true,
            linkLocal = addr.isLinkLocalAddress,
            siteLocal = addr.isSiteLocalAddress
        )
        is Inet6Address -> {
            if (addr.isLinkLocalAddress || addr.isSiteLocalAddress) return null
            val cleanHost = host.substringBefore('%')
            if (cleanHost.isBlank()) return null
            NetworkAddressCandidate(
                hostAddress = cleanHost,
                interfaceActive = true,
                linkLocal = false,
                siteLocal = isIpv6UniqueLocal(addr)
            )
        }
        else -> null
    }
}

private fun isIpv6UniqueLocal(addr: Inet6Address): Boolean {
    val bytes = addr.address
    return bytes.size == 16 && (bytes[0].toInt() and 0xFE) == 0xFC
}

internal data class NetworkAddressCandidate(
    val hostAddress: String,
    val interfaceActive: Boolean,
    val linkLocal: Boolean,
    val siteLocal: Boolean
)

/** Removes stale/ineligible candidates and prefers private LAN addresses. */
internal fun selectUsableNetworkAddresses(
    candidates: List<NetworkAddressCandidate>
): List<String> = candidates.asSequence()
    .filter { it.interfaceActive && !it.linkLocal }
    .distinctBy { it.hostAddress }
    .sortedWith(compareByDescending<NetworkAddressCandidate> { it.siteLocal })
    .map { it.hostAddress }
    .toList()

private const val POLL_FAILURE_THRESHOLD = 3

private const val PROVISIONING_CLOSE_TIMEOUT_MS = 5_000L
