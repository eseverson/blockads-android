package app.pwhs.blockads.service.vpn

import android.os.SystemClock
import app.pwhs.blockads.data.entities.WireGuardConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import timber.log.Timber
import java.net.InetAddress

/**
 * Re-resolves WireGuard endpoint hostnames while the tunnel is up. wireguard-go only sees the IP resolved at connect,
 * so a server that moves (a DDNS host getting a new WAN IP) silently kills the tunnel until it restarts.
 */
class WireGuardEndpointWatcher(
    private val scope: CoroutineScope,
    private val configuredJson: suspend () -> String?,
    private val onStale: () -> Unit,
    private val resolve: (String) -> List<String> = { host ->
        InetAddress.getAllByName(host).mapNotNull { it.hostAddress }
    },
    private val now: () -> Long = SystemClock::elapsedRealtime,
) : VpnEndpointWatch {
    @Volatile private var session: Job? = null
    @Volatile private var inUseJson = ""
    private val checkLock = Mutex()
    @Volatile private var lastRestartAt: Long? = null

    override fun start(resolvedWgConfigJson: String) {
        stop()
        inUseJson = resolvedWgConfigJson
        val job = SupervisorJob(scope.coroutineContext[Job])
        session = job
        CoroutineScope(scope.coroutineContext + job).launch {
            while (isActive) {
                delay(CHECK_INTERVAL_MS)
                check()
            }
        }
    }

    override fun stop() {
        session?.cancel()
        session = null
    }

    /** The underlying network changed, which is when a moved server is most likely to surface; check once DNS settles. */
    fun checkSoon() {
        val job = session?.takeIf { it.isActive } ?: return
        CoroutineScope(scope.coroutineContext + job).launch {
            delay(NETWORK_SETTLE_MS)
            check()
        }
    }

    private suspend fun check() = checkLock.withLock {
        val inUse = inUseJson.takeIf { it.isNotEmpty() } ?: return@withLock
        val configured = configuredJson() ?: return@withLock
        val stale = try {
            staleWireGuardEndpoints(WireGuardConfig.fromJson(configured), WireGuardConfig.fromJson(inUse), resolve)
        } catch (e: Exception) {
            Timber.w(e, "WireGuard: endpoint re-resolve check failed")
            return@withLock
        }
        if (stale.isEmpty()) return@withLock

        // DNS answers that flip between disjoint address sets would otherwise restart the tunnel on every check.
        val last = lastRestartAt
        if (last != null && now() - last < RESTART_COOLDOWN_MS) {
            Timber.w("WireGuard: endpoint moved again within the cooldown, not restarting: ${stale.joinToString()}")
            return@withLock
        }
        Timber.w("WireGuard: endpoint moved, restarting to re-resolve: ${stale.joinToString()}")
        lastRestartAt = now()
        onStale()
    }

    companion object {
        const val CHECK_INTERVAL_MS = 60_000L
        const val NETWORK_SETTLE_MS = 3_000L
        const val RESTART_COOLDOWN_MS = 5 * 60_000L
    }
}

/**
 * Describes each hostname endpoint in [configured] whose running address in [inUse] (matched by public key) is no
 * longer among the name's records. A failed or empty lookup is not stale: it is common just after a network switch.
 */
internal fun staleWireGuardEndpoints(
    configured: WireGuardConfig,
    inUse: WireGuardConfig,
    resolve: (String) -> List<String>,
): List<String> {
    val inUseByKey = inUse.peers.associateBy { it.publicKey }
    return configured.peers.mapNotNull { peer ->
        val endpoint = peer.endpoint ?: return@mapNotNull null
        val host = endpointHostname(endpoint) ?: return@mapNotNull null
        val current = inUseByKey[peer.publicKey]?.endpoint?.substringBeforeLast(':') ?: return@mapNotNull null
        val addresses = try {
            resolve(host)
        } catch (_: Exception) {
            return@mapNotNull null
        }
        if (addresses.isEmpty() || current in addresses) null else "$endpoint was $current, now $addresses"
    }
}

/** The hostname of a `host:port` endpoint, or null for an IP literal, which has nothing to re-resolve. */
private fun endpointHostname(endpoint: String): String? {
    val host = endpoint.substringBeforeLast(':', missingDelimiterValue = "")
    if (host.isEmpty() || host.startsWith('[') || ':' in host) return null
    if (host.all { it.isDigit() || it == '.' }) return null
    return host
}
