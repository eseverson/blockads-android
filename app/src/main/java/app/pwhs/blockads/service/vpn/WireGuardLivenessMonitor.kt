package app.pwhs.blockads.service.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.PowerManager
import androidx.core.content.ContextCompat
import app.pwhs.blockads.data.entities.WireGuardConfig
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import timber.log.Timber

/**
 * Keeps a WireGuard session with a persistent keepalive alive across sleep and network changes. The connection
 * probe only checks the engine flag, so a tunnel whose handshakes stopped looked healthy until a manual restart.
 */
class WireGuardLivenessMonitor(
    private val context: Context,
    private val scope: CoroutineScope,
    private val lastHandshakeSec: () -> Long,
    private val bump: (forceHandshake: Boolean, resetEndpoints: Boolean) -> Boolean,
    private val isNetworkAvailable: () -> Boolean,
    private val onStalled: () -> Unit,
    private val policy: WireGuardLivenessPolicy = WireGuardLivenessPolicy(),
    private val nowSec: () -> Long = { System.currentTimeMillis() / 1000 },
    private val bumpDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : VpnEndpointWatch {
    @Volatile private var session: Job? = null
    @Volatile private var sessionStartSec = 0L
    @Volatile private var lastWakeBumpSec = 0L
    private var receiverRegistered = false

    private val wakeReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val leftIdle = intent.action == PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED &&
                context.getSystemService(PowerManager::class.java)?.isDeviceIdleMode == false
            if (intent.action == Intent.ACTION_SCREEN_ON || leftIdle) onWake(intent.action.orEmpty())
        }
    }

    override fun start(resolvedWgConfigJson: String) {
        stop()
        if (!hasKeepalive(resolvedWgConfigJson)) return
        sessionStartSec = nowSec()
        val job = SupervisorJob(scope.coroutineContext[Job])
        session = job
        registerWakeReceiver()
        CoroutineScope(scope.coroutineContext + job).launch {
            while (isActive) {
                delay(PROBE_INTERVAL_MS)
                probe()
            }
        }
    }

    override fun stop() {
        session?.cancel()
        session = null
        unregisterWakeReceiver()
    }

    /**
     * Screen on, Doze exit, or a new default network: rebind before the user's first packet finds a dead socket.
     * [resetEndpoints] (network changes) also drops a roamed peer address, such as a LAN address learned over
     * Wi-Fi that cellular can't reach; it skips the debounce so a wake bump just before can't swallow it.
     */
    fun onWake(reason: String, resetEndpoints: Boolean = false) {
        if (session?.isActive != true) return
        val now = nowSec()
        if (!resetEndpoints && now - lastWakeBumpSec < WAKE_DEBOUNCE_SEC) return
        lastWakeBumpSec = now
        val force = policy.shouldForceHandshake(now, lastHandshakeSec())
        Timber.d("WireGuard: bump on $reason (forceHandshake=$force, resetEndpoints=$resetEndpoints)")
        // Callers are main-thread callbacks; the rebind and handshake are Go socket work.
        session?.let { CoroutineScope(scope.coroutineContext + it + bumpDispatcher).launch { bump(force, resetEndpoints) } }
    }

    private fun probe() {
        if (!isNetworkAvailable()) return
        val last = lastHandshakeSec()
        when (policy.onProbe(nowSec(), last, sessionStartSec)) {
            WireGuardLivenessPolicy.Action.NONE -> Unit
            WireGuardLivenessPolicy.Action.BUMP -> {
                Timber.w("WireGuard: no handshake since $last, bumping")
                bump(true, true)
            }
            WireGuardLivenessPolicy.Action.RESTART -> {
                Timber.w("WireGuard: still no handshake since $last after a bump, restarting")
                onStalled()
            }
        }
    }

    @Synchronized
    private fun registerWakeReceiver() {
        if (receiverRegistered) return
        val filter = IntentFilter(Intent.ACTION_SCREEN_ON).apply {
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        ContextCompat.registerReceiver(context, wakeReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        receiverRegistered = true
    }

    @Synchronized
    private fun unregisterWakeReceiver() {
        if (!receiverRegistered) return
        runCatching { context.unregisterReceiver(wakeReceiver) }
        receiverRegistered = false
    }

    companion object {
        const val PROBE_INTERVAL_MS = 60_000L
        const val WAKE_DEBOUNCE_SEC = 5L

        /** Without a keepalive an idle tunnel legitimately goes minutes without a handshake. */
        internal fun hasKeepalive(resolvedWgConfigJson: String): Boolean =
            resolvedWgConfigJson.isNotEmpty() && runCatching {
                WireGuardConfig.fromJson(resolvedWgConfigJson).peers.any { (it.persistentKeepalive ?: 0) > 0 }
            }.getOrDefault(false)
    }
}
