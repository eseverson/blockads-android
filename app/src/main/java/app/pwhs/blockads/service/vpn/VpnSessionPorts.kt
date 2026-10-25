package app.pwhs.blockads.service.vpn

import android.os.ParcelFileDescriptor
import app.pwhs.blockads.service.VpnState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow

/** Process-wide VPN status, exposed to the rest of the app through AdBlockVpnService's companion. */
class VpnStatusStore {
    val state = MutableStateFlow(VpnState.STOPPED)
    var startTimestamp = 0L
    var lastStoppedTimestamp = 0L
    val privateDnsStrict = MutableStateFlow(false)
}

/** Android side effects [VpnSessionController] needs from its service. */
interface VpnSessionHost {
    fun getString(resId: Int): String
    fun enterForeground()
    fun updateNotification()
    fun showRevokedNotification()
    fun showStartFailure(result: TunnelResult)
    fun cancelWireGuardConfigIssue()
    fun showStoppedNotification()
    fun stopForeground(removeNotification: Boolean)
    fun stopSelf()
    fun refreshPrivateDnsState()
    fun broadcastWidgetUpdate()
    fun logBatteryStatus()
    fun scheduleStopFinalization(onFinalized: () -> Unit)
    fun onFullyStopped()
}

/** The Go engine as a session sees it: configure, attach to the TUN, stop. */
interface VpnSessionEngine {
    suspend fun prepareStartupConfig(): StartupConfig
    suspend fun configure(config: StartupConfig)
    fun startFilterUpdateWatcher(scope: CoroutineScope)
    /** [isCurrent] turns false once a stop supersedes the session, so the engine never takes its closed tunnel. */
    suspend fun startTunnel(
        vpnInterface: ParcelFileDescriptor,
        resolvedWgConfigJson: String,
        httpsFilteringEnabled: Boolean,
        isCurrent: () -> Boolean,
    )
    fun stop()
}

/** The parts of [VpnConnectionSupervisor] a session drives. */
interface VpnNetworkWatch {
    val networkAvailableFlow: SharedFlow<Unit>
    fun startNetworkMonitoring()
    fun stopNetworkMonitoring()
    fun isNetworkAvailable(): Boolean
    fun cancelNetworkSwitch()
    fun startPeriodicMonitoring()
    fun stopPeriodicMonitoring()
}

/** Re-resolution of the running WireGuard endpoints while a session is up. */
interface VpnEndpointWatch {
    fun start(resolvedWgConfigJson: String)
    fun stop()
}

/** Fans one session's WireGuard start and stop out to several watchers. */
class VpnEndpointWatches(private vararg val watches: VpnEndpointWatch) : VpnEndpointWatch {
    override fun start(resolvedWgConfigJson: String) = watches.forEach { it.start(resolvedWgConfigJson) }
    override fun stop() = watches.forEach { it.stop() }
}
