package app.pwhs.blockads.service.vpn

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import app.pwhs.blockads.R
import app.pwhs.blockads.data.dao.DnsLogDao
import app.pwhs.blockads.data.datastore.AppPreferences
import app.pwhs.blockads.service.FirewallManager
import app.pwhs.blockads.service.VpnRetryManager
import app.pwhs.blockads.service.VpnState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import timber.log.Timber
import java.util.concurrent.atomic.AtomicLong

/**
 * The VPN session state machine: start job with its establish/retry loop, stop, restart and revoke.
 * AdBlockVpnService is a thin shell that forwards its lifecycle here.
 */
class VpnSessionController(
    private val scope: CoroutineScope,
    private val status: VpnStatusStore,
    private val host: VpnSessionHost,
    private val engine: VpnSessionEngine,
    private val network: VpnNetworkWatch,
    private val appPrefs: AppPreferences,
    private val dnsLogDao: DnsLogDao,
    private val nextMilestoneThreshold: (Long) -> Long?,
    private val establishTunnel: (Set<String>) -> TunnelResult,
    private val clock: () -> Long = System::currentTimeMillis,
    private val elapsedRealtime: () -> Long = SystemClock::elapsedRealtime,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val mainDispatcher: CoroutineDispatcher = Dispatchers.Main,
) {

    companion object {
        private const val RESTART_CLEANUP_DELAY_MS = 1000L
        private const val GO_STOP_TIMEOUT_MS = 300L
    }

    val retryManager = VpnRetryManager(maxRetries = 5, maxDelayMs = 60000L)

    /**
     * Guards [sessionId], [vpnInterface] and the state transitions that depend on them. Every start, stop, revoke,
     * restart teardown and destroy takes a new id, so a start job that lost a race sees it is stale and backs out.
     */
    private val lock = Any()
    private var sessionId = 0L
    @Volatile private var vpnInterface: ParcelFileDescriptor? = null
    @Volatile private var startJob: Job? = null
    @Volatile private var restartJob: Job? = null
    @Volatile private var stopJob: Job? = null
    @Volatile private var resolvedWgConfigJson: String = ""
    var vpnStartTime: Long = 0L
        private set
    @Volatile var todayBlockedCount: Int = 0
    private val allTimeBlockedCount = AtomicLong(0)
    @Volatile private var nextMilestone: Long? = null
    @Volatile var isReconnecting = false
        private set
    @Volatile var isPhysicalNetworkLost = false
        private set
    @Volatile var connectingPhase: String = ""
    @Volatile var firewallManager: FirewallManager? = null
        private set

    val state: VpnState get() = status.state.value
    val isRunning: Boolean get() = state == VpnState.RUNNING
    val isConnecting: Boolean get() = state == VpnState.STARTING
    val isRestarting: Boolean get() = state == VpnState.RESTARTING
    val isStopping: Boolean get() = state == VpnState.STOPPING

    /** Supervisor-driven start after a network switch or auto-reconnect. */
    fun startFromSupervisor() {
        if (status.state.value == VpnState.STOPPING) return
        retryManager.reset()
        start()
        isReconnecting = false
    }

    fun onPhysicalNetworkLostChanged(lost: Boolean) {
        if (status.state.value == VpnState.STOPPING) return
        if (isPhysicalNetworkLost != lost) {
            isPhysicalNetworkLost = lost
            host.updateNotification()
        }
    }

    fun restart() {
        if (status.state.value == VpnState.RESTARTING) return
        val s = status.state.value
        if (s != VpnState.RUNNING && s != VpnState.STARTING) return

        Timber.d("Restarting VPN to apply new settings")
        restartJob?.cancel()
        restartJob = scope.launch(ioDispatcher) {
            val id = tearDownForRestart()
            retryManager.reset()
            delay(RESTART_CLEANUP_DELAY_MS)
            start(startedFromBoot = false, afterTeardown = id)
        }
    }

    fun start(startedFromBoot: Boolean = false) = start(startedFromBoot, afterTeardown = null)

    /** [afterTeardown]: only start if nothing has happened since the restart teardown that returned that id. */
    private fun start(startedFromBoot: Boolean, afterTeardown: Long?) {
        val id = synchronized(lock) {
            val s = status.state.value
            if (s == VpnState.RUNNING || s == VpnState.STARTING) return
            if (afterTeardown != null && afterTeardown != sessionId) return
            status.state.value = VpnState.STARTING
            ++sessionId
        }

        host.enterForeground()
        network.startNetworkMonitoring()

        startJob?.cancel()
        val pendingStop = stopJob
        startJob = scope.launch {
            // A stop this start superseded still owns the old tunnel and engine; let it finish with them first.
            pendingStop?.join()
            try {
                val startupTime = clock()

                connectingPhase = host.getString(R.string.vpn_phase_loading_filters)
                host.updateNotification()

                val config = engine.prepareStartupConfig()
                firewallManager = config.firewallManager

                connectingPhase = host.getString(R.string.vpn_phase_preparing_dns)
                host.updateNotification()

                val httpsFilteringEnabled = appPrefs.getHttpsFilteringEnabledSnapshot()

                if (startedFromBoot && !network.isNetworkAvailable()) {
                    connectingPhase = host.getString(R.string.vpn_phase_waiting_network)
                    host.updateNotification()
                    Timber.d("Waiting for network before establishing VPN tunnel...")
                    network.networkAvailableFlow.first()
                    Timber.d("Network is now available, proceeding with VPN establishment")
                }

                connectingPhase = host.getString(R.string.vpn_phase_establishing)
                host.updateNotification()

                var established: TunnelResult.Success? = null
                while (isActive && established == null && retryManager.shouldRetry()) {
                    when (val tunnelRes = establishTunnel(config.whitelistedApps)) {
                        is TunnelResult.Success -> established = tunnelRes
                        is TunnelResult.PermissionRevoked -> {
                            if (stopIfCurrent(id, showStoppedNotification = false)) host.showRevokedNotification()
                            return@launch
                        }
                        is TunnelResult.InvalidWireGuardConfig -> {
                            if (stopIfCurrent(id, showStoppedNotification = false)) host.showStartFailure(tunnelRes)
                            return@launch
                        }
                        is TunnelResult.Failure -> Unit
                    }

                    if (established == null && retryManager.shouldRetry()) {
                        Timber.w("VPN establishment failed, retrying... (${retryManager.getRetryCount()}/${retryManager.getMaxRetries()})")
                        host.updateNotification()
                        retryManager.waitForRetry()
                    }
                }

                if (established == null) {
                    Timber.e("Failed to establish VPN after ${retryManager.getMaxRetries()} attempts")
                    connectingPhase = ""
                    stopIfCurrent(id)
                    return@launch
                }

                // establishTunnel blocks and ignores cancellation, so a stop can land while it runs.
                val claimed = synchronized(lock) {
                    (id == sessionId && status.state.value == VpnState.STARTING).also {
                        if (it) {
                            vpnInterface = established.vpnInterface
                            status.state.value = VpnState.RUNNING
                        }
                    }
                }
                if (!claimed) {
                    Timber.w("Start superseded by ${status.state.value} — closing the tunnel it established")
                    closeQuietly(established.vpnInterface)
                    return@launch
                }
                resolvedWgConfigJson = established.resolvedWgConfigJson
                host.cancelWireGuardConfigIssue()

                retryManager.reset()
                connectingPhase = ""
                val resumedFromReconnect = isReconnecting && vpnStartTime > 0L
                isReconnecting = false
                appPrefs.setVpnEnabled(true)

                host.refreshPrivateDnsState()
                if (!resumedFromReconnect) {
                    vpnStartTime = clock()
                }
                status.startTimestamp = vpnStartTime

                val startupElapsed = clock() - startupTime
                Timber.d("VPN startup completed in ${startupElapsed}ms")

                val cachedTotal = dnsLogDao.getBlockedCountSync().toLong()
                allTimeBlockedCount.set(cachedTotal)
                val lastMilestone = appPrefs.lastMilestoneBlocked.first()
                nextMilestone = nextMilestoneThreshold(lastMilestone)

                host.updateNotification()
                Timber.d("VPN established successfully")

                host.broadcastWidgetUpdate()
                host.logBatteryStatus()
                network.startPeriodicMonitoring()

                engine.configure(config)
                engine.startFilterUpdateWatcher(this)

                vpnInterface?.let { pfd ->
                    engine.startTunnel(pfd, resolvedWgConfigJson, httpsFilteringEnabled)
                }

            } catch (e: CancellationException) {
                Timber.d("VPN startup cancelled")
            } catch (e: WireGuardConfigException) {
                Timber.e(e, "VPN startup refused")
                connectingPhase = ""
                if (stopIfCurrent(id, showStoppedNotification = false)) {
                    host.showStartFailure(TunnelResult.InvalidWireGuardConfig(e.issue))
                }
            } catch (e: Exception) {
                Timber.e(e, "VPN startup failed")
                stopIfCurrent(id)
            }
        }
    }

    private fun isCurrent(id: Long) = synchronized(lock) { id == sessionId }

    /** Stops the session unless [id] has been superseded; returns whether it stopped. */
    private fun stopIfCurrent(id: Long, showStoppedNotification: Boolean = true): Boolean {
        if (!isCurrent(id)) return false
        stop(showStoppedNotification)
        return true
    }

    fun stop(
        showStoppedNotification: Boolean = true,
        onStopped: (() -> Unit)? = null,
    ) {
        val tunnel = synchronized(lock) {
            sessionId++
            status.state.value = VpnState.STOPPING
            vpnInterface.also { vpnInterface = null }
        }
        startJob?.cancel()
        startJob = null
        restartJob?.cancel()
        restartJob = null
        isReconnecting = false
        isPhysicalNetworkLost = false
        network.cancelNetworkSwitch()
        status.startTimestamp = 0L

        host.updateNotification()
        network.stopNetworkMonitoring()
        network.stopPeriodicMonitoring()

        stopJob = scope.launch(ioDispatcher) {
            appPrefs.setVpnEnabled(false)
            closeQuietly(tunnel)

            val goStop = scope.launch(NonCancellable + ioDispatcher) { engine.stop() }
            if (withTimeoutOrNull(GO_STOP_TIMEOUT_MS) { goStop.join() } == null) {
                Timber.w("Go tunnel stop still running after ${GO_STOP_TIMEOUT_MS}ms — finishing shutdown anyway")
            }

            withContext(mainDispatcher) {
                if (status.state.value != VpnState.STOPPING) {
                    Timber.w("Shutdown superseded by ${status.state.value} — leaving the new session alone")
                    return@withContext
                }
                host.stopForeground(removeNotification = true)
                if (showStoppedNotification) {
                    host.showStoppedNotification()
                }
                onStopped?.invoke()
                // Before stopSelf: its onDestroy cancels this scope before the coroutine can resume.
                scheduleStopFinalization()
                host.stopSelf()
                Timber.d("VPN service stopSelf called, waiting for OS transport teardown")
            }
        }
    }

    /** Moves STOPPING to STOPPED once the OS drops the transport. Idempotent; runs outside the session scope. */
    private fun scheduleStopFinalization() {
        host.scheduleStopFinalization {
            if (status.state.compareAndSet(VpnState.STOPPING, VpnState.STOPPED)) {
                status.lastStoppedTimestamp = clock()
                status.privateDnsStrict.value = false
                Timber.d("VPN fully stopped (OS transport cleared)")
                host.onFullyStopped()
            }
        }
    }

    private fun closeQuietly(pfd: ParcelFileDescriptor?) {
        try {
            pfd?.close()
        } catch (e: Exception) {
            Timber.e(e, "Error closing VPN interface")
        }
    }

    /** Handles VPN revocation from the OS (another VPN app took over or user revoked in settings). */
    fun onRevoke(): Boolean {
        Timber.w("VPN revoked by system or another VPN app")
        host.showRevokedNotification()
        val tunnel = synchronized(lock) {
            sessionId++
            status.state.value = VpnState.STOPPED
            vpnInterface.also { vpnInterface = null }
        }
        status.lastStoppedTimestamp = 0L
        status.privateDnsStrict.value = false
        isReconnecting = false
        isPhysicalNetworkLost = false
        network.cancelNetworkSwitch()
        status.startTimestamp = 0L

        network.stopNetworkMonitoring()
        network.stopPeriodicMonitoring()

        startJob?.cancel()
        startJob = null
        restartJob?.cancel()
        restartJob = null

        stopJob = scope.launch(NonCancellable + ioDispatcher) {
            appPrefs.setVpnEnabled(false)
            appPrefs.setVpnRevokedByAnotherApp(true)
            closeQuietly(tunnel)

            val goStop = scope.launch(NonCancellable + ioDispatcher) { engine.stop() }
            if (withTimeoutOrNull(GO_STOP_TIMEOUT_MS) { goStop.join() } == null) {
                Timber.w("Go tunnel stop still running after ${GO_STOP_TIMEOUT_MS}ms — finishing shutdown anyway")
            }

            withContext(mainDispatcher) {
                if (status.state.value != VpnState.STOPPED) {
                    Timber.w("Revoke teardown superseded by ${status.state.value} — leaving the new session alone")
                    return@withContext
                }
                host.stopForeground(removeNotification = true)
                host.stopSelf()
                host.onFullyStopped()
            }
        }
        return true
    }

    fun onDestroy() {
        val tunnel = synchronized(lock) {
            sessionId++
            if (status.state.value != VpnState.STOPPING) {
                status.state.value = VpnState.STOPPED
                status.lastStoppedTimestamp = clock()
            }
            vpnInterface.also { vpnInterface = null }
        }
        // The stop coroutine may have been cancelled before it scheduled this.
        if (status.state.value == VpnState.STOPPING) scheduleStopFinalization()
        status.privateDnsStrict.value = false
        isReconnecting = false
        isPhysicalNetworkLost = false
        status.startTimestamp = 0L

        network.stopNetworkMonitoring()
        network.stopPeriodicMonitoring()

        startJob?.cancel()
        startJob = null
        restartJob?.cancel()
        restartJob = null

        scope.cancel()
        try {
            tunnel?.close()
        } catch (_: Exception) { }
    }

    /** Returns the session id a follow-up start must still match. */
    suspend fun tearDownForRestart(): Long {
        val (id, tunnel) = synchronized(lock) {
            status.state.value = VpnState.RESTARTING
            ++sessionId to vpnInterface.also { vpnInterface = null }
        }
        startJob?.cancel()
        isReconnecting = true
        isPhysicalNetworkLost = false

        network.stopNetworkMonitoring()
        network.stopPeriodicMonitoring()
        engine.stop()
        try {
            tunnel?.close()
        } catch (e: Exception) {
            Timber.e(e, "Error closing VPN interface during network switch")
        }
        return id
    }
}
