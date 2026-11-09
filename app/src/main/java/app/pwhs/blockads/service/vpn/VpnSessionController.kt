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
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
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
    private val endpointWatch: VpnEndpointWatch,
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
        private const val LATE_ENGINE_STOP_POLL_MS = 100L
        private const val LATE_ENGINE_STOP_RETRIES = 30
        private const val BOOT_NETWORK_WAIT_MS = 60_000L
        private const val RESUME_RETRY_INTERVAL_MS = 60_000L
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
    @Volatile private var engineStopJob: Job? = null
    /** The start job that has handed its tunnel to the engine; its startTunnel returns once the engine stops. */
    private var engineStart: Job? = null
    /** Orders the start's vpnEnabled=true against a stop's false, so a stop always writes last. */
    private val vpnEnabledMutex = Mutex()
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
        // isReconnecting stays set: the start job reads it to keep the uptime, then clears it.
        start()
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
            val id = tearDownForRestart() ?: return@launch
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
        val pendingEngineStop = engineStopJob
        startJob = scope.launch {
            // A stop this start superseded still owns the old tunnel and engine; let it finish with them first.
            pendingStop?.join()
            pendingEngineStop?.join()
            try {
                val startupTime = clock()

                connectingPhase = host.getString(R.string.vpn_phase_loading_filters)
                host.updateNotification()

                val config = engine.prepareStartupConfig()
                firewallManager = config.firewallManager

                connectingPhase = host.getString(R.string.vpn_phase_preparing_dns)
                host.updateNotification()

                val httpsFilteringEnabled = appPrefs.getHttpsFilteringEnabledSnapshot()

                if (startedFromBoot && !network.isNetworkAvailable()) awaitBootNetwork()

                connectingPhase = host.getString(R.string.vpn_phase_establishing)
                host.updateNotification()

                val resuming = afterTeardown != null || isReconnecting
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
                    if (established == null && !retryManager.shouldRetry() && resuming) awaitResumeRetry()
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
                val current = vpnEnabledMutex.withLock {
                    isCurrent(id).also { if (it) appPrefs.setVpnEnabled(true) }
                }
                if (!current) return@launch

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

                val pfd = synchronized(lock) {
                    if (id != sessionId) return@launch
                    engineStart = coroutineContext.job
                    vpnInterface
                } ?: return@launch
                // startTunnel holds until the engine stops, so anything that runs during the session starts first.
                if (resolvedWgConfigJson.isNotEmpty()) endpointWatch.start(resolvedWgConfigJson)
                engine.startTunnel(pfd, resolvedWgConfigJson, httpsFilteringEnabled) { isCurrent(id) }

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

    /** Waits a bounded time, then establishes anyway: a TUN without a network still filters once one arrives. */
    private suspend fun awaitBootNetwork() {
        connectingPhase = host.getString(R.string.vpn_phase_waiting_network)
        host.updateNotification()
        Timber.d("Waiting for network before establishing VPN tunnel...")
        val available = withTimeoutOrNull(BOOT_NETWORK_WAIT_MS) {
            // Re-check once subscribed: the signal is not replayed, so one sent before this collector would be lost.
            network.networkAvailableFlow
                .onSubscription { if (network.isNetworkAvailable()) emit(Unit) }
                .first()
        }
        if (available == null) Timber.w("No network ${BOOT_NETWORK_WAIT_MS}ms after boot, establishing anyway")
    }

    /**
     * A restart or reconnect resumes a session the user turned on, so running out of quick retries (an endpoint that
     * won't resolve mid-handoff) must not stop it for good: wait for a new default network, or a minute, and go again.
     */
    private suspend fun awaitResumeRetry() {
        Timber.w("VPN re-establish failed ${retryManager.getMaxRetries()} times, waiting for the network to retry")
        connectingPhase = host.getString(R.string.vpn_phase_waiting_network)
        host.updateNotification()
        withTimeoutOrNull(RESUME_RETRY_INTERVAL_MS) { network.networkAvailableFlow.first() }
        retryManager.reset()
        connectingPhase = host.getString(R.string.vpn_phase_establishing)
        host.updateNotification()
    }

    private fun isCurrent(id: Long) = synchronized(lock) { id == sessionId }

    /** Stops the session unless [id] has been superseded; returns whether it stopped. */
    private fun stopIfCurrent(id: Long, showStoppedNotification: Boolean = true): Boolean {
        if (!isCurrent(id)) return false
        stop(showStoppedNotification)
        return true
    }

    /**
     * Stops the engine for good. startTunnel blocks until the engine stops, so while [started] is still running
     * the stop got there before the engine took that tunnel, and the engine needs stopping again.
     */
    private suspend fun stopEngine(started: Job?) {
        engine.stop()
        repeat(LATE_ENGINE_STOP_RETRIES) {
            if (started == null || withTimeoutOrNull(LATE_ENGINE_STOP_POLL_MS) { started.join() } != null) return
            engine.stop()
        }
        Timber.w("Engine start still running ${LATE_ENGINE_STOP_POLL_MS * LATE_ENGINE_STOP_RETRIES}ms after its stop")
    }

    fun stop(
        showStoppedNotification: Boolean = true,
        onStopped: (() -> Unit)? = null,
    ) {
        val (tunnel, started) = synchronized(lock) {
            sessionId++
            status.state.value = VpnState.STOPPING
            (vpnInterface to engineStart).also {
                vpnInterface = null
                engineStart = null
            }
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
        endpointWatch.stop()

        stopJob = scope.launch(ioDispatcher) {
            vpnEnabledMutex.withLock { appPrefs.setVpnEnabled(false) }
            closeQuietly(tunnel)

            val goStop = scope.launch(NonCancellable + ioDispatcher) { stopEngine(started) }.also { engineStopJob = it }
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
        val (tunnel, started) = synchronized(lock) {
            sessionId++
            status.state.value = VpnState.STOPPED
            (vpnInterface to engineStart).also {
                vpnInterface = null
                engineStart = null
            }
        }
        status.lastStoppedTimestamp = 0L
        status.privateDnsStrict.value = false
        isReconnecting = false
        isPhysicalNetworkLost = false
        network.cancelNetworkSwitch()
        status.startTimestamp = 0L

        network.stopNetworkMonitoring()
        network.stopPeriodicMonitoring()
        endpointWatch.stop()

        startJob?.cancel()
        startJob = null
        restartJob?.cancel()
        restartJob = null

        stopJob = scope.launch(NonCancellable + ioDispatcher) {
            vpnEnabledMutex.withLock { appPrefs.setVpnEnabled(false) }
            appPrefs.setVpnRevokedByAnotherApp(true)
            closeQuietly(tunnel)

            val goStop = scope.launch(NonCancellable + ioDispatcher) { stopEngine(started) }.also { engineStopJob = it }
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
        endpointWatch.stop()

        startJob?.cancel()
        startJob = null
        restartJob?.cancel()
        restartJob = null

        scope.cancel()
        try {
            tunnel?.close()
        } catch (_: Exception) { }
    }

    /** Returns the session id a follow-up start must still match, or null when there was no session to tear down. */
    suspend fun tearDownForRestart(): Long? {
        val (id, tunnel, started) = synchronized(lock) {
            val s = status.state.value
            if (s != VpnState.RUNNING && s != VpnState.STARTING) return null
            status.state.value = VpnState.RESTARTING
            Triple(++sessionId, vpnInterface, engineStart).also {
                vpnInterface = null
                engineStart = null
            }
        }
        startJob?.cancel()
        isReconnecting = true
        isPhysicalNetworkLost = false

        network.stopNetworkMonitoring()
        network.stopPeriodicMonitoring()
        endpointWatch.stop()
        withContext(NonCancellable) { stopEngine(started) }
        try {
            tunnel?.close()
        } catch (e: Exception) {
            Timber.e(e, "Error closing VPN interface during network switch")
        }
        return id
    }
}
