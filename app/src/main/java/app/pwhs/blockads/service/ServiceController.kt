package app.pwhs.blockads.service

import android.content.Context
import app.pwhs.blockads.data.datastore.AppPreferences
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import timber.log.Timber

/**
 * Unified service controller that dispatches restart/stop requests
 * to the correct service based on the current routing mode.
 *
 * This avoids the need to check routing mode at every ViewModel callsite.
 */
object ServiceController {

    /**
     * Request a restart of whichever ad-blocking service is currently running.
     * If Root Proxy mode is active, restarts RootProxyService.
     * If VPN mode is active, restarts AdBlockVpnService.
     * Safe to call from any thread.
     */
    fun requestRestart(context: Context) {
        // Check both services — at least one might be running
        if (RootProxyService.isRunning) {
            RootProxyService.requestRestart(context)
        }
        if (AdBlockVpnService.isRunning) {
            AdBlockVpnService.requestRestart(context)
        }
    }

    /**
     * Start the VPN or Root Proxy depending on AppPreferences.
     */
    fun requestStart(context: Context) {
        // Callers are often background receivers; nothing thrown here may take the process down.
        val handler = CoroutineExceptionHandler { _, e -> Timber.e(e, "Failed to start service") }
        CoroutineScope(Dispatchers.IO + handler).launch {
            val appPrefs = AppPreferences(context)
            val routingMode = appPrefs.routingMode.first()

            if (routingMode == AppPreferences.ROUTING_MODE_ROOT) {
                RootProxyService.start(context)
            } else {
                AdBlockVpnService.start(context)
            }
        }
    }

    /**
     * Stop whichever service is running or on its way up.
     */
    fun requestStop(context: Context) =
        requestStop(context, AdBlockVpnService.state.value, RootProxyService.state.value)

    internal fun requestStop(context: Context, vpnState: VpnState, rootState: VpnState) {
        if (rootState in STOPPABLE) {
            RootProxyService.stop(context)
        }
        if (vpnState in STOPPABLE) {
            AdBlockVpnService.stop(context)
        }
    }

    // A stop that arrives mid-start or mid-restart must still land, or the service ends up running.
    private val STOPPABLE = setOf(VpnState.STARTING, VpnState.RUNNING, VpnState.RESTARTING)
}
