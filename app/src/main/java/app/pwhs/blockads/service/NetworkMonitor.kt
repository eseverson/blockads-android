package app.pwhs.blockads.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import timber.log.Timber

/**
 * Monitors the system default network and notifies when it becomes available or is lost.
 *
 * Only the default network counts: a listen callback also fires for background networks such as
 * cellular kept up by "Mobile data always active", which the tunnel's traffic never uses.
 * From Android 12 it tracks the best non-VPN network: once our VPN is up it is this app's own default
 * network too, so a default callback never sees a Wi-Fi to cellular handoff underneath it.
 *
 * Note: This monitor waits for NET_CAPABILITY_VALIDATED before triggering onNetworkAvailable().
 * This ensures the network is actually usable but may delay reconnection by a few seconds on
 * networks with slow validation.
 */
class NetworkMonitor(
    context: Context,
    private val onNetworkAvailable: () -> Unit,
    private val onNetworkLost: () -> Unit,
    private val onLinkPropertiesChanged: ((android.net.LinkProperties) -> Unit)? = null,
    private val onNetworkActiveChanged: ((android.net.Network?) -> Unit)? = null
) {
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private var isRegistered = false
    private var callbackThread: HandlerThread? = null

    private val tracker = DefaultNetworkTracker<Network>(
        onAvailable = { network ->
            onNetworkActiveChanged?.invoke(network)
            onNetworkAvailable()
        },
        onLost = {
            onNetworkActiveChanged?.invoke(null)
            onNetworkLost()
        }
    )

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            Timber.d("Default network: $network")
            // From O on, onCapabilitiesChanged always follows and carries the validation state.
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                tracker.update(network, connectivityManager.getNetworkCapabilities(network).isValidated())
            }
        }

        override fun onLost(network: Network) {
            Timber.d("Default network lost: $network")
            tracker.lost(network)
        }

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            tracker.update(network, capabilities.isValidated())
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) {
            super.onLinkPropertiesChanged(network, linkProperties)
            onLinkPropertiesChanged?.invoke(linkProperties)
        }
    }

    /**
     * Start monitoring network connectivity changes.
     */
    fun startMonitoring() {
        if (isRegistered) {
            Timber.w("Network monitoring already started")
            return
        }

        try {
            tracker.reset()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val request = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                val thread = HandlerThread("NetworkMonitor").also { it.start() }
                callbackThread = thread
                connectivityManager.registerBestMatchingNetworkCallback(request, networkCallback, Handler(thread.looper))
            } else {
                connectivityManager.registerDefaultNetworkCallback(networkCallback)
            }
            isRegistered = true
            Timber.d("Network monitoring started")
        } catch (e: Exception) {
            Timber.e("Failed to register network callback: $e")
            quitCallbackThread()
        }
    }

    /**
     * Stop monitoring network connectivity changes.
     */
    fun stopMonitoring() {
        if (!isRegistered) return

        try {
            connectivityManager.unregisterNetworkCallback(networkCallback)
            isRegistered = false
            Timber.d("Network monitoring stopped")
        } catch (e: Exception) {
            Timber.d("Failed to unregister network callback: $e")
        }
        quitCallbackThread()
    }

    private fun quitCallbackThread() {
        callbackThread?.quitSafely()
        callbackThread = null
    }

    /**
     * Check if network is currently available.
     */
    fun isNetworkAvailable(): Boolean {
        val network = connectivityManager.activeNetwork ?: return false
        return connectivityManager.getNetworkCapabilities(network).isValidated()
    }
}

private fun NetworkCapabilities?.isValidated(): Boolean =
    this != null &&
        hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
        hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
