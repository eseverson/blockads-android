package app.pwhs.blockads.service

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import timber.log.Timber

/**
 * Sends [intent] to a service, as a foreground start when [foreground] (the service must call
 * startForeground on that path). A background-start refusal — IllegalStateException, which
 * includes ForegroundServiceStartNotAllowedException — is logged and returns false instead
 * of crashing the caller (Tasker, trusted-network resume, workers).
 */
internal fun Context.tryStartService(intent: Intent, foreground: Boolean = false): Boolean =
    try {
        if (foreground) ContextCompat.startForegroundService(this, intent) else startService(intent)
        true
    } catch (e: IllegalStateException) {
        Timber.w(e, "Service start refused: ${intent.component?.shortClassName} ${intent.action}")
        false
    }
