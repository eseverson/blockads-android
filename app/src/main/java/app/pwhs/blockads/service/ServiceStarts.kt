package app.pwhs.blockads.service

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import androidx.work.WorkManager
import app.pwhs.blockads.worker.RootProxyResumeWorker
import app.pwhs.blockads.worker.VpnResumeWorker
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

/**
 * A manual start or stop overrides "Pause 1h", so drop the resume still scheduled for either mode.
 * The resume worker's own start lands here too; cancelling the work that sent it is harmless.
 */
internal fun Context.cancelPendingResume() {
    WorkManager.getInstance(this).apply {
        cancelUniqueWork(VpnResumeWorker.WORK_NAME)
        cancelUniqueWork(RootProxyResumeWorker.WORK_NAME)
    }
}
