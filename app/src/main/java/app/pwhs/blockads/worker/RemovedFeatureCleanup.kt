package app.pwhs.blockads.worker

import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.work.WorkManager

/**
 * Clears state that features removed from the app left behind on upgraded installs. Their worker classes are gone,
 * so persisted unique work would keep firing and fail to instantiate; their notification channels would linger in
 * the system settings.
 */
object RemovedFeatureCleanup {

    /** Unique work names the removed schedulers used. */
    val REMOVED_UNIQUE_WORK = listOf(
        "daily_summary_work",
        // Not a removed feature: BrowserRuleUpdateWorker moved out of the browser package and now uses a new name.
        "browser_rule_update_work",
    )

    val REMOVED_NOTIFICATION_CHANNELS = listOf(
        "blockads_daily_summary_channel",
        "browser_media_channel",
        "blockads_tailscale_channel",
        "blockads_milestone_channel",
    )

    fun run(context: Context) {
        val workManager = WorkManager.getInstance(context)
        REMOVED_UNIQUE_WORK.forEach { workManager.cancelUniqueWork(it) }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val notificationManager = context.getSystemService(NotificationManager::class.java) ?: return
            REMOVED_NOTIFICATION_CHANNELS.forEach { notificationManager.deleteNotificationChannel(it) }
        }
    }
}
