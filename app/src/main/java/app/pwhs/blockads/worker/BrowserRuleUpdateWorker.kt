package app.pwhs.blockads.worker

import android.content.Context
import app.pwhs.blockads.data.rules.BrowserRuleRepository
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import org.koin.core.component.KoinComponent
import org.koin.core.component.inject
import timber.log.Timber
import java.util.concurrent.TimeUnit

/**
 * Background worker that periodically checks for and downloads updates to the rule package (browser_rules.json,
 * modules.json) the tunnel's cosmetic filtering and HTTPS filtering read.
 */
class BrowserRuleUpdateWorker(
    context: Context,
    params: WorkerParameters
) : CoroutineWorker(context, params), KoinComponent {

    private val repository: BrowserRuleRepository by inject()
    private val goTunnelAdapter: app.pwhs.blockads.service.GoTunnelAdapter by inject()

    companion object {
        // Renamed from "browser_rule_update_work" when the worker left the browser package: work persisted under the
        // old name points at the old class name, so RemovedFeatureCleanup cancels it and this name starts fresh.
        const val WORK_NAME = "rule_package_update_work"

        fun schedule(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()

            val request = PeriodicWorkRequestBuilder<BrowserRuleUpdateWorker>(
                1, TimeUnit.DAYS,
                6, TimeUnit.HOURS
            )
                .setConstraints(constraints)
                .build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
            Timber.i("Scheduled periodic browser rule update worker")
        }
    }

    override suspend fun doWork(): Result {
        return try {
            Timber.d("Starting background browser rule update work")
            val rulesResult = repository.checkAndUpdate()
            val modulesResult = repository.checkAndUpdateModules()
            if (rulesResult.getOrDefault(false) || modulesResult.getOrDefault(false)) {
                if (goTunnelAdapter.isEngineRunning()) {
                    goTunnelAdapter.updateCosmeticRules()
                }
            }
            if (rulesResult.isSuccess) {
                Result.success()
            } else {
                Result.retry()
            }
        } catch (e: Exception) {
            Timber.e(e, "Browser rule update worker failed")
            Result.retry()
        }
    }
}
