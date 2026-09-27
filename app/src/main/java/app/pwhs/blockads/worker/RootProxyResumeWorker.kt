package app.pwhs.blockads.worker

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import app.pwhs.blockads.service.RootProxyService
import timber.log.Timber

class RootProxyResumeWorker(
    context: Context,
    params: WorkerParameters
) : CoroutineWorker(context, params) {

    companion object {
        const val WORK_NAME = "root_proxy_resume_work"
    }

    override suspend fun doWork(): Result {
        return try {
            if (RootProxyService.start(applicationContext)) Result.success() else Result.retry()
        } catch (e: Exception) {
            Timber.e(e, "Failed to resume Root Proxy")
            Result.retry()
        }
    }
}
