package app.pwhs.blockads.worker

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File
import java.util.concurrent.TimeUnit

@RunWith(RobolectricTestRunner::class)
class RemovedFeatureCleanupTest {

    class StaleWorker(context: Context, params: WorkerParameters) : Worker(context, params) {
        override fun doWork(): Result = Result.success()
    }

    private val h = WorkerHarness()

    @After
    fun tearDown() = h.close()

    @Test
    fun `cancels the unique work of every removed feature and leaves other work alone`() {
        val workManager = WorkManager.getInstance(h.app)
        val names = RemovedFeatureCleanup.REMOVED_UNIQUE_WORK + "kept_work"
        names.forEach { name ->
            workManager.enqueueUniquePeriodicWork(
                name,
                ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<StaleWorker>(1, TimeUnit.DAYS).build(),
            ).result.get()
        }

        RemovedFeatureCleanup.run(h.app)

        RemovedFeatureCleanup.REMOVED_UNIQUE_WORK.forEach { name ->
            assertTrue(name, h.uniqueWork(name).all { it.state == WorkInfo.State.CANCELLED })
        }
        assertEquals(WorkInfo.State.ENQUEUED, h.uniqueWork("kept_work").single().state)
    }

    @Test
    fun `deletes the notification channels of removed features`() {
        val notificationManager = h.app.getSystemService(NotificationManager::class.java)
        RemovedFeatureCleanup.REMOVED_NOTIFICATION_CHANNELS.forEach {
            notificationManager.createNotificationChannel(NotificationChannel(it, it, NotificationManager.IMPORTANCE_LOW))
        }

        RemovedFeatureCleanup.run(h.app)

        RemovedFeatureCleanup.REMOVED_NOTIFICATION_CHANNELS.forEach { assertNull(it, notificationManager.getNotificationChannel(it)) }
    }

    @Test
    fun `deletes caches of removed features and leaves other caches alone`() {
        val removed = RemovedFeatureCleanup.REMOVED_CACHE_DIRS.map { File(h.app.cacheDir, it) }
        removed.forEach { File(it, "envelope").apply { parentFile!!.mkdirs(); writeText("x") } }
        val kept = File(h.app.cacheDir, "logs/app.log").apply { parentFile!!.mkdirs(); writeText("x") }

        RemovedFeatureCleanup.run(h.app)

        removed.forEach { assertFalse(it.path, it.exists()) }
        assertTrue(kept.exists())
    }

    @Test
    fun `is a no-op on a fresh install`() {
        RemovedFeatureCleanup.run(h.app)
        RemovedFeatureCleanup.REMOVED_UNIQUE_WORK.forEach { assertTrue(it, h.uniqueWork(it).isEmpty()) }
    }
}
