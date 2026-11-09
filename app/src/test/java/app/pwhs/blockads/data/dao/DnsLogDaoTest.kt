package app.pwhs.blockads.data.dao

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import app.pwhs.blockads.data.AppDatabase
import app.pwhs.blockads.data.entities.DnsLogEntry
import app.pwhs.blockads.data.entities.FilterList
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.util.Calendar

@RunWith(RobolectricTestRunner::class)
class DnsLogDaoTest {

    private lateinit var db: AppDatabase
    private lateinit var dao: DnsLogDao

    @Before
    fun setUp() {
        db = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), AppDatabase::class.java)
            .allowMainThreadQueries().build()
        dao = db.dnsLogDao()
    }

    @After
    fun tearDown() = db.close()

    private suspend fun log(blockedBy: String, at: Long = 1_000, blocked: Boolean = true) =
        dao.insert(DnsLogEntry(domain = "x.example", timestamp = at, isBlocked = blocked, blockedBy = blockedBy))

    private fun localMidnight(daysAgo: Int): Long = Calendar.getInstance().apply {
        add(Calendar.DAY_OF_YEAR, -daysAgo)
        set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
    }.timeInMillis

    // Only discriminating when the JVM and SQLite run in a zone offset from UTC.
    @Test
    fun `daily stats bucket by local day like weekly and monthly stats`() = runTest {
        val midnight = localMidnight(daysAgo = 2)
        log("", at = midnight - 30 * 60_000)
        log("", at = midnight + 30 * 60_000)

        val days = dao.getDailyStats(since = 0).first().map { it.day }

        assertEquals(listOf(localMidnight(daysAgo = 3), midnight), days)
    }

    // Only discriminating in a zone whose offset is not a whole hour (e.g. TZ=Asia/Kolkata).
    @Test
    fun `hourly stats bucket by local hour`() = runTest {
        val hour = Calendar.getInstance().apply {
            add(Calendar.HOUR_OF_DAY, -3)
            set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
        }.timeInMillis
        log("", at = hour - 10 * 60_000)
        log("", at = hour + 10 * 60_000)

        assertEquals(listOf(hour - 3_600_000, hour), dao.getHourlyStats(since = 0).first().map { it.hour })
        assertEquals(listOf(hour - 3_600_000, hour), dao.getHourlyStatsForWidget(since = 0).map { it.hour })
    }

    // The ViewModels build these flows once and re-collect them for as long as they live.
    @Test
    fun `default stats windows slide with the clock`() = runTest {
        val hourly = dao.getHourlyStats()
        val daily = dao.getDailyStats()
        val weekly = dao.getWeeklyStats()
        val monthly = dao.getMonthlyStats()
        val now = System.currentTimeMillis()
        for (days in listOf(1L, 7L, 28L, 365L)) log("", at = now - days * 86_400_000 + 500)
        log("", at = now)

        Thread.sleep(2_500)

        assertEquals(1, hourly.first().sumOf { it.total })
        assertEquals(2, daily.first().sumOf { it.total })
        assertEquals(3, weekly.first().sumOf { it.total })
        assertEquals(4, monthly.first().sumOf { it.total })
    }

    @Test
    fun `reason match is exact within the comma list`() = runTest {
        log("11")
        log("2,11")
        log("1,2")

        assertEquals(1, dao.getBlockedCountByReason("1").first())
        assertEquals(2, dao.getBlockedCountByReason("11").first())
    }

    @Test
    fun `category reason counts entries attributed to several filters`() = runTest {
        val sec = db.filterListDao().insert(FilterList(name = "Phish", url = "s", category = FilterList.CATEGORY_SECURITY))
        val ad = db.filterListDao().insert(FilterList(name = "Ads", url = "a"))
        log("$sec")
        log("$sec,$ad")
        log("$ad")

        assertEquals(2, dao.getBlockedCountByReason(FilterList.CATEGORY_SECURITY).first())
        assertEquals(2, dao.getBlockedByReason(FilterList.CATEGORY_SECURITY).first().size)
    }
}
