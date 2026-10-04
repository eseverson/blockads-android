package app.pwhs.blockads.data.repository

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import app.pwhs.blockads.data.AppDatabase
import app.pwhs.blockads.data.entities.FilterList
import app.pwhs.blockads.data.remote.api.BuildResponse
import app.pwhs.blockads.data.remote.api.CustomFilterApi
import app.pwhs.blockads.utils.FilterPairInstaller
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.engine.mock.respondError
import io.ktor.http.HttpStatusCode
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(RobolectricTestRunner::class)
class CustomFilterManagerTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var db: AppDatabase
    private val api = mockk<CustomFilterApi>()
    private val listUrl = "https://lists.example/mine.txt"
    private var zipEntries = listOf("mine.trie", "mine.bloom")

    @Before
    fun setUp() {
        db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).allowMainThreadQueries().build()
        coEvery { api.buildFilter(any<List<String>>(), any()) } returns BuildResponse("https://cdn.example/mine.zip", 3, 0)
    }

    @After
    fun tearDown() = db.close()

    private fun zip(): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { z ->
            for (name in zipEntries) {
                z.putNextEntry(ZipEntry(name))
                z.write("data".toByteArray())
                z.closeEntry()
            }
        }
        return out.toByteArray()
    }

    // The raw list URL always 404s, so any path that reaches the compiler has ignored the status.
    private fun manager() = CustomFilterManager(
        context = context,
        client = HttpClient(
            MockEngine { request ->
                if (request.url.encodedPath.endsWith(".zip")) respond(zip(), HttpStatusCode.OK)
                else respondError(HttpStatusCode.NotFound, "<html>Not Found</html>")
            }
        ),
        filterListDao = db.filterListDao(),
        customFilterApi = api,
    )

    @Test
    fun `a failure after the insert leaves no filter row behind`() = runTest {
        // A non-empty directory where the trie goes makes the copy fail after the row exists.
        File(context.filesDir, "remote_filters/1.trie/blocker").apply { parentFile!!.mkdirs(); writeText("x") }

        val outcome = runCatching { manager().addCustomFilter(listUrl) }

        assertEquals(emptyList<String>(), db.filterListDao().getAllSync().map { "${it.id}:${it.trieUrl}" })
        assertEquals("threw ${outcome.exceptionOrNull()}", true, outcome.getOrNull()?.isFailure)
    }

    @Test
    fun `local compile refuses an HTTP error page`() = runTest {
        val outcome = runCatching { manager().addCustomFilterLocally(listUrl, null) }

        assertTrue("threw ${outcome.exceptionOrNull()}", outcome.isSuccess)
        assertTrue(outcome.getOrThrow().isFailure)
        assertEquals(0, db.filterListDao().getAllSync().size)
    }

    @Test
    fun `a server zip without a trie is not saved as a filter`() = runTest {
        zipEntries = listOf("mine.bloom")

        val result = manager().addCustomFilter(listUrl)

        assertTrue("got $result", result.isFailure)
        assertEquals(0, db.filterListDao().getAllSync().size)
    }

    @Test
    fun `editing from a zip without a trie keeps the installed pair`() = runTest {
        val dir = File(context.filesDir, "remote_filters").apply { mkdirs() }
        File(dir, "5.trie").writeText("old trie")
        File(dir, "5.bloom").writeText("old bloom")
        val filter = FilterList(id = 5, name = "Mine", url = listUrl, trieUrl = "local://5.trie", bloomUrl = "local://5.bloom")
        db.filterListDao().insert(filter)
        zipEntries = listOf("mine.bloom")

        val result = manager().editCustomFilter(filter, "Mine", "https://lists.example/other.txt")

        assertTrue("got $result", result.isFailure)
        assertEquals("old trie", File(dir, "5.trie").readText())
        assertEquals("old bloom", File(dir, "5.bloom").readText())
        assertEquals(listUrl, db.filterListDao().getById(5)!!.url)
    }

    @Test
    fun `an update interrupted before the bloom is in place is finished on the next load`() = runTest {
        val dir = File(context.filesDir, "remote_filters").apply { mkdirs() }
        File(dir, "5.trie").writeText("old trie")
        File(dir, "5.bloom/blocker").apply { parentFile!!.mkdirs(); writeText("x") }
        val filter = FilterList(id = 5, name = "Mine", url = listUrl, trieUrl = "https://cdn.example/5.trie", bloomUrl = "https://cdn.example/5.bloom")
        db.filterListDao().insert(filter)

        manager().updateCustomFilter(filter)
        File(dir, "5.bloom").deleteRecursively()
        FilterPairInstaller.recover(File(dir, "5.trie"), File(dir, "5.bloom"))

        assertEquals("data", File(dir, "5.trie").readText())
        assertEquals("data", File(dir, "5.bloom").readText())
    }
}
