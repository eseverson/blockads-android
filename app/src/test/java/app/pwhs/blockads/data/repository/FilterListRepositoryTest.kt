package app.pwhs.blockads.data.repository

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import app.pwhs.blockads.data.AppDatabase
import app.pwhs.blockads.data.entities.FilterList
import app.pwhs.blockads.data.remote.FilterDownloadManager
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpStatusCode
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Ignore
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class FilterListRepositoryTest {

    private lateinit var db: AppDatabase
    private val downloadManager = mockk<FilterDownloadManager>(relaxed = true)
    private var catalog = "[]"
    private var catalogStatus = HttpStatusCode.OK

    @Before
    fun setUp() {
        db = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), AppDatabase::class.java)
            .allowMainThreadQueries().build()
    }

    @After
    fun tearDown() = db.close()

    private fun repository() = FilterListRepository(
        context = ApplicationProvider.getApplicationContext(),
        filterListDao = db.filterListDao(),
        whitelistDomainDao = db.whitelistDomainDao(),
        customDnsRuleDao = db.customDnsRuleDao(),
        client = HttpClient(MockEngine { respond(catalog, catalogStatus) }),
        downloadManager = downloadManager,
    )

    private fun remote(name: String, originalUrl: String, id: String? = name.lowercase()) =
        """{${id?.let { "\"id\":\"$it\"," }.orEmpty()}"name":"$name","isEnabled":false,"isBuiltIn":true,""" +
            """"category":"ads",""" +
            """"ruleCount":10,"originalUrl":"$originalUrl","bloomUrl":"https://cdn.example/$name.bloom",""" +
            """"trieUrl":"https://cdn.example/$name.trie"}"""

    @Test
    fun `sync leaves a user's filter alone when a built-in shares its name`() = runTest {
        db.filterListDao().insert(FilterList(name = "EasyList", url = "https://mine.example/list.txt"))
        catalog = "[${remote("EasyList", "https://easylist.to/easylist/easylist.txt")}]"

        repository().fetchAndSyncRemoteFilterLists()

        val mine = db.filterListDao().getAllNonBuiltIn()
        assertEquals(listOf("https://mine.example/list.txt"), mine.map { it.url })
    }

    @Test
    fun `sync never turns a user's filter into a built-in even when the url matches`() = runTest {
        val url = "https://easylist.to/easylist/easylist.txt"
        db.filterListDao().insert(FilterList(name = "Mine", url = url, originalUrl = url, trieUrl = "local://1.trie"))
        catalog = "[${remote("EasyList", url)}]"

        repository().fetchAndSyncRemoteFilterLists()

        val mine = db.filterListDao().getAllNonBuiltIn().single()
        assertEquals("Mine" to "local://1.trie", mine.name to mine.trieUrl)
    }

    @Test
    fun `sync stamps a legacy built-in with the catalog id and keeps it enabled`() = runTest {
        val url = "https://easylist.to/easylist/easylist.txt"
        db.filterListDao().insert(FilterList(name = "Old name", url = url, isEnabled = true, isBuiltIn = true))
        catalog = "[${remote("EasyList", url, id = "easylist")}]"

        repository().fetchAndSyncRemoteFilterLists()

        val row = db.filterListDao().getAllSync().single()
        assertEquals("easylist", row.catalogId)
        assertTrue(row.isEnabled)
        assertEquals("https://cdn.example/EasyList.trie", row.trieUrl)
    }

    @Test
    fun `sync follows a built-in by catalog id when its source url moves`() = runTest {
        val id = db.filterListDao().insert(
            FilterList(name = "Old name", url = "https://old.example/list.txt", isEnabled = true, isBuiltIn = true,
                originalUrl = "https://old.example/list.txt", catalogId = "easylist")
        )
        catalog = "[${remote("EasyList", "https://new.example/list.txt", id = "easylist")}]"

        repository().fetchAndSyncRemoteFilterLists()

        val row = db.filterListDao().getAllSync().single()
        assertEquals(id, row.id)
        assertTrue(row.isEnabled)
        assertEquals("https://new.example/list.txt", row.originalUrl)
    }

    @Test
    fun `an entry without an id matches a legacy built-in by source url only`() = runTest {
        val url = "https://easylist.to/easylist/easylist.txt"
        db.filterListDao().insert(FilterList(name = "EasyList", url = url, isEnabled = true, isBuiltIn = true))
        catalog = "[${remote("EasyList", url, id = null)}]"

        repository().fetchAndSyncRemoteFilterLists()

        val row = db.filterListDao().getAllSync().single()
        assertTrue(row.isEnabled)
        assertEquals("", row.catalogId)
    }

    @Test
    fun `sync matches a legacy built-in by name when its source url moved`() = runTest {
        val id = db.filterListDao().insert(
            FilterList(name = "EasyList", url = "https://old.example/list.txt", isEnabled = true, isBuiltIn = true)
        )
        catalog = "[${remote("EasyList", "https://new.example/list.txt", id = "easylist")}]"

        repository().fetchAndSyncRemoteFilterLists()

        val row = db.filterListDao().getAllSync().single()
        assertEquals(id to "easylist", row.id to row.catalogId)
        assertTrue(row.isEnabled)
    }

    @Test
    fun `sync keeps an enabled built-in missing from the catalog as a user filter`() = runTest {
        db.filterListDao().insert(
            FilterList(name = "Retired", url = "https://old.example", isBuiltIn = true, catalogId = "retired")
        )
        catalog = "[${remote("EasyList", "https://easylist.to/easylist/easylist.txt")}]"

        repository().fetchAndSyncRemoteFilterLists()

        val kept = db.filterListDao().getByUrl("https://old.example")
        assertNotNull("retired built-in was deleted", kept)
        assertEquals(false to "", kept!!.isBuiltIn to kept.catalogId)
        assertTrue(kept.isEnabled)
    }

    @Test
    fun `sync deletes a disabled built-in missing from the catalog`() = runTest {
        db.filterListDao().insert(
            FilterList(name = "Retired", url = "https://old.example", isEnabled = false, isBuiltIn = true)
        )
        catalog = "[${remote("EasyList", "https://easylist.to/easylist/easylist.txt")}]"

        repository().fetchAndSyncRemoteFilterLists()

        assertNull(db.filterListDao().getByUrl("https://old.example"))
    }

    @Test
    fun `sync inserts new built-ins and keeps them disabled by default`() = runTest {
        if (app.pwhs.blockads.BuildConfig.IS_STORE) return@runTest
        catalog = "[${remote("EasyList", "https://easylist.to/easylist/easylist.txt")}]"

        repository().fetchAndSyncRemoteFilterLists()

        val row = db.filterListDao().getByUrl("https://easylist.to/easylist/easylist.txt")!!
        assertTrue(row.isBuiltIn)
        assertEquals(false, row.isEnabled)
        assertEquals("https://cdn.example/EasyList.trie", row.trieUrl)
    }

    @Test
    fun `sync ignores a catalog served with an error status`() = runTest {
        catalog = "[${remote("EasyList", "https://easylist.to/easylist/easylist.txt")}]"
        catalogStatus = HttpStatusCode.ServiceUnavailable

        repository().fetchAndSyncRemoteFilterLists()

        assertEquals(0, db.filterListDao().getAllSync().size)
    }

    @Test
    fun `force update fails when every enabled built-in download fails`() = runTest {
        catalog = "[${remote("EasyList", "https://easylist.to/easylist/easylist.txt")}]"
        val repo = repository()
        repo.fetchAndSyncRemoteFilterLists()
        val row = db.filterListDao().getByUrl("https://easylist.to/easylist/easylist.txt")!!
        db.filterListDao().setEnabled(row.id, true)
        coEvery { downloadManager.downloadFilterList(any(), any()) } returns Result.failure(Exception("offline"))

        val result = repo.forceUpdateAllEnabledFilters()

        assertTrue("expected failure, got $result", result.isFailure)
    }
}
