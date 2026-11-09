package app.pwhs.blockads.data.remote

import android.content.Context
import app.pwhs.blockads.data.entities.FilterList
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.engine.mock.respondError
import io.ktor.http.HttpStatusCode
import io.ktor.utils.io.ByteReadChannel
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.unmockkConstructor
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class FilterDownloadManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val filter = FilterList(
        id = 7,
        name = "EasyList",
        url = "https://easylist.to/easylist/easylist.txt",
        bloomUrl = "https://cdn.example/easylist.bloom",
        trieUrl = "https://cdn.example/easylist.trie",
    )

    private fun manager(
        filesDir: File,
        zipBody: ByteArray?,
        file: (String) -> ByteReadChannel? = { null },
    ): FilterDownloadManager {
        val context = mockk<Context> { every { this@mockk.filesDir } returns filesDir }
        val client = HttpClient(
            MockEngine { request ->
                val path = request.url.encodedPath
                val body = if (path.endsWith(".zip")) zipBody?.let { ByteReadChannel(it) } else file(path)
                if (body != null) respond(body, HttpStatusCode.OK) else respondError(HttpStatusCode.NotFound)
            }
        )
        return FilterDownloadManager(context, client)
    }

    private fun zipOf(vararg entries: Pair<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            for ((name, data) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(data)
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    /** Sets the first entry's deflate block type to the reserved value, so inflating it throws. */
    private fun corruptFirstEntry(zip: ByteArray): ByteArray {
        val nameLen = (zip[26].toInt() and 0xff) or ((zip[27].toInt() and 0xff) shl 8)
        val extraLen = (zip[28].toInt() and 0xff) or ((zip[29].toInt() and 0xff) shl 8)
        return zip.copyOf().also { it[30 + nameLen + extraLen] = (it[30 + nameLen + extraLen].toInt() or 0x06).toByte() }
    }

    @Test
    fun `a zip that fails to extract leaves the cached filter intact`() = runTest {
        val filesDir = tempFolder.newFolder()
        val cache = File(filesDir, "remote_filters").apply { mkdirs() }
        File(cache, "7.trie").writeText("good trie")
        File(cache, "7.bloom").writeText("good bloom")
        val broken = corruptFirstEntry(zipOf("a.trie" to "new trie".toByteArray(), "a.bloom" to "new bloom".toByteArray()))

        val result = manager(filesDir, broken).downloadFilterList(filter, forceUpdate = true)

        assertTrue(result.isFailure)
        assertEquals("good trie", File(cache, "7.trie").readText())
        assertEquals("good bloom", File(cache, "7.bloom").readText())
    }

    @Test
    fun `a good zip replaces the cached filter`() = runTest {
        val filesDir = tempFolder.newFolder()
        val cache = File(filesDir, "remote_filters").apply { mkdirs() }
        File(cache, "7.trie").writeText("old trie")
        val zip = zipOf("a.trie" to "new trie".toByteArray(), "a.bloom" to "new bloom".toByteArray())

        val result = manager(filesDir, zip).downloadFilterList(filter, forceUpdate = true)

        assertEquals(File(cache, "7.trie").absolutePath, result.getOrThrow().triePath)
        assertEquals("new trie", File(cache, "7.trie").readText())
        assertEquals("new bloom", File(cache, "7.bloom").readText())
    }

    @Test
    fun `a zip without a trie keeps the cached pair`() = runTest {
        val filesDir = tempFolder.newFolder()
        val cache = File(filesDir, "remote_filters").apply { mkdirs() }
        File(cache, "7.trie").writeText("old trie")
        File(cache, "7.bloom").writeText("old bloom")

        val result = manager(filesDir, zipOf("a.bloom" to "new bloom".toByteArray())).downloadFilterList(filter, forceUpdate = true)

        assertTrue(result.isFailure)
        assertEquals("old trie", File(cache, "7.trie").readText())
        assertEquals("old bloom", File(cache, "7.bloom").readText())
    }

    @Test
    fun `a trie that fails to download keeps the cached pair`() = runTest {
        val filesDir = tempFolder.newFolder()
        val cache = File(filesDir, "remote_filters").apply { mkdirs() }
        File(cache, "7.trie").writeText("old trie")
        File(cache, "7.bloom").writeText("old bloom")

        val result = manager(filesDir, zipBody = null) { path ->
            if (path.endsWith(".bloom")) ByteReadChannel("new bloom") else null
        }.downloadFilterList(filter, forceUpdate = true)

        assertTrue(result.isFailure)
        assertEquals("old trie", File(cache, "7.trie").readText())
        assertEquals("old bloom", File(cache, "7.bloom").readText())
    }

    @Test
    fun `an interrupted pair install is finished on the next load`() = runTest {
        val filesDir = tempFolder.newFolder()
        val cache = File(filesDir, "remote_filters").apply { mkdirs() }
        File(cache, "7.trie").writeText("new trie")
        File(cache, "7.bloom").writeText("old bloom")
        File(cache, "7.bloom.pending").writeText("new bloom")

        val paths = manager(filesDir, zipBody = null).downloadFilterList(filter).getOrThrow()

        assertEquals("new bloom", File(paths.bloomPath!!).readText())
        assertEquals(setOf("7.trie", "7.bloom"), cache.list()!!.toSet())
    }

    @Test
    fun `a download that fails while writing leaves no temp file behind`() = runTest {
        val filesDir = tempFolder.newFolder()
        mockkConstructor(FileOutputStream::class)
        every { anyConstructed<FileOutputStream>().write(any<ByteArray>(), any(), any()) } throws
            IOException("No space left on device")
        try {
            val result = manager(filesDir, zipBody = null) { ByteReadChannel("data") }
                .downloadFilterList(filter, forceUpdate = true)

            assertTrue(result.isFailure)
        } finally {
            unmockkConstructor(FileOutputStream::class)
        }
        assertEquals(emptyList<String>(), File(filesDir, "remote_filters").list()!!.toList())
    }
}
