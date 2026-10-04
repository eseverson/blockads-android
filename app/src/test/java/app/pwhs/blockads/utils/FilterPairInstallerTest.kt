package app.pwhs.blockads.utils

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

class FilterPairInstallerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val dir by lazy { tempFolder.newFolder("remote_filters") }
    private val trie by lazy { File(dir, "7.trie") }
    private val bloom by lazy { File(dir, "7.bloom") }

    private fun scratch(name: String, text: String) = tempFolder.newFile(name).apply { writeText(text) }

    private fun oldPair() {
        trie.writeText("old trie")
        bloom.writeText("old bloom")
    }

    private fun assertPair(trieText: String, bloomText: String) {
        assertEquals(trieText, trie.readText())
        assertEquals(bloomText, bloom.readText())
    }

    @Test
    fun `install replaces both files and leaves nothing staged`() {
        oldPair()

        FilterPairInstaller.install(scratch("t", "new trie"), scratch("b", "new bloom"), trie, bloom)

        assertPair("new trie", "new bloom")
        assertEquals(setOf("7.trie", "7.bloom"), dir.list()!!.toSet())
    }

    @Test
    fun `a trie that cannot be installed keeps the old pair`() {
        bloom.writeText("old bloom")
        File(trie, "blocker").apply { parentFile!!.mkdirs(); writeText("x") }

        val error = runCatching {
            FilterPairInstaller.install(scratch("t", "new trie"), scratch("b", "new bloom"), trie, bloom)
        }.exceptionOrNull()

        assertTrue("got $error", error is IOException)
        assertEquals("old bloom", bloom.readText())
        assertEquals(setOf("7.trie", "7.bloom"), dir.list()!!.toSet())
    }

    @Test
    fun `a bloom that cannot be installed is finished by recover`() {
        trie.writeText("old trie")
        val blocker = File(bloom, "blocker").apply { parentFile!!.mkdirs(); writeText("x") }

        runCatching { FilterPairInstaller.install(scratch("t", "new trie"), scratch("b", "new bloom"), trie, bloom) }
        blocker.delete()
        bloom.delete()
        FilterPairInstaller.recover(trie, bloom)

        assertPair("new trie", "new bloom")
    }

    @Test
    fun `recover leaves the live pair alone when staging never finished`() {
        oldPair()
        File(dir, "7.trie.pending").writeText("half trie")
        File(dir, "7.bloom.pending").writeText("half bloom")

        FilterPairInstaller.recover(trie, bloom)

        assertPair("old trie", "old bloom")
    }
}
