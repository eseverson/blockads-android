package app.pwhs.blockads.utils

import java.io.File
import java.io.IOException

/**
 * Swaps a compiled .trie/.bloom pair into the fixed paths the engine loads together.
 *
 * Both files are staged as `*.pending` beside their targets and the trie is renamed in first, so a lone pending
 * bloom always means the trie is already installed; [recover] finishes that swap on the next load.
 * Renaming rather than copying over the live files also keeps the engine's mapping of the old trie intact.
 */
object FilterPairInstaller {

    fun install(newTrie: File, newBloom: File, trie: File, bloom: File) {
        val pendingTrie = pending(trie)
        val pendingBloom = pending(bloom)
        try {
            move(newTrie, pendingTrie)
            move(newBloom, pendingBloom)
            if (!pendingTrie.renameTo(trie)) throw IOException("Failed to install ${trie.name}")
        } catch (e: Exception) {
            pendingTrie.delete()
            pendingBloom.delete()
            throw e
        }
        // A concurrent recover() may already have moved it.
        if (!pendingBloom.renameTo(bloom) && pendingBloom.exists()) {
            throw IOException("Failed to install ${bloom.name}")
        }
    }

    fun recover(trie: File, bloom: File) {
        val pendingBloom = pending(bloom)
        if (pendingBloom.exists() && !pending(trie).exists()) pendingBloom.renameTo(bloom)
    }

    private fun pending(file: File) = File(file.parentFile, "${file.name}.pending")

    private fun move(from: File, to: File) {
        if (from.renameTo(to)) return
        from.copyTo(to, overwrite = true)
        from.delete()
    }
}
