package app.pwhs.blockads.utils

import android.app.LocaleManager
import android.content.Context
import android.os.LocaleList
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
class LocaleHelperTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    private fun syncedLanguage(): String = File(context.filesDir, "app_language.txt").readText()

    @Config(sdk = [33])
    @Test
    fun `sync writes the per-app language on API 33`() {
        context.getSystemService(LocaleManager::class.java).applicationLocales = LocaleList.forLanguageTags("pt-BR")

        LocaleHelper.syncLocalAssetLanguage(context)

        assertEquals("pt-BR", syncedLanguage())
    }

    @Config(sdk = [33])
    @Test
    fun `sync falls back to English without a per-app language`() {
        context.getSystemService(LocaleManager::class.java).applicationLocales = LocaleList.getEmptyLocaleList()

        LocaleHelper.syncLocalAssetLanguage(context)

        assertEquals("en", syncedLanguage())
    }

    @Config(sdk = [28])
    @Test
    fun `sync falls back to English before API 33`() {
        LocaleHelper.syncLocalAssetLanguage(context)

        assertEquals("en", syncedLanguage())
    }
}
