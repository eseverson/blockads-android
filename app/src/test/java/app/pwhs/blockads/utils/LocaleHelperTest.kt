package app.pwhs.blockads.utils

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File

@RunWith(RobolectricTestRunner::class)
class LocaleHelperTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @Test
    fun `sync overwrites a language left by a translated build with English`() {
        val file = File(context.filesDir, "app_language.txt")
        file.writeText("pt-BR")

        LocaleHelper.syncLocalAssetLanguage(context)

        assertEquals("en", file.readText())
    }
}
