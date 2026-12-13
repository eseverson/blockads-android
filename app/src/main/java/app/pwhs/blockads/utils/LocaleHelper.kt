package app.pwhs.blockads.utils

import android.content.Context
import java.io.File

object LocaleHelper {

    private const val APP_LANGUAGE_FILE = "app_language.txt"
    private const val APP_LANGUAGE = "en"

    /**
     * Pins the Go local asset server (local.pwhs.app) to English, the app's only language. Overwrites whatever an
     * older, translated build wrote there.
     */
    fun syncLocalAssetLanguage(context: Context) {
        runCatching { File(context.filesDir, APP_LANGUAGE_FILE).writeText(APP_LANGUAGE) }
    }
}
