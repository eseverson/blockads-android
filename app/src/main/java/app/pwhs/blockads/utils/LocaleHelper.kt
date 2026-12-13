package app.pwhs.blockads.utils

import android.app.LocaleManager
import android.content.Context
import android.os.Build
import java.io.File

object LocaleHelper {

    private const val APP_LANGUAGE_FILE = "app_language.txt"
    private const val DEFAULT_LANGUAGE = "en"

    /**
     * Persist the app's per-app language (Android 13+ system setting) into filesDir so the Go
     * local asset server (local.pwhs.app) renders in the matching language
     * (falling back to English when no per-app language is set).
     */
    fun syncLocalAssetLanguage(context: Context) {
        runCatching {
            val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val appLocales = context.getSystemService(LocaleManager::class.java)?.applicationLocales
                if (appLocales != null && !appLocales.isEmpty) {
                    appLocales[0]?.toLanguageTag() ?: DEFAULT_LANGUAGE
                } else {
                    DEFAULT_LANGUAGE
                }
            } else {
                DEFAULT_LANGUAGE
            }
            File(context.filesDir, APP_LANGUAGE_FILE).writeText(resolved)
        }
    }
}
