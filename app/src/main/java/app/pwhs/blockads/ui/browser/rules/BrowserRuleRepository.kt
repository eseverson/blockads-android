package app.pwhs.blockads.ui.browser.rules

import app.pwhs.blockads.ui.browser.interceptor.BrowserAdBlocker
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.client.statement.request
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import timber.log.Timber

/**
 * Repository interface for managing browser ad blocking rules dynamically.
 */
interface BrowserRuleRepository {
    val currentRules: StateFlow<BrowserRulePackage>
    val updateStatus: StateFlow<BrowserRuleUpdateStatus>

    suspend fun checkAndUpdate(customUrl: String? = null): Result<Boolean>
    suspend fun checkAndUpdateModules(customUrl: String? = null): Result<Boolean>
    suspend fun resetToDefaults()
}

/**
 * Implementation of [BrowserRuleRepository].
 */
class BrowserRuleRepositoryImpl(
    private val storage: BrowserRuleStorage,
    private val client: HttpClient,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) : BrowserRuleRepository {

    companion object {
        const val DEFAULT_RULES_URL =
            "https://filter.pwhs.app/rules/browser_rules.json"
        const val DEFAULT_MODULES_URL =
            "https://filter.pwhs.app/rules/modules.json"
    }

    private val json = Json {
        ignoreUnknownKeys = true
        isLenient = true
    }

    private val _currentRules = MutableStateFlow(storage.getActivePackage())
    override val currentRules: StateFlow<BrowserRulePackage> = _currentRules.asStateFlow()

    private val _updateStatus = MutableStateFlow<BrowserRuleUpdateStatus>(BrowserRuleUpdateStatus.Idle)
    override val updateStatus: StateFlow<BrowserRuleUpdateStatus> = _updateStatus.asStateFlow()

    init {
        // Initialize BrowserAdBlocker with the active rule set immediately
        BrowserAdBlocker.applyRulePackage(_currentRules.value)
    }

    override suspend fun checkAndUpdate(customUrl: String?): Result<Boolean> = withContext(ioDispatcher) {
        val targetUrl = customUrl ?: DEFAULT_RULES_URL
        _updateStatus.value = BrowserRuleUpdateStatus.Checking

        if (!isHttps(targetUrl)) {
            val err = "Rule source must use https"
            Timber.w("Refusing browser rules from %s: %s", targetUrl, err)
            _updateStatus.value = BrowserRuleUpdateStatus.Error(err)
            return@withContext Result.failure(IllegalArgumentException(err))
        }

        try {
            Timber.d("Checking for browser rule updates from: %s", targetUrl)
            val response = client.get(targetUrl)
            if (!response.isHttps()) {
                val err = "Rule source redirected off https"
                Timber.w("Failed to fetch browser rules: %s", err)
                _updateStatus.value = BrowserRuleUpdateStatus.Error(err)
                return@withContext Result.failure(IllegalStateException(err))
            }
            if (response.status.value !in 200..299) {
                val err = "Server returned HTTP ${response.status.value}"
                Timber.w("Failed to fetch browser rules: %s", err)
                _updateStatus.value = BrowserRuleUpdateStatus.Error(err)
                return@withContext Result.failure(IllegalStateException(err))
            }

            val responseText = response.bodyAsText()
            if (responseText.isBlank()) {
                val err = "Empty response received from rule server"
                _updateStatus.value = BrowserRuleUpdateStatus.Error(err)
                return@withContext Result.failure(IllegalStateException(err))
            }

            val remotePackage = json.decodeFromString<BrowserRulePackage>(responseText)
            val active = _currentRules.value

            // Never take a lower version: getActivePackage() would drop it for the bundled one on the next launch.
            if (remotePackage.version < active.version ||
                (remotePackage.version == active.version && remotePackage.adDomains.size <= active.adDomains.size)
            ) {
                Timber.i("Browser rules are already up to date (v%d)", active.version)
                _updateStatus.value = BrowserRuleUpdateStatus.UpToDate(active.version)
                return@withContext Result.success(false)
            }

            val finalPackage = remotePackage.copy(
                cosmeticCss = resolveRemote("cosmeticCss", remotePackage.cosmeticCss),
                scriptletsJs = resolveRemote("scriptletsJs", remotePackage.scriptletsJs),
            )

            // Save and hot-reload in-memory rules
            val saved = storage.savePackage(finalPackage)
            if (saved) {
                _currentRules.value = finalPackage
                BrowserAdBlocker.applyRulePackage(finalPackage)
                _updateStatus.value = BrowserRuleUpdateStatus.Updated(
                    version = finalPackage.version,
                    domainsCount = finalPackage.adDomains.size
                )
                Timber.i("Updated browser rules to v%d with %d domains", finalPackage.version, finalPackage.adDomains.size)
                Result.success(true)
            } else {
                val err = "Failed to save updated rules to local storage"
                _updateStatus.value = BrowserRuleUpdateStatus.Error(err)
                Result.failure(IllegalStateException(err))
            }
        } catch (e: Exception) {
            Timber.e(e, "Error updating browser rules")
            _updateStatus.value = BrowserRuleUpdateStatus.Error(e.localizedMessage ?: "Network error")
            Result.failure(e)
        }
    }

    override suspend fun checkAndUpdateModules(customUrl: String?): Result<Boolean> = withContext(ioDispatcher) {
        val targetUrl = customUrl ?: DEFAULT_MODULES_URL
        try {
            Timber.d("Checking for modular rule updates from: %s", targetUrl)
            val response = client.get(targetUrl)
            if (response.status.value !in 200..299) {
                val err = "Server returned HTTP ${response.status.value}"
                Timber.w("Failed to fetch modules.json: %s", err)
                return@withContext Result.failure(IllegalStateException(err))
            }
            val text = response.bodyAsText()
            if (text.isBlank()) {
                return@withContext Result.failure(IllegalStateException("Empty modules response"))
            }
            json.decodeFromString<app.pwhs.blockads.data.models.ModulesPackage>(text)
            val saved = storage.saveModulesJson(text)
            Timber.i("Successfully updated modules.json from remote")
            Result.success(saved)
        } catch (e: Exception) {
            Timber.e(e, "Error updating modules.json")
            Result.failure(e)
        }
    }

    /**
     * Returns inline CSS/JS as-is, or fetches it when given as a URL. The result is injected into
     * every page, so only https is accepted (including after redirects); a URL that can't be
     * fetched that way yields null so the bundled asset is used instead of the URL text.
     */
    private suspend fun resolveRemote(field: String, value: String?): String? {
        val trimmed = value?.trim() ?: return null
        if (!trimmed.startsWith("http://", ignoreCase = true) && !trimmed.startsWith("https://", ignoreCase = true)) {
            return value
        }
        if (!isHttps(trimmed)) {
            Timber.w("Refusing non-https %s URL: %s", field, trimmed)
            return null
        }
        return runCatching {
            val res = client.get(trimmed)
            if (res.isHttps() && res.status.value in 200..299) res.bodyAsText() else null
        }.onFailure { Timber.w(it, "Failed to resolve remote %s URL: %s", field, trimmed) }.getOrNull()
    }

    private fun isHttps(url: String): Boolean =
        runCatching { Url(url.trim()).protocol == URLProtocol.HTTPS }.getOrDefault(false)

    private fun HttpResponse.isHttps(): Boolean = request.url.protocol == URLProtocol.HTTPS

    override suspend fun resetToDefaults(): Unit = withContext(ioDispatcher) {
        val defaults = storage.resetToDefaults()
        _currentRules.value = defaults
        BrowserAdBlocker.applyRulePackage(defaults)
        _updateStatus.value = BrowserRuleUpdateStatus.Idle
        Timber.i("Reset browser rules to baseline defaults (v%d)", defaults.version)
    }
}
