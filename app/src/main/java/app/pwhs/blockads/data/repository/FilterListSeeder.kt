package app.pwhs.blockads.data.repository

import android.content.Context
import app.pwhs.blockads.data.dao.FilterListDao
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.isSuccess
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonArray
import timber.log.Timber
import java.io.ByteArrayOutputStream

/**
 * Handles seeding of default and AdGuard-referenced filter lists from bundled assets
 * and syncing with the remote compiler API.
 */
class FilterListSeeder(
    private val context: Context,
    private val filterListDao: FilterListDao,
    private val client: HttpClient
) {
    companion object {
        private const val FILTER_LIST_JSON_URL = "https://complier.pwhs.app/api/filters/default"
        private const val BUNDLED_ASSET_PATH = "preset/default_filters.json"
    }

    private val jsonParser = Json {
        ignoreUnknownKeys = true
        isLenient = true
        coerceInputValues = true
    }

    suspend fun seedDefaultsIfNeeded() = withContext(Dispatchers.IO) {
        if (app.pwhs.blockads.BuildConfig.IS_STORE) {
            val builtIns = filterListDao.getAllSync().filter { it.isBuiltIn }
            if (builtIns.isNotEmpty()) {
                builtIns.forEach { filterListDao.delete(it) }
                Timber.d("Store flavor: deleted ${builtIns.size} built-in filters")
            }
            return@withContext
        }
        val existingBuiltIns = filterListDao.getAllSync().count { it.isBuiltIn }
        if (existingBuiltIns < 50) {
            seedFromBundledAsset()
            fetchAndSyncRemoteFilterLists()
        }
    }

    suspend fun seedFromBundledAsset() = withContext(Dispatchers.IO) {
        if (app.pwhs.blockads.BuildConfig.IS_STORE) {
            return@withContext
        }
        try {
            val assetJson = context.assets.open(BUNDLED_ASSET_PATH).bufferedReader().use { it.readText() }
            val bundledLists = parseFilterJson(assetJson)
            if (bundledLists.isNotEmpty()) {
                syncFilters(bundledLists, allowDelete = false)
                Timber.d("Seeded ${bundledLists.size} filters from bundled asset")
            }
        } catch (e: Exception) {
            Timber.e(e, "Failed to seed from bundled asset: $BUNDLED_ASSET_PATH")
        }
    }

    suspend fun fetchAndSyncRemoteFilterLists() = withContext(Dispatchers.IO) {
        if (app.pwhs.blockads.BuildConfig.IS_STORE) {
            return@withContext
        }
        try {
            val response = client.get(FILTER_LIST_JSON_URL)
            if (!response.status.isSuccess()) {
                Timber.e("HTTP ${response.status.value} fetching remote filter list JSON")
                return@withContext
            }
            val channel = response.bodyAsChannel()
            val buffer = ByteArray(256 * 1024)
            val output = ByteArrayOutputStream()
            while (!channel.isClosedForRead) {
                val read = channel.readAvailable(buffer)
                if (read > 0) output.write(buffer, 0, read)
            }
            val jsonString = output.toString(Charsets.UTF_8.name())
            val remoteLists = parseFilterJson(jsonString)
            if (remoteLists.isNotEmpty()) {
                val bundledNames = loadBundledNames()
                syncFilters(remoteLists, allowDelete = true, protectedNames = bundledNames)
                Timber.d("Synced ${remoteLists.size} filters from remote JSON")
            }
        } catch (e: Exception) {
            Timber.e(e, "Failed to fetch remote filter list JSON: ${e.message}")
        }
    }

    private fun loadBundledNames(): Set<String> {
        return try {
            val assetJson = context.assets.open(BUNDLED_ASSET_PATH).bufferedReader().use { it.readText() }
            parseFilterJson(assetJson).map { it.name }.toSet()
        } catch (e: Exception) {
            emptySet()
        }
    }

    private suspend fun syncFilters(
        incoming: List<app.pwhs.blockads.data.remote.models.FilterList>,
        allowDelete: Boolean,
        protectedNames: Set<String> = emptySet()
    ) {
        val plan = planCatalogSync(filterListDao.getAllSync(), incoming)
        plan.updates.forEach { filterListDao.update(it) }
        plan.inserts.forEach { filterListDao.insert(it) }

        if (allowDelete) {
            val obsolete = plan.missingUpstream.filter { it.name !in protectedNames }
            // An enabled list the catalog dropped stays as the user's own filter so blocking doesn't silently shrink.
            for (o in obsolete) {
                if (o.isEnabled) filterListDao.update(o.copy(isBuiltIn = false, catalogId = "")) else filterListDao.delete(o)
                Timber.d("Built-in filter left the catalog: ${o.name} (kept=${o.isEnabled})")
            }
        }
    }

    /** Decodes each catalog entry on its own so one malformed entry can't drop or mangle the rest. */
    internal fun parseFilterJson(json: String): List<app.pwhs.blockads.data.remote.models.FilterList> {
        val entries = try {
            jsonParser.parseToJsonElement(json).jsonArray
        } catch (e: Exception) {
            Timber.w(e, "Filter catalog is not a JSON array")
            return emptyList()
        }
        return entries.mapNotNull { entry ->
            runCatching { jsonParser.decodeFromJsonElement<app.pwhs.blockads.data.remote.models.FilterList>(entry) }
                .onFailure { Timber.w(it, "Skipping malformed filter catalog entry") }
                .getOrNull()
        }
    }
}
