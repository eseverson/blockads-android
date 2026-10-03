package app.pwhs.blockads.data.repository

import app.pwhs.blockads.data.entities.FilterList
import app.pwhs.blockads.data.remote.models.FilterList as RemoteFilterList

internal data class CatalogSyncPlan(
    val inserts: List<FilterList>,
    val updates: List<FilterList>,
    val missingUpstream: List<FilterList>,
)

/**
 * Pairs catalog entries with local rows by catalog id. Built-ins stored before ids existed are recognized once by
 * source URL (then by name) and stamped with the id; user filters are never matched, whatever their name or URL.
 */
internal fun planCatalogSync(existing: List<FilterList>, incoming: List<RemoteFilterList>): CatalogSyncPlan {
    val unmatched = existing.toMutableList()
    val matches = arrayOfNulls<FilterList>(incoming.size)
    fun claim(index: Int, predicate: (FilterList) -> Boolean) {
        if (matches[index] != null) return
        unmatched.firstOrNull(predicate)?.let { matches[index] = it; unmatched.remove(it) }
    }
    // Id matches go first so a legacy backfill can't claim a row another entry owns by id.
    incoming.forEachIndexed { i, item ->
        if (item.id.isNotEmpty()) claim(i) { it.catalogId == item.id }
    }
    incoming.forEachIndexed { i, item ->
        val url = item.originalUrl?.takeIf { it.isNotEmpty() } ?: return@forEachIndexed
        claim(i) { it.isLegacyBuiltIn() && it.originalUrl == url }
        claim(i) { it.isLegacyBuiltIn() && it.url == url }
    }
    incoming.forEachIndexed { i, item -> claim(i) { it.isLegacyBuiltIn() && it.name == item.name } }
    return CatalogSyncPlan(
        inserts = incoming.filterIndexed { i, _ -> matches[i] == null }.map { it.toNewRow() },
        updates = incoming.mapIndexedNotNull { i, item ->
            matches[i]?.let { local -> local.syncedWith(item).takeIf { it != local } }
        },
        missingUpstream = unmatched.filter { it.isBuiltIn },
    )
}

private fun FilterList.isLegacyBuiltIn() = isBuiltIn && catalogId.isEmpty()

private fun RemoteFilterList.localCategory() = category ?: FilterList.CATEGORY_AD

private fun FilterList.syncedWith(item: RemoteFilterList): FilterList {
    val sourceUrl = item.originalUrl ?: originalUrl
    val zipUrl = item.downloadUrl ?: url
    return copy(
        url = zipUrl.ifEmpty { url },
        description = item.description ?: description,
        category = item.localCategory(),
        bloomUrl = item.bloomUrl.ifEmpty { bloomUrl },
        trieUrl = item.trieUrl.ifEmpty { trieUrl },
        domainCount = if (item.ruleCount > 0) item.ruleCount else domainCount,
        cssUrl = item.cssUrl ?: cssUrl,
        scriptletsUrl = item.scriptletsUrl ?: scriptletsUrl,
        ruleCount = if (item.ruleCount > 0) item.ruleCount else ruleCount,
        originalUrl = sourceUrl.ifEmpty { originalUrl },
        isBuiltIn = true,
        catalogId = item.id.ifEmpty { catalogId },
    )
}

private fun RemoteFilterList.toNewRow(): FilterList {
    val sourceUrl = originalUrl ?: ""
    return FilterList(
        name = name,
        url = downloadUrl?.ifEmpty { null } ?: sourceUrl,
        description = description ?: "",
        isEnabled = isEnabled,
        isBuiltIn = true,
        category = localCategory(),
        ruleCount = ruleCount,
        domainCount = ruleCount,
        bloomUrl = bloomUrl,
        trieUrl = trieUrl,
        cssUrl = cssUrl ?: "",
        scriptletsUrl = scriptletsUrl ?: "",
        originalUrl = sourceUrl,
        catalogId = id,
    )
}
