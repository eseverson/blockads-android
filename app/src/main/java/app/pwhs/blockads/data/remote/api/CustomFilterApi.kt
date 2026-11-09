package app.pwhs.blockads.data.remote.api

import io.ktor.client.HttpClient
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import timber.log.Timber

/**
 * Response from the backend filter compiler API.
 */
data class BuildResponse(
    val downloadUrl: String,
    val ruleCount: Int,
    val fileSize: Long
)

/**
 * API service for calling the backend filter compiler.
 * Endpoint: POST https://complier.pwhs.app/api/build
 */
class CustomFilterApi(
    private val client: HttpClient
) {
    companion object {
        private const val BASE_URL = "https://complier.pwhs.app"
        private const val BUILD_ENDPOINT = "$BASE_URL/api/build"
    }

    /**
     * Calls the backend to compile a raw filter URL into optimized binary files.
     *
     * @param filterUrl The raw filter list URL to compile (e.g., "https://example.com/filter.txt")
     * @return [BuildResponse] containing the download URL and metadata
     * @throws CustomFilterException on API errors
     */
    suspend fun buildFilter(filterUrl: String): BuildResponse =
        buildFilter(listOf(filterUrl))

    /**
     * Calls the backend to compile multiple raw filter URLs into a single merged binary package.
     *
     * @param urls The list of filter list URLs to merge and compile
     * @param name Optional custom name for the merged filter
     * @return [BuildResponse] containing the download URL and metadata
     * @throws CustomFilterException on API errors
     */
    suspend fun buildFilter(urls: List<String>, name: String? = null): BuildResponse =
        withContext(Dispatchers.IO) {
            try {
                val endpoint = BUILD_ENDPOINT
                val cleanUrls = urls.map { it.trim() }.filter { it.isNotBlank() }
                if (cleanUrls.isEmpty()) {
                    throw CustomFilterException("No URLs provided")
                }

                val requestBody = if (cleanUrls.size == 1 && name.isNullOrBlank()) {
                    """{"url":"${escapeJson(cleanUrls.first())}"}"""
                } else {
                    val urlsJson = cleanUrls.joinToString(separator = ",", prefix = "[", postfix = "]") {
                        "\"${escapeJson(it)}\""
                    }
                    val nameJson = if (!name.isNullOrBlank()) ",\"name\":\"${escapeJson(name.trim())}\"" else ""
                    """{"urls":$urlsJson$nameJson}"""
                }

                Timber.d("Calling build API: $endpoint with body=$requestBody")

                val response = client.post(endpoint) {
                    contentType(ContentType.Application.Json)
                    setBody(requestBody)
                }

                val responseText = response.bodyAsText()
                Timber.d("Build API response: $responseText")
                val body = runCatching { Json.parseToJsonElement(responseText) as? JsonObject }.getOrNull()

                if (response.status.value != 200) {
                    val errorMsg = body.string("message")
                        ?: body.string("error")
                        ?: "Server returned ${response.status.value}"
                    throw CustomFilterException("Build failed: $errorMsg")
                }

                val status = body.string("status")
                if (status != "success") {
                    throw CustomFilterException("Build failed with status: $status")
                }

                val downloadUrl = body.string("downloadUrl")
                    ?: throw CustomFilterException("Missing downloadUrl in response")
                val ruleCount = (body?.get("ruleCount") as? JsonPrimitive)?.intOrNull ?: 0
                val fileSize = (body?.get("fileSize") as? JsonPrimitive)?.longOrNull ?: 0L

                BuildResponse(
                    downloadUrl = downloadUrl,
                    ruleCount = ruleCount,
                    fileSize = fileSize
                )
            } catch (e: CustomFilterException) {
                throw e
            } catch (e: Exception) {
                Timber.e(e, "Failed to call build API")
                throw CustomFilterException("Network error: ${e.message}", e)
            }
        }

    private fun escapeJson(str: String): String =
        str.replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")

    private fun JsonObject?.string(key: String): String? =
        (this?.get(key) as? JsonPrimitive)?.takeIf { it.isString }?.content
}

/**
 * Exception thrown by custom filter operations.
 */
class CustomFilterException(
    message: String,
    cause: Throwable? = null
) : Exception(message, cause)
