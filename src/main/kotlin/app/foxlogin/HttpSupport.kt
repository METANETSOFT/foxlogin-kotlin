package app.foxlogin

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException

/** The JSON codec shared across the SDK. */
internal val json: Json = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
}

private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

/** Shared JSON request helper used by [FoxLoginClient]. */
internal class HttpSupport(private val httpClient: OkHttpClient) {

    /**
     * POSTs [body] (already-encoded JSON, or null for no body) to [url] and decodes the response
     * with [decode]. Throws [FoxLoginError] on any network or HTTP failure.
     */
    suspend fun <T> post(
        url: String,
        headers: Map<String, String>,
        body: String?,
        decode: (String) -> T,
    ): T = send(url, headers, body, method = "POST", decode = decode)

    /** GETs [url] and decodes the response with [decode]. Throws [FoxLoginError] on failure. */
    suspend fun <T> get(
        url: String,
        headers: Map<String, String>,
        decode: (String) -> T,
    ): T = send(url, headers, null, method = "GET", decode = decode)

    /** PATCHes [body] (already-encoded JSON) to [url] and decodes the response with [decode]. */
    suspend fun <T> patch(
        url: String,
        headers: Map<String, String>,
        body: String,
        decode: (String) -> T,
    ): T = send(url, headers, body, method = "PATCH", decode = decode)

    /**
     * Sends [method] with [body] (already-encoded JSON, or `null`) to [url]. An empty answer
     * (204 or no body) returns [emptyValue] when given, `Unit` otherwise.
     */
    suspend fun <T> send(
        url: String,
        headers: Map<String, String>,
        body: String?,
        method: String,
        emptyValue: T? = null,
        decode: (String) -> T,
    ): T = withContext(Dispatchers.IO) {
        val requestBuilder = Request.Builder().url(url)
        requestBuilder.addHeader("Accept", "application/json")
        if (body != null) requestBuilder.addHeader("Content-Type", "application/json")
        for ((k, v) in headers) requestBuilder.addHeader(k, v)
        when {
            method == "GET" -> requestBuilder.get()
            method == "DELETE" && body == null -> requestBuilder.delete()
            else -> requestBuilder.method(method, (body ?: "").toRequestBody(JSON_MEDIA_TYPE))
        }

        val response: Response =
            try {
                httpClient.newCall(requestBuilder.build()).execute()
            } catch (cause: IOException) {
                throw FoxLoginError(
                    status = 0,
                    code = "network_error",
                    message = "Could not reach Fox Login: ${cause.message}",
                    retryable = true,
                )
            }

        response.use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw errorFrom(resp, text)
            }
            if (resp.code == 204 || text.isBlank()) {
                @Suppress("UNCHECKED_CAST")
                emptyValue ?: (Unit as T)
            } else {
                decode(text)
            }
        }
    }

    private fun errorFrom(response: Response, text: String): FoxLoginError {
        val root = runCatching { json.parseToJsonElement(text) as? JsonObject }.getOrNull()
        val errorObj = (root?.get("error") as? JsonObject)

        val code = errorObj?.stringOrNull("code") ?: "http_error"
        val message = errorObj?.stringOrNull("message") ?: "HTTP ${response.code}"
        val retryableField = errorObj?.booleanOrNull("retryable") ?: false
        val region = errorObj?.stringOrNull("region")
        val details: Map<String, Any?> =
            (errorObj?.get("details") as? JsonObject)?.mapValues { (_, v) -> jsonToAny(v) } ?: emptyMap()
        val retryAfterHeader = response.header("Retry-After")?.toLongOrNull()
        val retryable = retryableField || response.code == 429 || response.code >= 500

        return FoxLoginError(
            status = response.code,
            code = code,
            message = message,
            retryable = retryable,
            retryAfter = retryAfterHeader,
            region = region,
            details = details,
        )
    }
}

private fun JsonObject.stringOrNull(key: String): String? =
    (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

private fun JsonObject.booleanOrNull(key: String): Boolean? =
    (this[key] as? JsonPrimitive)?.booleanOrNull

private fun jsonToAny(element: JsonElement): Any? =
    when (element) {
        is JsonNull -> null
        is JsonPrimitive ->
            element.booleanOrNull
                ?: element.longOrNullCompat()
                ?: element.doubleOrNullCompat()
                ?: element.contentOrNull
        is JsonArray -> element.map { jsonToAny(it) }
        is JsonObject -> element.mapValues { (_, v) -> jsonToAny(v) }
    }

private fun JsonPrimitive.longOrNullCompat(): Long? = this.contentOrNull?.toLongOrNull()

private fun JsonPrimitive.doubleOrNullCompat(): Double? = this.contentOrNull?.toDoubleOrNull()
