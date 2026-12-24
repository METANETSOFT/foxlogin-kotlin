package app.foxlogin

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.util.Base64

// Helpers shared by the frontend core and its feature packages. Internal: not part of the API.

private val KEY_REGION_PATTERN = Regex("^pk_(?:live|test)_([a-z]{2})_")

/** `prt_tr_…` / `fit_eu_…`: the region a password reset or invitation token names. */
internal val TOKEN_REGION_PATTERN = Regex("^(prt|fit)_([a-z]{2})(?:[1-9][0-9]*)?_")

/** The region of a publishable key (`eu` for `pk_live_eu_…`); throws `invalid_publishable_key`. */
internal fun keyRegion(key: String): String {
    val match =
        KEY_REGION_PATTERN.find(key)
            ?: throw FoxLoginError(
                status = 0,
                code = "invalid_publishable_key",
                message = "The publishable key must look like pk_live_<region>_…",
            )
    return match.groupValues[1]
}

/** The PKCE S256 challenge of a verifier: base64url (no padding) of its SHA-256. */
internal fun s256(verifier: String): String =
    Base64.getUrlEncoder().withoutPadding()
        .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))

internal fun toJsonElement(value: Any?): JsonElement =
    when (value) {
        null -> JsonNull
        is JsonElement -> value
        is String -> JsonPrimitive(value)
        is Number -> JsonPrimitive(value)
        is Boolean -> JsonPrimitive(value)
        is Map<*, *> -> JsonObject(value.entries.associate { (k, v) -> k.toString() to toJsonElement(v) })
        is Iterable<*> -> JsonArray(value.map { toJsonElement(it) })
        else -> JsonPrimitive(value.toString())
    }

/** Query parameters of a URL (first value of each name, decoded); empty when it has none. */
internal fun queryOf(url: String): Map<String, String> {
    val query = runCatching { URI(url).rawQuery }.getOrNull() ?: return emptyMap()
    val out = LinkedHashMap<String, String>()
    for (pair in query.split('&')) {
        if (pair.isEmpty()) continue
        val i = pair.indexOf('=')
        val k = URLDecoder.decode(if (i < 0) pair else pair.substring(0, i), "UTF-8")
        val v = if (i < 0) "" else URLDecoder.decode(pair.substring(i + 1), "UTF-8")
        out.putIfAbsent(k, v)
    }
    return out
}

internal fun unknownOperation(id: String): FoxLoginError =
    FoxLoginError(status = 0, code = "unknown_operation", message = "No operation named $id in the discovery document or this SDK.")

internal fun notCallable(id: String, server: String): FoxLoginError =
    FoxLoginError(
        status = 0,
        code = "operation_not_callable",
        message = "$id is served by the $server server; this client calls only end-user (region) operations.",
    )

/** [value] percent-encoded as one path segment: only `A-Z a-z 0-9 - . _ ~` stay as they are. */
internal fun encodePathSegment(value: String): String {
    val out = StringBuilder()
    for (b in value.toByteArray(Charsets.UTF_8)) {
        val c = b.toInt() and 0xff
        val ch = c.toChar()
        if (ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch == '-' || ch == '.' || ch == '_' || ch == '~') {
            out.append(ch)
        } else {
            out.append('%').append("0123456789ABCDEF"[c shr 4]).append("0123456789ABCDEF"[c and 15])
        }
    }
    return out.toString()
}

private val PLACEHOLDER = Regex("\\{([^}/]+)\\}")

/** [template] with every `{name}` replaced by the encoded value of [params]; a missing one throws `invalid_request`. */
internal fun fillPath(template: String, params: Map<String, String>): String =
    PLACEHOLDER.replace(template) { m ->
        val name = m.groupValues[1]
        val value =
            params[name]
                ?: throw FoxLoginError(status = 0, code = "invalid_request", message = "The path parameter $name is missing.")
        encodePathSegment(value)
    }

/** `?k=v&…` with every name and value percent-encoded; empty for no parameters. */
internal fun queryString(query: Map<String, String>): String =
    if (query.isEmpty()) "" else query.entries.joinToString("&", prefix = "?") { (k, v) -> "${encodePathSegment(k)}=${encodePathSegment(v)}" }
