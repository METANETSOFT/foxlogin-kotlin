package app.foxlogin.frontend.social

import app.foxlogin.FoxLoginError
import app.foxlogin.GoogleRedirect
import app.foxlogin.RedirectResult
import app.foxlogin.SignInResult
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.normalizePhone
import app.foxlogin.toJsonElement
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.HttpUrl.Companion.toHttpUrl
import java.net.URI
import java.net.URLDecoder

// Social sign-in (Google, Microsoft, GitHub, Apple): extension functions on FoxLoginFrontend.
// `import app.foxlogin.frontend.social.*` only where social sign-in is used.

private val SOCIAL_PROVIDERS = listOf("google", "microsoft", "github", "apple")

/**
 * Reads the URL a social sign-in (Google, Microsoft, GitHub, Apple) or a magic link returned to
 * (e.g. `myapp://auth?fox_code=…&state=…`). Returns `null` when [url] is not a Fox Login return
 * (no `fox_code`, `fox_status`, `fox_error` or `fox_magic`). [handleRedirect] does the parsing
 * and the next call for you.
 * A new user may need the country first ([GoogleRedirect.countryRequired]) or the application's
 * required fields ([GoogleRedirect.profileRequired], with `fields` and maybe `country`); then
 * call [completeGoogleSignUp].
 *
 * When you passed a `state` to [googleSignInUrl], pass the same value as [expectedState]: a
 * different `state` throws [FoxLoginError] with code `invalid_state`. A magic link
 * ([GoogleRedirect.magicToken]) is not checked: it may be opened on another device than the one
 * that asked for it.
 */
public fun parseGoogleRedirect(url: String, expectedState: String? = null): GoogleRedirect? {
    val query = runCatching { URI(url).rawQuery }.getOrNull() ?: return null
    val q =
        query.split('&').filter { it.isNotEmpty() }.associate { pair ->
            val i = pair.indexOf('=')
            val k = if (i < 0) pair else pair.substring(0, i)
            val v = if (i < 0) "" else pair.substring(i + 1)
            URLDecoder.decode(k, "UTF-8") to URLDecoder.decode(v, "UTF-8")
        }
    if ("fox_code" !in q && "fox_status" !in q && "fox_error" !in q && "fox_magic" !in q) return null
    q["fox_magic"]?.takeIf { it.isNotEmpty() }?.let {
        return GoogleRedirect(magicToken = it, state = q["state"], region = q["fox_region"]?.takeIf { r -> r.isNotEmpty() })
    }
    if (expectedState != null && q["state"] != expectedState) {
        throw FoxLoginError(
            status = 400,
            code = "invalid_state",
            message = "The sign-in did not start in this app. Start again.",
        )
    }
    q["fox_error"]?.let { return GoogleRedirect(error = it, state = q["state"]) }
    if (q["fox_status"] == "country_required") {
        return GoogleRedirect(ticket = q["fox_ticket"] ?: "", state = q["state"], status = "country_required")
    }
    if (q["fox_status"] == "profile_required") {
        return GoogleRedirect(
            ticket = q["fox_ticket"] ?: "",
            state = q["state"],
            status = "profile_required",
            fields = (q["fox_fields"] ?: "").split(',').filter { it.isNotEmpty() },
            country = q["fox_country"]?.takeIf { it.isNotEmpty() },
        )
    }
    return GoogleRedirect(code = q["fox_code"], state = q["state"], region = q["fox_region"]?.takeIf { it.isNotEmpty() })
}

/**
 * The URL that starts Google sign-in; open it in a browser (a Custom Tab on Android).
 * [redirectUri] must be one of the application's redirect URLs. Fox Login picks the Google app
 * itself (its own, or the application's own when set up in the dashboard), so the URL is the
 * same in both modes. Read the return with [handleRedirect].
 */
public fun FoxLoginFrontend.googleSignInUrl(redirectUri: String, state: String? = null, country: String? = null): String =
    oauthSignInUrl("google", redirectUri, state, country)

/**
 * The URL that starts sign-in with [provider] (`google`, `microsoft`, `github` or `apple`); open
 * it in a browser (a Custom Tab on Android). The return is handled the same way for every
 * provider: [handleRedirect] (or [parseGoogleRedirect]). Any other provider throws
 * [FoxLoginError] `invalid_provider` (status 0, `details["field"] = "provider"`).
 */
public fun FoxLoginFrontend.oauthSignInUrl(provider: String, redirectUri: String, state: String? = null, country: String? = null): String {
    if (provider !in SOCIAL_PROVIDERS) {
        throw FoxLoginError(
            status = 0,
            code = "invalid_provider",
            message = "Provider must be one of: google, microsoft, github, apple.",
            details = mapOf("field" to "provider"),
        )
    }
    val doc = discovery.peek()
    val url =
        urlNow(doc, "oauth.start", mapOf("provider" to provider)).toHttpUrl().newBuilder()
            .addQueryParameter("publishable_key", key)
            .addQueryParameter("redirect_uri", redirectUri)
    if (!state.isNullOrEmpty()) url.addQueryParameter("state", state)
    if (!country.isNullOrEmpty()) url.addQueryParameter("country", country)
    return url.build().toString()
}

/**
 * Call with the full URL a social sign-in returned to. Returns `null` when [url] is not a social
 * sign-in return, also for a magic link (`fox_magic`: use
 * `app.foxlogin.frontend.magiclink.handleMagicLinkRedirect`); otherwise exchanges `fox_code` at
 * the user's region ([RedirectResult.Completed]), or, for a new user, asks first
 * ([RedirectResult.CountryRequired], [RedirectResult.ProfileRequired]; then call
 * [completeGoogleSignUp]). `fox_error` throws [FoxLoginError] with that code (not retryable for
 * `access_denied` and `email_not_verified`); a `state` other than [expectedState] throws
 * `invalid_state`.
 */
public suspend fun FoxLoginFrontend.handleRedirect(url: String, expectedState: String? = null): RedirectResult? {
    val r = parseGoogleRedirect(url, expectedState) ?: return null
    if (r.magicToken != null) return null
    r.error?.let { err ->
        throw FoxLoginError(
            status = 400,
            code = err,
            message = "The sign-in did not finish ($err).",
            retryable = err != "access_denied" && err != "email_not_verified",
        )
    }
    if (r.profileRequired) return RedirectResult.ProfileRequired(r.ticket ?: "", r.fields, r.country)
    if (r.countryRequired) return RedirectResult.CountryRequired(r.ticket ?: "")
    val code = r.code?.takeIf { it.isNotEmpty() } ?: return null
    return RedirectResult.Completed(exchangeGoogleCode(code, r.region))
}

/**
 * Exchanges the `fox_code` from a social sign-in return for a session, like `signIn`. Pass
 * [GoogleRedirect.region] (`fox_region`) as [region]: the code is exchanged at the region that
 * issued it, which may not be the entry one.
 */
public suspend fun FoxLoginFrontend.exchangeGoogleCode(code: String, region: String? = null): SignInResult {
    val body = buildJsonObject { put("code", code) }.toString()
    val host = if (region.isNullOrEmpty()) null else hostOf(region)
    return completeSignIn("client.oauth.token", body, host)
}

/**
 * New social user ([GoogleRedirect.countryRequired] or [GoogleRedirect.profileRequired]):
 * creates the account and signs in. [country] is needed unless the redirect carried one
 * ([GoogleRedirect.country]); [profile] holds the required fields from `profile_required` (and
 * optional ones). Field errors (`missing_field`, `invalid_field`, `field_taken`) can be fixed
 * and sent again with the same [ticket]. A `phone` in [profile] that is not an international
 * number throws `invalid_field` (status 0) before anything is sent.
 */
public suspend fun FoxLoginFrontend.completeGoogleSignUp(
    ticket: String,
    country: String? = null,
    profile: Map<String, Any?>? = null,
): SignInResult {
    val phone = profile?.get("phone")
    if (phone is String && phone.isNotBlank() && normalizePhone(phone) == null) throw invalidPhone()
    val body =
        buildJsonObject {
            put("ticket", ticket)
            if (country != null) put("country", country)
            if (profile != null) put("profile", toJsonElement(profile))
        }.toString()
    return completeSignIn("client.oauth.complete", body)
}
