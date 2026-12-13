package app.foxlogin.frontend.hosted

import app.foxlogin.FoxLoginError
import app.foxlogin.Pkce
import app.foxlogin.SignInResult
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.queryOf
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.HttpUrl.Companion.toHttpUrl
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

// Pages Fox Login hosts for the application (sign-in, sign-up, reset password, sign-out), with
// PKCE: extension functions on FoxLoginFrontend and [createPkce].

private val HOSTED_PAGES = listOf("sign-in", "sign-up", "reset-password")
private val RANDOM = SecureRandom()

/** A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages. */
public fun createPkce(): Pkce {
    val bytes = ByteArray(32)
    RANDOM.nextBytes(bytes)
    val b64 = Base64.getUrlEncoder().withoutPadding()
    val verifier = b64.encodeToString(bytes)
    val challenge = b64.encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
    return Pkce(verifier, challenge)
}

/**
 * The URL of a page Fox Login hosts for the application; open it in a browser (a Custom Tab on
 * Android). [page] is `sign-in`, `sign-up` or `reset-password`; [locale] `en`, `tr` or `de`
 * (`null` leaves it out). Keep [state] (required) and the PKCE verifier from [createPkce]; the
 * page returns to [redirectUri] with `code`, `state` and `fox_region` for [handleHostedRedirect].
 */
public fun FoxLoginFrontend.hostedSignInUrl(
    redirectUri: String,
    state: String,
    codeChallenge: String,
    page: String = "sign-in",
    locale: String? = null,
): String {
    if (page !in HOSTED_PAGES) {
        throw FoxLoginError(
            status = 0,
            code = "invalid_field",
            message = "page must be sign-in, sign-up or reset-password.",
            details = mapOf("field" to "page"),
        )
    }
    if (state.isEmpty()) {
        throw FoxLoginError(status = 0, code = "invalid_state", message = "state is required: keep it and compare it on return.")
    }
    val operation =
        when (page) {
            "sign-up" -> "hosted.sign_up"
            "reset-password" -> "hosted.reset_password"
            else -> "hosted.sign_in"
        }
    val url =
        urlNow(discovery.peek(), operation, emptyMap()).toHttpUrl().newBuilder()
            .addQueryParameter("publishable_key", key)
            .addQueryParameter("redirect_uri", redirectUri)
            .addQueryParameter("state", state)
            .addQueryParameter("code_challenge", codeChallenge)
            .addQueryParameter("code_challenge_method", "S256")
    if (!locale.isNullOrEmpty()) url.addQueryParameter("locale", locale)
    return url.build().toString()
}

/**
 * Exchanges the [code] a hosted page returned for a session, at the region in `fox_region`
 * ([region]; `null` uses the entry host). A refusal is `invalid_grant` (400) with
 * `details["reason"]`.
 */
public suspend fun FoxLoginFrontend.exchangeHostedCode(code: String, codeVerifier: String, redirectUri: String, region: String? = null): SignInResult {
    val body =
        buildJsonObject {
            put("code", code)
            put("code_verifier", codeVerifier)
            put("redirect_uri", redirectUri)
        }.toString()
    val host = if (region.isNullOrBlank()) null else hostOf(region)
    return completeSignIn("client.hosted.token", body, host)
}

/**
 * Call with the full [url] a hosted page returned to and what you kept. Returns `null` when the
 * URL carries no `code`; throws `invalid_state` (400) unless its `state` is [state]; otherwise
 * exchanges the code at `fox_region` and signs the user in.
 */
public suspend fun FoxLoginFrontend.handleHostedRedirect(url: String, state: String, codeVerifier: String, redirectUri: String): SignInResult? {
    val q = queryOf(url)
    val code = q["code"]?.takeIf { it.isNotEmpty() } ?: return null
    val returned = q["state"]
    if (state.isEmpty() || returned == null ||
        !MessageDigest.isEqual(returned.toByteArray(Charsets.UTF_8), state.toByteArray(Charsets.UTF_8))
    ) {
        throw FoxLoginError(status = 400, code = "invalid_state", message = "The sign-in did not start in this app. Start again.")
    }
    return exchangeHostedCode(code, codeVerifier, redirectUri, q["fox_region"])
}

/**
 * The URL of the hosted sign-out page for the current session, at the user's region; `null` when
 * nobody is signed in or the stored session has no id (sessions stored before 0.10.0).
 */
public suspend fun FoxLoginFrontend.hostedSignOutUrl(redirectUri: String, state: String? = null, locale: String? = null): String? {
    ensureLoaded()
    val s = session ?: return null
    val sessionId = s.sessionId?.takeIf { it.isNotEmpty() } ?: return null
    val url =
        "${sessionHost()}${resolve("hosted.sign_out").path}".toHttpUrl().newBuilder()
            .addQueryParameter("publishable_key", key)
            .addQueryParameter("redirect_uri", redirectUri)
            .addQueryParameter("session_id", sessionId)
    if (!state.isNullOrEmpty()) url.addQueryParameter("state", state)
    if (!locale.isNullOrEmpty()) url.addQueryParameter("locale", locale)
    return url.build().toString()
}
