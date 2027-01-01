package app.foxlogin.frontend.social

import app.foxlogin.FoxLoginError
import app.foxlogin.GoogleRedirect
import app.foxlogin.RedirectResult
import app.foxlogin.SignInResult
import app.foxlogin.SocialAccount
import app.foxlogin.SocialAccountList
import app.foxlogin.SocialEmailCodeSent
import app.foxlogin.SocialLinkStart
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.frontend.SocialPending
import app.foxlogin.frontend.hosted.createPkce
import app.foxlogin.s256
import app.foxlogin.normalizePhone
import app.foxlogin.toJsonElement
import app.foxlogin.json
import kotlinx.serialization.decodeFromString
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
 * different `state` throws [FoxLoginError] with code `invalid_state`. The state of a magic link
 * ([GoogleRedirect.magicToken]) is not compared: the link is bound to the client that asked for it
 * by its PKCE verifier.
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
    if (q["fox_status"] == "email_code_required" || q["fox_status"] == "social_link_ready") {
        return GoogleRedirect(
            ticket = q["fox_ticket"] ?: "",
            state = q["state"],
            status = q["fox_status"],
            region = q["fox_region"]?.takeIf { it.isNotEmpty() },
        )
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
public fun FoxLoginFrontend.googleSignInUrl(redirectUri: String, state: String? = null, country: String? = null, codeChallenge: String? = null): String =
    oauthSignInUrl("google", redirectUri, state, country, codeChallenge)

/**
 * The URL that starts sign-in with [provider] (`google`, `microsoft`, `github` or `apple`); open
 * it in a browser (a Custom Tab on Android). The return is handled the same way for every
 * provider: [handleRedirect] (or [parseGoogleRedirect]). Any other provider throws
 * [FoxLoginError] `invalid_provider` (status 0, `details["field"] = "provider"`).
 */
public fun FoxLoginFrontend.oauthSignInUrl(provider: String, redirectUri: String, state: String? = null, country: String? = null, codeChallenge: String? = null): String {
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
    // state and PKCE are mandatory. Without codeChallenge the SDK makes both (or uses your state),
    // keeps them 15 minutes and reuses a live pair, so one URL per provider button stays valid.
    var sentState = state?.takeIf { it.isNotEmpty() }
    var challenge = codeChallenge
    if (challenge == null) {
        synchronized(this) {
            val kept = socialPending?.takeIf { it.isLive }
            val value = sentState ?: kept?.state ?: createPkce().verifier
            val verifier = kept?.verifier ?: createPkce().verifier
            socialPending = SocialPending(value, verifier)
            sentState = value
            challenge = s256(verifier)
        }
    }
    if (sentState == null) {
        throw FoxLoginError(status = 0, code = "invalid_state", message = "Pass state together with codeChallenge.")
    }
    url.addQueryParameter("state", sentState)
    url.addQueryParameter("code_challenge", challenge)
    url.addQueryParameter("code_challenge_method", "S256")
    if (!country.isNullOrEmpty()) url.addQueryParameter("country", country)
    return url.build().toString()
}

/**
 * Call with the full URL a social sign-in returned to. Returns `null` when [url] is not a social
 * sign-in return, also for a magic link (`fox_magic`: use
 * `app.foxlogin.frontend.magiclink.handleMagicLinkRedirect`); otherwise exchanges `fox_code` at
 * the user's region ([RedirectResult.Completed]), or, for a new user, asks first
 * ([RedirectResult.CountryRequired], [RedirectResult.ProfileRequired]; then call
 * [completeGoogleSignUp]). An email the provider did not verify gives
 * [RedirectResult.EmailCodeRequired] ([startSocialEmailCode], [finishSocialEmailCode]); the
 * return of [startSocialLink] gives [RedirectResult.SocialLinkReady] ([finishSocialLink]).
 * `fox_error` throws [FoxLoginError] with that code (not retryable for `access_denied`,
 * `email_not_verified` and `social_account_in_use`); a `state` other than [expectedState] throws
 * `invalid_state`.
 */
public suspend fun FoxLoginFrontend.handleRedirect(url: String, expectedState: String? = null, codeVerifier: String? = null): RedirectResult? {
    // Read without a state first: a sign-in link carries none and is not handled here.
    val parsed = parseGoogleRedirect(url) ?: return null
    if (parsed.magicToken != null) return null
    val expected = expectedState ?: socialPending?.takeIf { it.isLive }?.state
    val r = parseGoogleRedirect(url, expected) ?: return null
    // A provider's own error is reported as it is, and a ready account link needs the signed-in
    // user who started it; nothing else passes without a state.
    if (expected == null && r.error == null && !r.socialLinkReady) {
        throw FoxLoginError(status = 400, code = "invalid_state", message = "The sign-in did not start in this app. Start again.")
    }
    r.error?.let { err ->
        throw FoxLoginError(
            status = 400,
            code = err,
            message = "The sign-in did not finish ($err).",
            retryable = err != "access_denied" && err != "email_not_verified" && err != "social_account_in_use",
        )
    }
    if (r.emailCodeRequired) return RedirectResult.EmailCodeRequired(r.ticket ?: "", r.region)
    if (r.socialLinkReady) return RedirectResult.SocialLinkReady(r.ticket ?: "", r.region)
    if (r.profileRequired) return RedirectResult.ProfileRequired(r.ticket ?: "", r.fields, r.country)
    if (r.countryRequired) return RedirectResult.CountryRequired(r.ticket ?: "")
    val code = r.code?.takeIf { it.isNotEmpty() } ?: return null
    return RedirectResult.Completed(exchangeGoogleCode(code, r.region, codeVerifier))
}

/**
 * Exchanges the `fox_code` from a social sign-in return for a session, like `signIn`. Pass
 * [GoogleRedirect.region] (`fox_region`) as [region]: the code is exchanged at the region that
 * issued it, which may not be the entry one.
 */
public suspend fun FoxLoginFrontend.exchangeGoogleCode(code: String, region: String? = null, codeVerifier: String? = null): SignInResult {
    val verifier = codeVerifier ?: socialPending?.takeIf { it.isLive }?.verifier
    val body =
        buildJsonObject {
            put("code", code)
            if (verifier != null) put("code_verifier", verifier)
        }.toString()
    val host = if (region.isNullOrEmpty()) null else hostOf(region)
    val result = completeSignIn("client.oauth.token", body, host)
    if (codeVerifier == null) socialPending = null
    return result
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

// ---- Native sign-in: ID tokens from Android's Credential Manager or Apple ----

private val NATIVE_PROVIDERS = listOf("google", "apple")
private val NONCE_RANDOM = java.security.SecureRandom()

/**
 * The nonce of one native sign-in. Give [hashed] (the SHA-256 of [raw], lowercase hex) to the
 * provider: `GetGoogleIdOption.Builder().setNonce(nonce.hashed)` or Apple's request `nonce`.
 * Send [raw] to [signInWithIdToken]: Fox Login checks that the token carries its hash. Make a new
 * one for every sign-in; each works once.
 */
public data class NativeNonce(val raw: String, val hashed: String) {
    public companion object {
        /** A new random nonce (32 bytes, base64url) and its SHA-256. */
        public fun create(): NativeNonce {
            val bytes = ByteArray(32).also { NONCE_RANDOM.nextBytes(it) }
            val raw = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
            return NativeNonce(raw, sha256Hex(raw))
        }

        /** SHA-256 of [value] in lowercase hex: what the provider must put in the token. */
        public fun sha256Hex(value: String): String =
            java.security.MessageDigest.getInstance("SHA-256")
                .digest(value.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
    }
}

/** What [signInWithIdToken] answers. */
public sealed class NativeSignInResult {
    /** Signed in, or a second factor is needed: [result] as from any other sign-in. */
    public data class Completed(val result: SignInResult) : NativeSignInResult()

    /** A new user: ask for the country, then call [completeGoogleSignUp] with [ticket]. */
    public data class CountryRequired(val ticket: String) : NativeSignInResult()

    /**
     * The provider's verified email belongs to an existing account: nobody is signed in. The
     * person proves the account is theirs at [region] (`POST /v1/client/oauth/link/start` and
     * `/v1/client/oauth/link` with [ticket]), or signs in the way they used before.
     */
    public data class LinkRequired(val ticket: String, val region: String?) : NativeSignInResult()

    /**
     * The provider did not verify the email: nobody is signed in yet. Send a code with
     * [startSocialEmailCode] ([ticket], [region]) and finish with [finishSocialEmailCode].
     */
    public data class EmailCodeRequired(val ticket: String, val region: String?) : NativeSignInResult()
}

/**
 * Native sign-in: signs in with an ID token the app got on the device, without a browser.
 *
 * - Google on Android: Credential Manager's bottom sheet (`GetGoogleIdOption` or
 *   `GetSignInWithGoogleOption`, with your Web client ID as `serverClientId` and
 *   `nonce.hashed` as the nonce) gives `GoogleIdTokenCredential.idToken`.
 * - Apple: the identity token of Sign in with Apple (on Android there is no Apple sheet: use
 *   [oauthSignInUrl] with `apple` in a Custom Tab instead).
 *
 * [provider] is `google` or `apple`; [nonce] is [NativeNonce.raw]. [country] creates a new user
 * at once (else [NativeSignInResult.CountryRequired]); [profile] holds the application's
 * user fields for a new user; [name] is the name Apple gave the app (the first time only).
 * The application must list the app's client IDs (Google) or bundle IDs (Apple) in the
 * dashboard, else `provider_not_configured`. A token that is not for this application, has
 * expired or carries another nonce throws `invalid_id_token`; a nonce used before throws
 * `nonce_used`. Anything else throws [FoxLoginError] invalid_provider (status 0) before
 * anything is sent.
 */
public suspend fun FoxLoginFrontend.signInWithIdToken(
    provider: String,
    idToken: String,
    nonce: String,
    country: String? = null,
    profile: Map<String, Any?>? = null,
    name: String? = null,
): NativeSignInResult {
    if (provider !in NATIVE_PROVIDERS) {
        throw FoxLoginError(
            status = 0,
            code = "invalid_provider",
            message = "Native sign-in takes google or apple.",
            details = mapOf("field" to "provider"),
        )
    }
    val phone = profile?.get("phone")
    if (phone is String && phone.isNotBlank() && normalizePhone(phone) == null) throw invalidPhone()
    val body =
        buildJsonObject {
            put("provider", provider)
            put("id_token", idToken)
            put("nonce", nonce)
            if (country != null) put("country", country)
            if (profile != null) put("profile", toJsonElement(profile))
            if (!name.isNullOrBlank()) put("name", name)
        }.toString()
    val at = entryHost()
    val text = post("client.oauth.native", body, at) { it }
    return socialAnswer(text, at)
}

/** Reads a social sign-in answer: a session (or second factor), or one of the `status` tickets. */
private suspend fun FoxLoginFrontend.socialAnswer(text: String, at: String): NativeSignInResult {
    val obj = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(text) as? kotlinx.serialization.json.JsonObject }.getOrNull()
    val status = (obj?.get("status") as? kotlinx.serialization.json.JsonPrimitive)?.content
    val ticket = (obj?.get("ticket") as? kotlinx.serialization.json.JsonPrimitive)?.content
    val region = (obj?.get("region") as? kotlinx.serialization.json.JsonPrimitive)?.content
    if (status == "country_required" && ticket != null) return NativeSignInResult.CountryRequired(ticket)
    if (status == "link_required" && ticket != null) return NativeSignInResult.LinkRequired(ticket, region)
    if (status == "email_code_required" && ticket != null) return NativeSignInResult.EmailCodeRequired(ticket, region)
    return NativeSignInResult.Completed(interpretSignIn(json.decodeFromString<app.foxlogin.SignInResponse>(text), at))
}

// ---- Unverified provider email: a code to that address ----

/**
 * `email_code_required` ([RedirectResult.EmailCodeRequired] or
 * [NativeSignInResult.EmailCodeRequired]), step 1: emails a 6-digit code (valid 10 minutes, 5
 * tries) to the address the provider gave. Pass `fox_region` as [region]: the call goes to the
 * region that issued [ticket]. Returns `code_sent` with the masked address. At most 3 codes per
 * ticket, then `rate_limited` (429); a wrong or expired ticket throws `invalid_code`.
 */
public suspend fun FoxLoginFrontend.startSocialEmailCode(ticket: String, region: String? = null): SocialEmailCodeSent {
    val body = buildJsonObject { put("ticket", ticket) }.toString()
    val host = if (region.isNullOrEmpty()) entryHost() else hostOf(region)
    return post("client.oauth.email_code.start", body, host, SocialEmailCodeSent()) { json.decodeFromString<SocialEmailCodeSent>(it) }
}

/**
 * `email_code_required`, step 2: the [code] proves the mailbox, then the sign-in goes on as for
 * a verified email. [NativeSignInResult.Completed] (signed in, or a second factor),
 * [NativeSignInResult.CountryRequired] (a new user: [completeGoogleSignUp] with the ticket and
 * the country, or pass [country] here at once) or [NativeSignInResult.LinkRequired] (the
 * account lives in another region). A wrong or expired code (or ticket) throws `invalid_code`;
 * also `email_in_use_other_method` (409), `account_banned`, `account_locked`,
 * `ip_country_not_allowed`, `invitation_required` (403).
 */
public suspend fun FoxLoginFrontend.finishSocialEmailCode(
    ticket: String,
    code: String,
    country: String? = null,
    region: String? = null,
): NativeSignInResult {
    val body =
        buildJsonObject {
            put("ticket", ticket)
            put("code", code)
            if (!country.isNullOrEmpty()) put("country", country)
        }.toString()
    val at = if (region.isNullOrEmpty()) entryHost() else hostOf(region)
    val text = post("client.oauth.email_code", body, at) { it }
    return socialAnswer(text, at)
}

// ---- Social accounts of the signed-in user ----
// Every call needs a recent sign-in: otherwise `reauthentication_required` (403) with
// `details["factors"]`; step up (`stepUp`, `stepUpWithPasskey`) and call again. Listing does not.

/** The social accounts linked to the signed-in user. */
public suspend fun FoxLoginFrontend.listSocialAccounts(): List<SocialAccount> =
    authed("client.social_accounts.list", null, SocialAccountList()) { json.decodeFromString<SocialAccountList>(it) }.data

/**
 * Starts linking a [provider] account (`google`, `microsoft`, `github`, `apple`, …) to the
 * signed-in user: open [SocialLinkStart.url] in a browser. It comes back to [redirectUri] (one
 * of the application's redirect URLs) with [RedirectResult.SocialLinkReady]; then
 * [finishSocialLink]. Errors: `provider_disabled`, `provider_not_configured`,
 * `apple_native_only` (422), `redirect_uri_not_allowed` (400), `reauthentication_required` (403).
 */
public suspend fun FoxLoginFrontend.startSocialLink(provider: String, redirectUri: String, state: String? = null): SocialLinkStart {
    // Kept so that handleRedirect accepts the return; a link has no verifier.
    val sentState = state?.takeIf { it.isNotEmpty() } ?: createPkce().verifier
    val body =
        buildJsonObject {
            put("redirect_uri", redirectUri)
            put("state", sentState)
        }.toString()
    val start = authed("client.social_accounts.start", body, params = mapOf("provider" to provider)) { json.decodeFromString<SocialLinkStart>(it) }
    socialPending = SocialPending(sentState, null)
    return start
}

/**
 * Finishes a link with the `fox_ticket` of [RedirectResult.SocialLinkReady], as the same user who
 * started it (at that user's region). Returns the linked account. Errors: `invalid_code` (the
 * ticket), `not_this_account` (403), `social_account_in_use` (409: linked to another user).
 */
public suspend fun FoxLoginFrontend.finishSocialLink(ticket: String): SocialAccount {
    val body = buildJsonObject { put("ticket", ticket) }.toString()
    return authed("client.social_accounts.finish", body) { json.decodeFromString<SocialAccount>(it) }
}

/**
 * Links a [provider] (`google` or `apple`) account to the signed-in user with an ID token from
 * the device ([NativeNonce.raw] as [nonce]), like [signInWithIdToken]. Returns the linked
 * account. Errors: `invalid_id_token` (401), `nonce_used`, `social_account_in_use` (409).
 * Another provider throws `invalid_provider` (status 0) before anything is sent.
 */
public suspend fun FoxLoginFrontend.linkSocialNative(provider: String, idToken: String, nonce: String): SocialAccount {
    if (provider !in NATIVE_PROVIDERS) {
        throw FoxLoginError(
            status = 0,
            code = "invalid_provider",
            message = "Native sign-in takes google or apple.",
            details = mapOf("field" to "provider"),
        )
    }
    val body =
        buildJsonObject {
            put("provider", provider)
            put("id_token", idToken)
            put("nonce", nonce)
        }.toString()
    return authed("client.social_accounts.native", body) { json.decodeFromString<SocialAccount>(it) }
}

/**
 * Unlinks the signed-in user's [provider] account. `not_found` (404) when none is linked;
 * `last_sign_in_method` (409) when it is the account's only way to sign in.
 */
public suspend fun FoxLoginFrontend.unlinkSocialAccount(provider: String) {
    authed<Unit>("client.social_accounts.delete", null, params = mapOf("provider" to provider)) { }
}
