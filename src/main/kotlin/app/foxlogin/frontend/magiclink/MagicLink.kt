package app.foxlogin.frontend.magiclink

import app.foxlogin.FoxLoginError
import app.foxlogin.FoxLoginErrorCodes
import app.foxlogin.RedirectResult
import app.foxlogin.SignInResult
import app.foxlogin.StatusResult
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.frontend.hosted.createPkce
import app.foxlogin.queryOf
import app.foxlogin.s256
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.put

// Magic links (sign-in links by email): extension functions on FoxLoginFrontend.
//
// A link signs in only where it was asked for (PKCE, S256): sendMagicLink makes a verifier, keeps
// it for 15 minutes in the client's SessionStorage and sends its challenge; the sign-in calls send
// the verifier. A web backend that serves several visitors keeps each verifier in the visitor's
// own server-side session instead and passes codeChallenge / codeVerifier.

/** A magic link lives 15 minutes; its verifier is kept that long after the last request. */
private const val LIFE_MILLIS = 15 * 60_000L

/**
 * Emails a sign-in link to [email]. [redirectUri] is the page or app link of yours the link
 * returns to (one of the application's redirect URLs), with `fox_magic` and `fox_region` in the
 * query: [handleMagicLinkRedirect] signs in there. Always resolves to `link_sent`.
 *
 * The link works once, for 15 minutes, and only with the PKCE verifier this call keeps in the
 * client's [app.foxlogin.SessionStorage] (use a persistent one when the app may restart before the
 * link is opened). Asking again keeps the verifier, so an earlier link still works. The email also
 * carries a six-digit code for [signInWithMagicLinkCode].
 */
public suspend fun FoxLoginFrontend.sendMagicLink(email: String, redirectUri: String): StatusResult =
    sendMagicLink(email, redirectUri, null)

/**
 * [sendMagicLink] for an application that keeps the verifier itself (a web backend): sends
 * [codeChallenge] and stores nothing. Make the pair with [createPkce] and pass the verifier to the
 * sign-in call. `null` lets the client make and keep the verifier.
 */
public suspend fun FoxLoginFrontend.sendMagicLink(email: String, redirectUri: String, codeChallenge: String?): StatusResult {
    val host = hostForEmail(email)
    val challenge = codeChallenge.given() ?: s256(keepVerifier())
    val body =
        buildJsonObject {
            put("email", email)
            put("redirect_uri", redirectUri)
            put("code_challenge", challenge)
        }.toString()
    return postStatus("client.sign_in.magic_link", body, host, "link_sent")
}

/**
 * Signs in with the token of a magic link (`fox_magic`), at the region the link names
 * (`fox_region`; `null` uses the entry host), with the verifier [sendMagicLink] kept. The verifier
 * is removed when the call succeeds.
 *
 * Throws [FoxLoginError] `link_other_browser` (400) when this client did not ask for the link:
 * nobody is signed in and the link stays usable where it was asked for. `invalid_link` (400): it
 * was used, has expired or is wrong.
 */
public suspend fun FoxLoginFrontend.signInWithMagicLink(token: String, region: String? = null): SignInResult =
    signInWithMagicLink(token, region, null)

/** [signInWithMagicLink] with the verifier the application kept (`null` uses the client's). */
public suspend fun FoxLoginFrontend.signInWithMagicLink(token: String, region: String?, codeVerifier: String?): SignInResult {
    val verifier = codeVerifier.given() ?: storedVerifier()
    val body =
        buildJsonObject {
            put("token", token)
            if (verifier != null) put("code_verifier", verifier)
        }.toString()
    val host = if (region.isNullOrBlank()) null else hostOf(region)
    val result = completeSignIn("client.sign_in.magic_link.verify", body, host)
    if (codeVerifier.given() == null) forgetVerifier()
    return result
}

/**
 * For an email opened on another device: signs this client in with the six-digit [code] from the
 * magic-link email, with the verifier [sendMagicLink] kept (or [codeVerifier]). The stored
 * verifier is removed when the call succeeds.
 *
 * Throws [FoxLoginError] `magic_link_not_started` (status 0, nothing is sent) when this client
 * asked for no link in the last 15 minutes, `invalid_code` for a wrong code and
 * `too_many_wrong_codes` (wait [FoxLoginError.retryAfter] seconds; the link itself keeps working).
 */
public suspend fun FoxLoginFrontend.signInWithMagicLinkCode(email: String, code: String, codeVerifier: String? = null): SignInResult {
    val verifier =
        codeVerifier.given() ?: storedVerifier()
            ?: throw FoxLoginError(
                status = 0,
                code = FoxLoginErrorCodes.MAGIC_LINK_NOT_STARTED,
                message = "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.",
            )
    val body =
        buildJsonObject {
            put("email", email)
            put("code", code)
            put("code_verifier", verifier)
        }.toString()
    val result = completeSignIn("client.sign_in.magic_link.code", body, hostForEmail(email))
    if (codeVerifier.given() == null) forgetVerifier()
    return result
}

/**
 * Call with the full URL a magic link opened. Returns `null` when [url] carries no `fox_magic`
 * (a social sign-in return included); otherwise signs in at `fox_region`
 * ([RedirectResult.Completed]) like [signInWithMagicLink], with the same errors
 * (`link_other_browser` when this client did not ask for the link).
 */
public suspend fun FoxLoginFrontend.handleMagicLinkRedirect(url: String): RedirectResult? = handleMagicLinkRedirect(url, null)

/** [handleMagicLinkRedirect] with the verifier the application kept (`null` uses the client's). */
public suspend fun FoxLoginFrontend.handleMagicLinkRedirect(url: String, codeVerifier: String?): RedirectResult? {
    val q = queryOf(url)
    val token = q["fox_magic"].given() ?: return null
    return RedirectResult.Completed(signInWithMagicLink(token, q["fox_region"].given(), codeVerifier))
}

private fun String?.given(): String? = takeUnless { it.isNullOrEmpty() }

private val FoxLoginFrontend.verifierKey: String get() = "$storageKey:magic"

/** The live stored verifier, or a new one, stored with the time of this request. */
private suspend fun FoxLoginFrontend.keepVerifier(): String =
    magicLock.withLock {
        val verifier = storedVerifier() ?: createPkce().verifier
        val kept =
            buildJsonObject {
                put("v", verifier)
                put("at", System.currentTimeMillis())
            }
        storage.set(verifierKey, kept.toString())
        verifier
    }

/** The verifier of the links asked for in the last 15 minutes; `null` when none is live. */
private suspend fun FoxLoginFrontend.storedVerifier(): String? {
    val raw = storage.get(verifierKey) ?: return null
    val kept = runCatching { Json.parseToJsonElement(raw) }.getOrNull() as? JsonObject ?: return null
    val verifier = (kept["v"] as? JsonPrimitive)?.takeIf { it.isString }?.content.given() ?: return null
    val at = (kept["at"] as? JsonPrimitive)?.takeUnless { it.isString }?.doubleOrNull ?: return null
    return verifier.takeIf { System.currentTimeMillis() - at < LIFE_MILLIS }
}

/** The sign-in is done: a storage that fails here must not hide its result (the verifier expires). */
private suspend fun FoxLoginFrontend.forgetVerifier() {
    try {
        storage.remove(verifierKey)
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        // kept until it expires
    }
}
