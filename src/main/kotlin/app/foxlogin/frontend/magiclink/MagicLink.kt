package app.foxlogin.frontend.magiclink

import app.foxlogin.RedirectResult
import app.foxlogin.SignInResult
import app.foxlogin.StatusResult
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.queryOf
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// Magic links (sign-in links by email): extension functions on FoxLoginFrontend.

/**
 * Emails a sign-in link to [email]. [redirectUri] is the page or app link of yours the link
 * returns to (one of the application's redirect URLs), with `fox_magic` and `fox_region` in the
 * query: [handleMagicLinkRedirect] signs in there. Always resolves to `link_sent`.
 */
public suspend fun FoxLoginFrontend.sendMagicLink(email: String, redirectUri: String): StatusResult {
    val body = buildJsonObject { put("email", email); put("redirect_uri", redirectUri) }.toString()
    return postStatus("client.sign_in.magic_link", body, hostForEmail(email), "link_sent")
}

/**
 * Signs in with the token of a magic link (`fox_magic`), at the region the link names
 * (`fox_region`; `null` uses the entry host). There is no state check: the link may be opened on
 * another device than the one that asked for it.
 */
public suspend fun FoxLoginFrontend.signInWithMagicLink(token: String, region: String? = null): SignInResult {
    val body = buildJsonObject { put("token", token) }.toString()
    val host = if (region.isNullOrBlank()) null else hostOf(region)
    return completeSignIn("client.sign_in.magic_link.verify", body, host)
}

/**
 * Call with the full URL a magic link opened. Returns `null` when [url] carries no `fox_magic`
 * (a social sign-in return included); otherwise signs in at `fox_region`
 * ([RedirectResult.Completed]).
 */
public suspend fun FoxLoginFrontend.handleMagicLinkRedirect(url: String): RedirectResult? {
    val q = queryOf(url)
    val token = q["fox_magic"]?.takeIf { it.isNotEmpty() } ?: return null
    return RedirectResult.Completed(signInWithMagicLink(token, q["fox_region"]?.takeIf { it.isNotEmpty() }))
}
