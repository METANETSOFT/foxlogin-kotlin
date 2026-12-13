package app.foxlogin.frontend.invitations

import app.foxlogin.FoxLoginError
import app.foxlogin.InvitationInfo
import app.foxlogin.SignInResult
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.json
import app.foxlogin.toJsonElement
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// Invitation links (`fit_…` tokens): extension functions on FoxLoginFrontend.

/**
 * What an invitation link (`fit_…` token) invites to: the application, the email, the country,
 * the fields to fill in and whether a password is needed. Sent to the region the token names
 * (following one `wrong_region` answer).
 */
public suspend fun FoxLoginFrontend.lookupInvitation(token: String): InvitationInfo {
    val body = buildJsonObject { put("token", token) }.toString()
    val decode: (String) -> InvitationInfo = { json.decodeFromString<InvitationInfo>(it) }
    val host = hostOfToken(token, "fit")
    return try {
        post("client.invitations.lookup", body, host, decode = decode)
    } catch (e: FoxLoginError) {
        post("client.invitations.lookup", body, wrongRegionHost(e) ?: throw e, decode = decode)
    }
}

/**
 * Accepts an invitation: creates the account (the email is already verified) and signs in.
 * [password] when [InvitationInfo.password] asks for one. A malformed `phone` in [profile] throws
 * `invalid_field` (status 0) before anything is sent.
 */
public suspend fun FoxLoginFrontend.acceptInvitation(
    token: String,
    password: String? = null,
    name: String? = null,
    profile: Map<String, Any?>? = null,
): SignInResult {
    profileOrThrow(profile)
    val body =
        buildJsonObject {
            put("token", token)
            if (password != null) put("password", password)
            if (name != null) put("name", name)
            if (profile != null) put("profile", toJsonElement(profile))
        }.toString()
    val host = hostOfToken(token, "fit")
    return try {
        completeSignIn("client.invitations.accept", body, host)
    } catch (e: FoxLoginError) {
        completeSignIn("client.invitations.accept", body, wrongRegionHost(e) ?: throw e)
    }
}
