package app.foxlogin.frontend.mfa

import app.foxlogin.FoxLoginError
import app.foxlogin.SmsEnableResponse
import app.foxlogin.SmsMfaEnabled
import app.foxlogin.StatusResult
import app.foxlogin.StepUpResponse
import app.foxlogin.StepUpResult
import app.foxlogin.TokenPair
import app.foxlogin.TotpEnableResponse
import app.foxlogin.TotpEnabled
import app.foxlogin.TotpSetup
import app.foxlogin.User
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.json
import app.foxlogin.normalizePhone
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// Two-factor authentication: authenticator app (TOTP), SMS second factor and step-up.
// Extension functions on FoxLoginFrontend. Finishing a sign-in with a code (`verifyMfa`) is in
// the core; this package sets factors up, removes them and confirms the user again.

/**
 * Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code. For
 * the signed-in user, or with [mfaToken] from [app.foxlogin.SignInResult.MfaSetupRequired] during
 * a sign-in in an application that requires 2FA. Not active until [enableTotp].
 */
public suspend fun FoxLoginFrontend.setupTotp(mfaToken: String? = null): TotpSetup =
    mfaCall("client.mfa.totp.setup", emptyMap(), mfaToken) { json.decodeFromString<TotpSetup>(it) }

/**
 * Turns 2FA on with the first [code] from the authenticator app. Returns the one-time recovery
 * codes (empty when the application turned them off) — show them once. With [mfaToken] the
 * waiting sign-in finishes too: the session is stored and [TotpEnabled.user] is the signed-in
 * user.
 */
public suspend fun FoxLoginFrontend.enableTotp(code: String, mfaToken: String? = null): TotpEnabled {
    val r = mfaCall("client.mfa.totp.enable", mapOf("code" to code), mfaToken) { json.decodeFromString<TotpEnableResponse>(it) }
    var user: User? = null
    if (mfaToken != null && r.user != null && r.accessToken != null) {
        val host = mfaHosts[mfaToken] ?: entryHost()
        mfaHosts.remove(mfaToken)
        val tokens =
            TokenPair(
                sessionId = requireNotNull(r.sessionId),
                accessToken = r.accessToken,
                refreshToken = requireNotNull(r.refreshToken),
                tokenType = r.tokenType ?: "Bearer",
                expiresIn = requireNotNull(r.expiresIn),
            )
        save(r.user, tokens, host)
        user = r.user
    }
    return TotpEnabled(recoveryCodes = r.recoveryCodes ?: emptyList(), user = user)
}

/** Turns 2FA off for the signed-in user; needs a current [code] (or a recovery code). */
public suspend fun FoxLoginFrontend.disableTotp(code: String) {
    mfaCall<Unit>("client.mfa.totp.disable", mapOf("code" to code), null) { }
}

/**
 * Texts the code during a sign-in that returned [app.foxlogin.SignInResult.MfaRequired] with
 * `sms` in its factors. Then call `verifyMfa` with factor `sms`.
 */
public suspend fun FoxLoginFrontend.sendMfaSmsCode(mfaToken: String): StatusResult {
    val body = buildJsonObject { put("mfa_token", mfaToken) }.toString()
    return postStatus("client.sign_in.mfa.sms", body, mfaHosts[mfaToken], "code_sent")
}

/**
 * Starts SMS two-factor setup: texts a code to [phone]. For the signed-in user, or with
 * [mfaToken] from [app.foxlogin.SignInResult.MfaSetupRequired]. A malformed number throws
 * `invalid_field` (status 0) before anything is sent.
 */
public suspend fun FoxLoginFrontend.setupSmsMfa(phone: String, mfaToken: String? = null): StatusResult {
    val normalized = normalizePhone(phone) ?: throw invalidPhone()
    return mfaCall("client.mfa.sms.setup", mapOf("phone" to normalized), mfaToken, StatusResult("code_sent")) { decodeStatus(it) }
}

/**
 * Turns SMS two-factor on with the texted [code]. With [mfaToken] the waiting sign-in finishes
 * too: the session is stored and [SmsMfaEnabled.user] is the signed-in user.
 */
public suspend fun FoxLoginFrontend.enableSmsMfa(code: String, mfaToken: String? = null): SmsMfaEnabled {
    val r = mfaCall("client.mfa.sms.enable", mapOf("code" to code), mfaToken) { json.decodeFromString<SmsEnableResponse>(it) }
    var user: User? = null
    if (mfaToken != null && r.user != null && r.accessToken != null) {
        val host = mfaHosts[mfaToken] ?: entryHost()
        mfaHosts.remove(mfaToken)
        val tokens =
            TokenPair(
                sessionId = r.sessionId ?: "",
                accessToken = r.accessToken,
                refreshToken = requireNotNull(r.refreshToken),
                tokenType = r.tokenType ?: "Bearer",
                expiresIn = requireNotNull(r.expiresIn),
            )
        save(r.user, tokens, host)
        user = r.user
    }
    return SmsMfaEnabled(phone = r.phone ?: "", user = user)
}

/** Texts a code to the signed-in user's two-factor phone (to remove the factor, or for [stepUp]). */
public suspend fun FoxLoginFrontend.sendSmsMfaCode(): StatusResult =
    mfaCall("client.mfa.sms.send", emptyMap(), null, StatusResult("code_sent")) { decodeStatus(it) }

/** Turns SMS two-factor off for the signed-in user; needs a current [code]. */
public suspend fun FoxLoginFrontend.removeSmsMfa(code: String) {
    mfaCall<Unit>("client.mfa.sms.remove", mapOf("code" to code), null) { }
}

/**
 * The signed-in user confirms it is them, with their [password] or a second-factor [code]
 * (give exactly one). A [code] is from the authenticator app or a recovery code; with [factor]
 * `"sms"` the code [sendSmsMfaCode] texted, `"email"` the emailed code, `"recovery_code"` a
 * recovery code (used up). [factor] is sent only with a code. A passkey uses
 * `startPasskeyStepUp` and `stepUpWithPasskey`. The stored access token is replaced with a
 * fresh one whose `auth_time` (and `mfa_time` for a code) is now; the refresh token stays. Call
 * it when your backend answers `step_up_required`, or when Fox Login answers
 * `reauthentication_required` (for example to [changePassword]; `details["factors"]` lists
 * what the user can use), then send the request again. Both or neither throws `invalid_field`
 * (status 0) before anything is sent.
 */
public suspend fun FoxLoginFrontend.stepUp(password: String? = null, code: String? = null, factor: String? = null): StepUpResult {
    val hasPassword = !password.isNullOrEmpty()
    val hasCode = !code.isNullOrEmpty()
    if (hasPassword == hasCode) {
        throw FoxLoginError(
            status = 0,
            code = "invalid_field",
            message = "Give the password or a code, not both.",
            details = mapOf("field" to if (hasPassword) "code" else "password"),
        )
    }
    val body =
        buildJsonObject {
            if (hasPassword) {
                put("password", password)
            } else {
                put("code", code)
                if (!factor.isNullOrEmpty()) put("factor", factor)
            }
        }.toString()
    return applyStepUp(authed("client.step_up", body) { json.decodeFromString<StepUpResponse>(it) })
}

/** Keeps the fresh access token of a step-up answer and returns its facts. */
internal suspend fun FoxLoginFrontend.applyStepUp(r: StepUpResponse): StepUpResult {
    val current = session
    if (current != null && !r.accessToken.isNullOrEmpty()) {
        storeSession(
            current.copy(
                accessToken = r.accessToken,
                expiresAtEpochMillis = System.currentTimeMillis() + r.expiresIn * 1000,
                sessionId = r.sessionId?.takeIf { it.isNotEmpty() } ?: current.sessionId,
            ),
        )
    }
    return StepUpResult(authTime = r.authTime, amr = r.amr, mfa = r.mfa)
}
