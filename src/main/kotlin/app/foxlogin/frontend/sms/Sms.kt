package app.foxlogin.frontend.sms

import app.foxlogin.CodeSentResult
import app.foxlogin.SignInResult
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.json
import app.foxlogin.normalizePhone
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// Sign-in with an SMS code: extension functions on FoxLoginFrontend.

/**
 * SMS sign-in, step 1: sends a 6-digit code to the user with this [phone] number (international
 * format, e.g. `+905321234567`). Always resolves to `code_sent`, also when no account has the
 * number. Needs SMS sign-in turned on for the application. A number that is not international
 * throws [app.foxlogin.FoxLoginError] `invalid_field` (status 0) before anything is sent.
 */
public suspend fun FoxLoginFrontend.sendSmsCode(phone: String): CodeSentResult {
    val normalized = normalizePhone(phone) ?: throw invalidPhone()
    val body = buildJsonObject { put("phone", normalized) }.toString()
    return post("client.sign_in.sms", body, hostForPhone(normalized)) { json.decodeFromString<CodeSentResult>(it) }
}

/** SMS sign-in, step 2: the [code] from the SMS signs the user in (or asks for 2FA). */
public suspend fun FoxLoginFrontend.signInWithSms(phone: String, code: String): SignInResult {
    val normalized = normalizePhone(phone) ?: phone
    val body = buildJsonObject { put("phone", normalized); put("code", code) }.toString()
    return completeSignIn("client.sign_in.sms.verify", body, hostForPhone(normalized))
}
