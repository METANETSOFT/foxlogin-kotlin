package app.foxlogin.frontend.mfa

import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/**
 * The signed-in user changes their password (`POST /v1/client/password`). An account that has
 * a password sends it as [currentPassword]; an account without one leaves it `null` and sets
 * its first password. An account with a second factor must also have passed one of them in
 * the last 10 minutes, otherwise `reauthentication_required` (403) with `details["factors"]`:
 * call [stepUp] (or `stepUpWithPasskey`), then repeat. Every other session of the user ends;
 * returns how many. Errors: `invalid_credentials` (401), `current_password_required`,
 * `weak_password`, `password_leaked` (400).
 */
public suspend fun FoxLoginFrontend.changePassword(currentPassword: String? = null, newPassword: String): Int {
    val body =
        buildJsonObject {
            if (!currentPassword.isNullOrEmpty()) put("current_password", currentPassword)
            put("new_password", newPassword)
        }.toString()
    return authed("client.password.change", body, 0) {
        json.parseToJsonElement(it).jsonObject["sessions_revoked"]?.jsonPrimitive?.intOrNull ?: 0
    }
}
