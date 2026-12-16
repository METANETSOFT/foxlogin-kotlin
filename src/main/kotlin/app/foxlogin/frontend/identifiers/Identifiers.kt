package app.foxlogin.frontend.identifiers

import app.foxlogin.FoxLoginError
import app.foxlogin.IdentifierChange
import app.foxlogin.IdentifierChangeEnvelope
import app.foxlogin.IdentifierChangeResult
import app.foxlogin.IdentifierList
import app.foxlogin.PasskeyChallenge
import app.foxlogin.StatusResult
import app.foxlogin.StrongFactor
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.json
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// Sign-in identifiers of the signed-in user (emails, phone numbers, usernames): extension
// functions on FoxLoginFrontend. Every call takes the signed-in session, or a restricted
// session's `requirementsToken` (from SignInResult.Requirements) to add or verify a value.
//
// Adding, changing or deleting an identifier needs a strong factor enrolled (an authenticator
// app, a passkey or recovery codes; otherwise 403 strong_factor_required). The flow:
// startIdentifierChange -> submitIdentifierChangeFactor -> confirmIdentifierChange (with the code
// sent to the new value for an email or phone). Steps: `factor` then `new_code` for an email or
// phone add / change, `factor` only for a delete or a username. No code goes to the old value.

/** The user's identifiers, the strong factors enrolled and whether changes are frozen. */
public suspend fun FoxLoginFrontend.listIdentifiers(requirementsToken: String? = null): IdentifierList =
    bearerCall("client.identifiers.list", null, requirementsToken) { json.decodeFromString<IdentifierList>(it) }

/**
 * Starts an identifier change: [action] is `add`, `change` or `delete`, [kind] is `email`,
 * `phone` or `username`; [identifierId] names the value to change or delete, [value] is the new
 * value (add, change). The answer lists the steps (`factor`, then `new_code` for an email or
 * phone add / change). Errors: `strong_factor_required` (403), `identifiers_frozen` (423),
 * `last_identifier` / `required_identifier` (409), `plan_limit` (402).
 */
public suspend fun FoxLoginFrontend.startIdentifierChange(
    action: String,
    kind: String,
    identifierId: String? = null,
    value: String? = null,
    requirementsToken: String? = null,
): IdentifierChange {
    val body =
        buildJsonObject {
            put("action", action)
            put("kind", kind)
            if (identifierId != null) put("identifier_id", identifierId)
            if (value != null) put("value", value)
        }.toString()
    return bearerCall("client.identifiers.changes.create", body, requirementsToken) { decodeChange(it) }
}

/**
 * The legacy `old_code` step: the code sent to the value being changed (or to a verified
 * channel). Only changes started before 2026-12-15 carry it.
 */
@Deprecated("No code goes to the old value any more; only changes started before 2026-12-15 carry an old_code step.")
public suspend fun FoxLoginFrontend.submitIdentifierChangeOldCode(
    changeId: String,
    code: String,
    requirementsToken: String? = null,
): IdentifierChange {
    val body = buildJsonObject { put("code", code) }.toString()
    return bearerCall("client.identifiers.changes.old_code", body, requirementsToken, mapOf("change_id" to changeId)) { decodeChange(it) }
}

/** Passkey request options for the `factor` step; answer with [submitIdentifierChangeFactor]. */
public suspend fun FoxLoginFrontend.identifierChangePasskeyOptions(
    changeId: String,
    requirementsToken: String? = null,
): PasskeyChallenge =
    bearerCall("client.identifiers.changes.passkey_options", null, requirementsToken, mapOf("change_id" to changeId)) {
        json.decodeFromString<PasskeyChallenge>(it)
    }

/**
 * The `factor` step: a TOTP code, a recovery code or a passkey answer ([StrongFactor]). SMS and
 * email codes never count. Once the old code and the factor are done the server sends the code
 * to the new value.
 */
public suspend fun FoxLoginFrontend.submitIdentifierChangeFactor(
    changeId: String,
    factor: StrongFactor,
    requirementsToken: String? = null,
): IdentifierChange {
    val body = buildJsonObject { putFactor(factor) }.toString()
    return bearerCall("client.identifiers.changes.factor", body, requirementsToken, mapOf("change_id" to changeId)) { decodeChange(it) }
}

/**
 * Applies the change, with the [code] sent to the new value (none for usernames and deletes).
 * With the signed-in session the stored user is updated.
 */
public suspend fun FoxLoginFrontend.confirmIdentifierChange(
    changeId: String,
    code: String? = null,
    requirementsToken: String? = null,
): IdentifierChangeResult {
    val body = buildJsonObject { if (code != null) put("code", code) }.toString()
    val result =
        bearerCall("client.identifiers.changes.confirm", body, requirementsToken, mapOf("change_id" to changeId)) {
            json.decodeFromString<IdentifierChangeResult>(it)
        }
    if (requirementsToken == null && result.user != null) updateStoredUser(result.user)
    return result
}

/** Sends the pending code of the change again. */
public suspend fun FoxLoginFrontend.resendIdentifierChangeCode(changeId: String, requirementsToken: String? = null): StatusResult =
    bearerCall("client.identifiers.changes.resend", null, requirementsToken, mapOf("change_id" to changeId), StatusResult("code_sent")) {
        json.decodeFromString<StatusResult>(it)
    }

/** Cancels a pending change. */
public suspend fun FoxLoginFrontend.cancelIdentifierChange(changeId: String, requirementsToken: String? = null) {
    bearerCall<Unit>("client.identifiers.changes.cancel", null, requirementsToken, mapOf("change_id" to changeId), Unit) { }
}

/** Makes a verified extra value the primary one of its kind. Returns the user's identifiers. */
public suspend fun FoxLoginFrontend.makeIdentifierPrimary(identifierId: String): IdentifierList =
    bearerCall("client.identifiers.primary", null, null, mapOf("identifier_id" to identifierId)) {
        json.decodeFromString<IdentifierList>(it)
    }

/**
 * "This wasn't me": the [token] from the notice link sent to the old value after a change.
 * Needs no sign-in; freezes the account's identifier changes and returns the dispute (raw JSON,
 * with its `id` for [restoreIdentifierDispute]).
 */
public suspend fun FoxLoginFrontend.disputeIdentifierChange(token: String): JsonElement {
    val body = buildJsonObject { put("token", token) }.toString()
    val decode: (String) -> JsonElement = { json.parseToJsonElement(it) }
    return try {
        post("client.identifiers.dispute", body, entryHost(), JsonNull, decode = decode)
    } catch (e: FoxLoginError) {
        val host = wrongRegionHost(e) ?: throw e
        post("client.identifiers.dispute", body, host, JsonNull, decode = decode)
    }
}

/**
 * Restores the old value of a disputed change and unfreezes the account, with a strong
 * [factor] the user enrolled before the change. Signed in.
 */
public suspend fun FoxLoginFrontend.restoreIdentifierDispute(disputeId: String, factor: StrongFactor): IdentifierChangeResult {
    val body = buildJsonObject { putFactor(factor) }.toString()
    val result =
        bearerCall("client.identifiers.disputes.restore", body, null, mapOf("dispute_id" to disputeId)) {
            json.decodeFromString<IdentifierChangeResult>(it)
        }
    if (result.user != null) updateStoredUser(result.user)
    return result
}

private fun decodeChange(text: String): IdentifierChange {
    val element = json.parseToJsonElement(text)
    return if (element is kotlinx.serialization.json.JsonObject && element.containsKey("change")) {
        json.decodeFromJsonElement(IdentifierChangeEnvelope.serializer(), element).change
    } else {
        json.decodeFromJsonElement(IdentifierChange.serializer(), element)
    }
}

private fun JsonObjectBuilder.putFactor(factor: StrongFactor) {
    val given = listOfNotNull(factor.totp, factor.recoveryCode, factor.passkeyToken).size
    if (given != 1 || (factor.passkeyToken != null && factor.credential == null)) {
        throw FoxLoginError(
            status = 0,
            code = "invalid_field",
            message = "Give exactly one strong factor: a TOTP code, a recovery code, or a passkey token with its credential.",
        )
    }
    when {
        factor.totp != null -> put("totp", factor.totp)
        factor.recoveryCode != null -> put("recovery_code", factor.recoveryCode)
        else -> {
            put("passkey_token", factor.passkeyToken)
            put("credential", factor.credential!!)
        }
    }
}
