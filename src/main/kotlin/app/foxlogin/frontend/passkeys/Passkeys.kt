package app.foxlogin.frontend.passkeys

import app.foxlogin.FoxLoginError
import app.foxlogin.Passkey
import app.foxlogin.PasskeyChallenge
import app.foxlogin.PasskeyList
import app.foxlogin.Session
import app.foxlogin.SignInResult
import app.foxlogin.StepUpResponse
import app.foxlogin.StepUpResult
import app.foxlogin.User
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.frontend.mfa.applyStepUp
import app.foxlogin.json
import kotlinx.serialization.SerializationException
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// Passkeys: extension functions on FoxLoginFrontend. This SDK runs on the JVM and on Android and
// has no WebAuthn prompt of its own: hand the PasskeyChallenge options to the platform (Android
// Credential Manager) and pass the credential JSON it returns.

/** Step 1 of the signed-in user adding a passkey: the creation options. */
public suspend fun FoxLoginFrontend.startPasskeyRegistration(): PasskeyChallenge =
    authed("client.passkeys.register.start", null) { json.decodeFromString<PasskeyChallenge>(it) }

/** Step 2: the authenticator's answer ([credential]). [name] `null` lets the server name it. Returns the new passkey. */
public suspend fun FoxLoginFrontend.finishPasskeyRegistration(passkeyToken: String, credential: JsonElement, name: String? = null): Passkey {
    val body =
        buildJsonObject {
            put("passkey_token", passkeyToken)
            put("credential", credential)
            if (!name.isNullOrEmpty()) put("name", name)
        }.toString()
    return authed("client.passkeys.register.finish", body) { json.decodeFromString<Passkey>(it) }
}

/** [finishPasskeyRegistration] with the credential as JSON text (Android's `registrationResponseJson`). */
public suspend fun FoxLoginFrontend.finishPasskeyRegistration(passkeyToken: String, credentialJson: String, name: String? = null): Passkey =
    finishPasskeyRegistration(passkeyToken, parseCredential(credentialJson), name)

/** The signed-in user's passkeys. */
public suspend fun FoxLoginFrontend.listPasskeys(): List<Passkey> =
    authed("client.passkeys.list", null, PasskeyList()) { json.decodeFromString<PasskeyList>(it) }.data

/** Renames one of the signed-in user's passkeys. */
public suspend fun FoxLoginFrontend.renamePasskey(id: String, name: String): Passkey {
    val body = buildJsonObject { put("name", name) }.toString()
    return authed("client.passkeys.update", body, params = mapOf("passkey_id" to id)) { json.decodeFromString<Passkey>(it) }
}

/** Removes one of the signed-in user's passkeys. */
public suspend fun FoxLoginFrontend.deletePasskey(id: String) {
    authed<Unit>("client.passkeys.delete", null, params = mapOf("passkey_id" to id)) { }
}

/** Starts a sign-in with a passkey, with no email typed: the request options. */
public suspend fun FoxLoginFrontend.startPasskeySignIn(): PasskeyChallenge =
    post("client.sign_in.passkey", null) { json.decodeFromString<PasskeyChallenge>(it) }

/** Sends the authenticator's answer and signs the user in. */
public suspend fun FoxLoginFrontend.finishPasskeySignIn(passkeyToken: String, credential: JsonElement): SignInResult {
    val body = buildJsonObject { put("passkey_token", passkeyToken); put("credential", credential) }.toString()
    return completeSignIn("client.sign_in.passkey.verify", body)
}

/** [finishPasskeySignIn] with the credential as JSON text (Android's `authenticationResponseJson`). */
public suspend fun FoxLoginFrontend.finishPasskeySignIn(passkeyToken: String, credentialJson: String): SignInResult =
    finishPasskeySignIn(passkeyToken, parseCredential(credentialJson))

/**
 * The request options for the user's passkey during a sign-in that returned
 * [SignInResult.MfaRequired] with `passkey` in its factors.
 */
public suspend fun FoxLoginFrontend.startPasskeyMfa(mfaToken: String): PasskeyChallenge {
    val body = buildJsonObject { put("mfa_token", mfaToken) }.toString()
    return post("client.sign_in.mfa.passkey", body, mfaHosts[mfaToken]) { json.decodeFromString<PasskeyChallenge>(it) }
}

/** Uses the passkey as the second factor: finishes the sign-in, stores the session and returns the user. */
public suspend fun FoxLoginFrontend.finishPasskeyMfa(mfaToken: String, passkeyToken: String, credential: JsonElement): User {
    val body =
        buildJsonObject {
            put("mfa_token", mfaToken)
            put("passkey_token", passkeyToken)
            put("credential", credential)
        }.toString()
    val host = mfaHosts[mfaToken] ?: entryHost()
    val s = post("client.sign_in.mfa.passkey.verify", body, host) { json.decodeFromString<Session>(it) }
    mfaHosts.remove(mfaToken)
    save(s.user, s.toTokenPair(), host)
    return s.user
}

/** [finishPasskeyMfa] with the credential as JSON text. */
public suspend fun FoxLoginFrontend.finishPasskeyMfa(mfaToken: String, passkeyToken: String, credentialJson: String): User =
    finishPasskeyMfa(mfaToken, passkeyToken, parseCredential(credentialJson))

/**
 * Step-up with a passkey, step 1: the request options with the signed-in user's passkeys.
 * Throws `no_passkey` (400) when the user has none.
 */
public suspend fun FoxLoginFrontend.startPasskeyStepUp(): PasskeyChallenge =
    authed("client.step_up.passkey", null) { json.decodeFromString<PasskeyChallenge>(it) }

/**
 * Step 2: the authenticator's answer proves the user again, like `stepUp` with a code: the
 * stored access token is replaced with a fresh one with `mfa` set. A passkey that does not
 * verify throws `invalid_passkey` (401); an expired challenge `invalid_passkey_token`.
 */
public suspend fun FoxLoginFrontend.stepUpWithPasskey(passkeyToken: String, credential: JsonElement): StepUpResult {
    val body = buildJsonObject { put("passkey_token", passkeyToken); put("credential", credential) }.toString()
    return applyStepUp(authed("client.step_up.passkey.verify", body) { json.decodeFromString<StepUpResponse>(it) })
}

/** [stepUpWithPasskey] with the credential as JSON text (Android's `authenticationResponseJson`). */
public suspend fun FoxLoginFrontend.stepUpWithPasskey(passkeyToken: String, credentialJson: String): StepUpResult =
    stepUpWithPasskey(passkeyToken, parseCredential(credentialJson))

private fun parseCredential(text: String): JsonElement =
    try {
        json.parseToJsonElement(text)
    } catch (e: SerializationException) {
        throw FoxLoginError(
            status = 0,
            code = "invalid_field",
            message = "credential: the authenticator's answer must be JSON.",
            details = mapOf("field" to "credential"),
        )
    }
