package app.foxlogin

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

/**
 * One sign-in identifier of a user: an email, a phone number (E.164) or a username.
 * Only an [active][state] identifier that is [verified] (or a username) signs in.
 */
@Serializable
public data class Identifier(
    val id: String,
    /** `email`, `phone` or `username`. */
    val kind: String,
    val value: String,
    val verified: Boolean = false,
    @SerialName("verified_at") val verifiedAt: String? = null,
    val primary: Boolean = false,
    /** `user`, `owner`, `social`, `import` or `guest` (older guest sign-ups). */
    val source: String = "user",
    /** `active`, `pending` (unverified value given at sign-up, held 24 hours) or `quarantined`. */
    val state: String = "active",
    @SerialName("created_at") val createdAt: String? = null,
)

/**
 * `identifiers` of the application's public configuration ([AppConfig.identifiers]): the mode
 * (`off`, `optional`, `required`) of each identifier kind at sign-up and the calling code a
 * national number typed in the sign-in box gets (digits, e.g. `"90"`; `null` when none). A
 * `guest` key from older servers is ignored.
 */
@Serializable
public data class IdentifierSettings(
    val email: String = "required",
    val phone: String = "off",
    val username: String = "off",
    @SerialName("default_calling_code") val defaultCallingCode: String? = null,
)

/**
 * What a [SignInResult.Requirements] asks for: missing user [fields], missing identifier kinds
 * ([identifiers]) and identifier values waiting for a code ([verify]).
 */
@Serializable
public data class RequirementDetails(
    val fields: List<String> = emptyList(),
    val identifiers: List<String> = emptyList(),
    val verify: List<RequirementVerify> = emptyList(),
)

/** An identifier value a restricted session waits to see verified. */
@Serializable
public data class RequirementVerify(val id: String = "", val kind: String = "", val value: String = "")

/** Which strong factors the user has enrolled (the identifier change flow needs one). */
@Serializable
public data class EnrolledFactors(
    val totp: Boolean = false,
    val passkey: Boolean = false,
    @SerialName("recovery_codes") val recoveryCodes: Boolean = false,
)

/** Answer of [FoxLoginClient.listIdentifiers]. */
@Serializable
public data class IdentifierList(
    val identifiers: List<Identifier> = emptyList(),
    val factors: EnrolledFactors = EnrolledFactors(),
    /** `true` while an open dispute freezes identifier changes (`423 identifiers_frozen`). */
    val frozen: Boolean = false,
)

/**
 * One step of an [IdentifierChange]: `factor` or `new_code`, and whether it is [done]. `old_code`
 * appears only on legacy changes started before 2026-12-15.
 */
@Serializable
public data class IdentifierChangeStep(val step: String, val done: Boolean = false)

/**
 * A pending identifier change from [FoxLoginClient.startIdentifierChange]: [steps] lists what
 * is still owed (a strong factor, then for an email or phone the code to the new value),
 * [factors] the strong factors the user may use for the `factor` step (`totp`, `passkey`,
 * `recovery_code`).
 */
@Serializable
public data class IdentifierChange(
    val id: String,
    /** `add`, `change` or `delete`. */
    val action: String = "",
    val kind: String = "",
    val steps: List<IdentifierChangeStep> = emptyList(),
    val factors: List<String> = emptyList(),
    @SerialName("expires_at") val expiresAt: String? = null,
)

@Serializable
internal data class IdentifierChangeEnvelope(val change: IdentifierChange)

/** Answer of [FoxLoginClient.confirmIdentifierChange]: the user and its identifiers after the change. */
@Serializable
public data class IdentifierChangeResult(
    val user: User? = null,
    val identifiers: List<Identifier> = emptyList(),
)

/**
 * The strong factor an identifier change (or a dispute restore) is confirmed with: exactly one
 * of a TOTP code, a recovery code, or a passkey answer ([passkeyToken] from
 * [FoxLoginClient.identifierChangePasskeyOptions] plus the authenticator's [credential]).
 * SMS and email codes never satisfy this step.
 */
public data class StrongFactor(
    val totp: String? = null,
    val recoveryCode: String? = null,
    val passkeyToken: String? = null,
    val credential: JsonElement? = null,
)

/**
 * Stable error codes ([FoxLoginError.code]) of the flexible sign-in identifier API. Compare
 * with `error.code`; [FoxLoginError.details] carries the extra data named here.
 */
public object FoxLoginErrorCodes {
    /** 403: the user must enable an authenticator app or a passkey first (`details["factors"]`). */
    public const val STRONG_FACTOR_REQUIRED: String = "strong_factor_required"

    /** 410: the link was issued for a value or user that has changed since. */
    public const val LINK_STALE: String = "link_stale"

    /**
     * 400: a magic link was opened by a client that did not ask for it (its PKCE verifier is
     * missing or another one). Nobody is signed in and the link stays usable: open it where it
     * was asked for, or enter the six-digit code from the same email there.
     */
    public const val LINK_OTHER_BROWSER: String = "link_other_browser"

    /**
     * 0 (checked before sending): a magic-link code was entered, but this client asked for no
     * link in the last 15 minutes.
     */
    public const val MAGIC_LINK_NOT_STARTED: String = "magic_link_not_started"

    /** 403: a requirements (restricted) token was used for something else (`details["requirements"]`). */
    public const val REQUIREMENTS_PENDING: String = "requirements_pending"

    /** 409: the value belongs to another account. */
    public const val IDENTIFIER_TAKEN: String = "identifier_taken"

    /**
     * 409 (Management API, `PATCH /v1/applications/{app}/users/{user}`): identifiers change
     * through the owner identifier endpoints, not a user update. The end-user profile update
     * answers [IDENTIFIER_CHANGE_2FA_REQUIRED] instead.
     */
    public const val IDENTIFIER_CHANGE_REQUIRED: String = "identifier_change_required"

    /**
     * 409 (end-user `updateProfile`): an email, phone or username changes through the identifier
     * change flow with a strong second factor. `details["field"]` (`email`, `phone`, `username`),
     * `details["factors"]` (the strong factors the account has; empty means set one up first) and
     * `details["steps"]` (`factor`, `new_code`).
     */
    public const val IDENTIFIER_CHANGE_2FA_REQUIRED: String = "identifier_change_2fa_required"

    /** 409: the account's last identifier can't be removed. */
    public const val LAST_IDENTIFIER: String = "last_identifier"

    /** 409: the last identifier of a kind the application requires can't be removed. */
    public const val REQUIRED_IDENTIFIER: String = "required_identifier"

    /** 423: identifier changes are frozen by an open dispute. */
    public const val IDENTIFIERS_FROZEN: String = "identifiers_frozen"

    /** 400: users can't pick labels at sign-up any more. */
    public const val LABELS_NOT_ALLOWED: String = "labels_not_allowed"

    /** 400: no email, phone or username was given. */
    public const val MISSING_IDENTIFIER: String = "missing_identifier"

    /** 402: the plan does not include this (several values of a kind). */
    public const val PLAN_LIMIT: String = "plan_limit"

    /** 422: a custom field can only be deleted after it has been off for 30 days. */
    public const val CUSTOM_FIELD_NOT_DELETABLE: String = "custom_field_not_deletable"

    /** 400: not an international phone number. */
    public const val INVALID_PHONE: String = "invalid_phone"

    /** 400: not a valid username. */
    public const val INVALID_USERNAME: String = "invalid_username"

    /** 422: the username is reserved (`admin`, `support`, digits only, …; `details["field"] = "username"`). */
    public const val USERNAME_RESERVED: String = "username_reserved"

    /** 409: that social provider account is linked to another user of the application. */
    public const val SOCIAL_ACCOUNT_IN_USE: String = "social_account_in_use"

    /** 409: the social account is the account's only way to sign in, so it can't be unlinked. */
    public const val LAST_SIGN_IN_METHOD: String = "last_sign_in_method"

    /** 422: Apple sign-in of this application works only in its iOS app (native sign-in). */
    public const val APPLE_NATIVE_ONLY: String = "apple_native_only"

    /**
     * Not an error but a `fox_status` / `status`: the provider did not verify the email; a code
     * goes to it first (`startSocialEmailCode`, `finishSocialEmailCode`).
     */
    public const val EMAIL_CODE_REQUIRED: String = "email_code_required"
}

/**
 * How the sign-in box reads [typed] (the server's rule): with `@` an email; `+` and digits
 * (spaces, `-`, `(`, `)`, `.` ignored) a phone; with a [defaultCallingCode] and at least six
 * digits a national phone number (`0532…` → `+90532…`, `00…` → `+…`); otherwise a username.
 * Returns the kind (`email`, `phone`, `username`) and the value to send.
 */
public fun identifierKind(typed: String, defaultCallingCode: String? = null): Pair<String, String> {
    val t = typed.trim()
    if (t.contains('@')) return "email" to t
    val compact = t.filterNot { it == ' ' || it == '-' || it == '(' || it == ')' || it == '.' }
    if (compact.startsWith('+') && compact.length > 1 && compact.drop(1).all { it in '0'..'9' }) return "phone" to compact
    if (!defaultCallingCode.isNullOrEmpty() && compact.length >= 6 && compact.all { it in '0'..'9' }) {
        if (compact.startsWith("00")) return "phone" to "+${compact.drop(2)}"
        return "phone" to "+$defaultCallingCode${compact.removePrefix("0")}"
    }
    return "username" to t
}
