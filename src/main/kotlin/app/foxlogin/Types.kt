package app.foxlogin

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

/** An end user of your application. */
@Serializable
public data class User(
    val id: String,
    val region: String,
    val email: String,
    @SerialName("email_verified") val emailVerified: Boolean,
    val name: String? = null,
    val country: String,
    val status: String,
    val labels: Map<String, String> = emptyMap(),
    @SerialName("created_at") val createdAt: String,
    @SerialName("last_sign_in_at") val lastSignInAt: String? = null,
    /** Values of the application's user fields (username, phone, custom fields…), or `null`. */
    val profile: Map<String, JsonElement>? = null,
)

/** An access/refresh token pair returned by sign-in, sign-up verification and refresh. */
@Serializable
public data class TokenPair(
    @SerialName("session_id") val sessionId: String,
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("token_type") val tokenType: String = "Bearer",
    @SerialName("expires_in") val expiresIn: Long,
)

/** A [TokenPair] plus the signed-in [User]; returned by sign-in and sign-up verification. */
@Serializable
public data class Session(
    val user: User,
    @SerialName("session_id") val sessionId: String,
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("token_type") val tokenType: String = "Bearer",
    @SerialName("expires_in") val expiresIn: Long,
) {
    public fun toTokenPair(): TokenPair = TokenPair(sessionId, accessToken, refreshToken, tokenType, expiresIn)
}

/** Response of [FoxLoginClient.signUp]. Always `verification_sent`, also when the address already has an account. */
@Serializable
public data class SignUpResult(val status: String = "verification_sent")

/**
 * Response of [FoxLoginClient.sendSignInCode] / [FoxLoginClient.startPasswordReset]. Always
 * `code_sent`.
 */
@Serializable
public data class CodeSentResult(val status: String = "code_sent")

/** Current authentication state, as broadcast by [FoxLoginClient.onChange]. */
public sealed interface AuthState {
    public data class SignedIn(val user: User) : AuthState
    public data object SignedOut : AuthState
}

/**
 * Result of a sign-in step ([FoxLoginClient.signIn], [FoxLoginClient.verifySignUp],
 * [FoxLoginClient.signInWithCode], [FoxLoginClient.confirmPasswordReset],
 * [FoxLoginClient.signInWithSms], Google): the user signed in directly, or a second factor is
 * needed to finish. Nothing is stored for [MfaRequired] and [MfaSetupRequired].
 */
public sealed class SignInResult {
    /** Done: the session is stored. */
    public data class SignedIn(val user: User) : SignInResult()

    /** Ask for the 6-digit (or recovery) code, then call [FoxLoginClient.verifyMfa]. */
    public data class MfaRequired(val mfaToken: String) : SignInResult()

    /**
     * The application requires two-factor authentication and this user has none yet: show the
     * QR code from [FoxLoginClient.setupTotp] (with [mfaToken]), then
     * [FoxLoginClient.enableTotp] (with [mfaToken]) signs in.
     */
    public data class MfaSetupRequired(val mfaToken: String) : SignInResult()
}

/** Answer of [FoxLoginClient.setupTotp]: the secret and an `otpauth://` URL to show as a QR code. */
@Serializable
public data class TotpSetup(
    val secret: String,
    @SerialName("otpauth_url") val otpauthUrl: String,
)

/**
 * Answer of [FoxLoginClient.enableTotp]: the one-time [recoveryCodes] (empty when the application
 * turned them off; show them once) and, when a waiting sign-in was finished with an `mfaToken`,
 * the signed-in [user] (otherwise `null`).
 */
public data class TotpEnabled(
    val recoveryCodes: List<String>,
    val user: User?,
)

/** Raw shape of `/v1/client/mfa/totp/enable`: recovery codes, plus a session during a sign-in. */
@Serializable
internal data class TotpEnableResponse(
    @SerialName("recovery_codes") val recoveryCodes: List<String>? = null,
    val user: User? = null,
    @SerialName("session_id") val sessionId: String? = null,
    @SerialName("access_token") val accessToken: String? = null,
    @SerialName("refresh_token") val refreshToken: String? = null,
    @SerialName("token_type") val tokenType: String? = null,
    @SerialName("expires_in") val expiresIn: Long? = null,
)

/**
 * Answer of [FoxLoginClient.checkIp]: the visitor's IP [country] (`null` when unknown) and whether
 * the application lets them sign up / sign in from there. [ipCheck] tells whether the application
 * checks the IP country at all.
 */
@Serializable
public data class IpCheck(
    val country: String? = null,
    @SerialName("sign_up_allowed") val signUpAllowed: Boolean,
    @SerialName("sign_in_allowed") val signInAllowed: Boolean,
    @SerialName("ip_check") val ipCheck: Boolean,
)

/** Raw shape of a sign-in-step response: either a full [Session], or `{"status":"mfa_required"|"mfa_setup_required","mfa_token"}`. */
@Serializable
internal data class SignInResponse(
    val status: String? = null,
    val user: User? = null,
    @SerialName("mfa_token") val mfaToken: String? = null,
    @SerialName("session_id") val sessionId: String? = null,
    @SerialName("access_token") val accessToken: String? = null,
    @SerialName("refresh_token") val refreshToken: String? = null,
    @SerialName("token_type") val tokenType: String? = null,
    @SerialName("expires_in") val expiresIn: Long? = null,
)

/** Whether a user field is shown at sign-up: [mode] is `off`, `optional` or `required`. */
@Serializable
public data class FieldRule(val mode: String = "off", val editable: Boolean = false)

/**
 * An application-defined user field. [type] is `text`, `number`, `date`, `boolean`, `select` or
 * `url`; [options] is set for `select`.
 */
@Serializable
public data class CustomField(
    val key: String,
    val label: String = key,
    val type: String = "text",
    val mode: String = "off",
    val editable: Boolean = false,
    val options: List<String>? = null,
)

/** Built-in fields keyed by name, and the application's custom fields. */
@Serializable
public data class UserFields(
    val fields: Map<String, FieldRule> = emptyMap(),
    val custom: List<CustomField> = emptyList(),
)

/** Which sign-in methods are on. */
@Serializable
public data class SignInMethods(
    val password: Boolean = true,
    @SerialName("email_code") val emailCode: Boolean = false,
)

/** Whether a sign-in provider is on. */
@Serializable
public data class ProviderState(val enabled: Boolean = false)

/** `{"google": {"enabled": true}}` */
@Serializable
public data class Providers(val google: ProviderState = ProviderState())

/** `mode` is `all` or `only_listed`. */
@Serializable
public data class CountryRestriction(val mode: String = "all", val countries: List<String> = emptyList())

/**
 * Users live in their country's region: [hosts] maps a region (`EU`, `TR`) to its host,
 * [countries] maps a country code to its region, and [defaultRegion] is used for every other
 * country.
 */
@Serializable
public data class Regions(
    val hosts: Map<String, String> = emptyMap(),
    val countries: Map<String, String> = emptyMap(),
    @SerialName("default") val defaultRegion: String = "EU",
)

/** Answer of [FoxLoginClient.checkAvailability]: the normalised [value] and whether it is free. */
@Serializable
public data class Availability(
    val field: String,
    val value: String,
    val available: Boolean,
)

/** Answer of `/v1/client/locate`: the region (and its host) where an address signs in. */
@Serializable
internal data class LocateResponse(val region: String, val host: String)

/**
 * The public configuration of an application, from [FoxLoginClient.getAppConfig]: which sign-in
 * methods are on, the providers and the user fields the sign-up form should show.
 */
@Serializable
public data class AppConfig(
    val id: String,
    val name: String = "",
    val region: String = "",
    @SerialName("sign_in") val signIn: SignInMethods = SignInMethods(),
    val providers: Providers = Providers(),
    @SerialName("user_fields") val userFields: UserFields = UserFields(),
    @SerialName("country_restriction") val countryRestriction: CountryRestriction = CountryRestriction(),
    /** Where users are stored: hosts per region and the country → region map. */
    val regions: Regions? = null,
) {
    /** `off`, `optional` or `required` for a built-in or custom field; `off` when unknown. */
    public fun fieldMode(key: String): String =
        userFields.fields[key]?.mode ?: userFields.custom.firstOrNull { it.key == key }?.mode ?: "off"
}

/**
 * The query of the page Google sign-in returned to, read by [parseGoogleRedirect]. Exactly one of
 * [code], [ticket] or [error] is set. With a [ticket], [status] is `country_required` or
 * `profile_required`.
 */
public data class GoogleRedirect(
    /** `fox_code`: pass to [FoxLoginClient.exchangeGoogleCode]. */
    val code: String? = null,
    /** `fox_ticket` with `fox_status=country_required`: ask the country, then call [FoxLoginClient.completeGoogleSignUp]. */
    val ticket: String? = null,
    /** `fox_error`, e.g. `access_denied`: the sign-in did not finish. */
    val error: String? = null,
    /** The `state` passed to [FoxLoginClient.googleSignInUrl], unchanged. */
    val state: String? = null,
    /** `fox_region` (`eu`, `tr`): the region that issued [code]; pass it to [FoxLoginClient.exchangeGoogleCode]. */
    val region: String? = null,
    /** `fox_status`: `country_required` or `profile_required` for a new user, otherwise `null`. */
    val status: String? = null,
    /**
     * `fox_fields` with `profile_required`: the application's required fields Google doesn't
     * give (e.g. `["username", "phone"]`). Empty otherwise.
     */
    val fields: List<String> = emptyList(),
    /** `fox_country` with `profile_required`: the country already known, or `null` (ask for it too). */
    val country: String? = null,
) {
    /** A new user whose country is needed: ask for it, then call [FoxLoginClient.completeGoogleSignUp]. */
    val countryRequired: Boolean get() = ticket != null && status != "profile_required"

    /**
     * A new user who must fill in the application's required [fields] (and the country when
     * [country] is `null`) before [FoxLoginClient.completeGoogleSignUp].
     */
    val profileRequired: Boolean get() = ticket != null && status == "profile_required"
}
