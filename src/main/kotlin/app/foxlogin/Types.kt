package app.foxlogin

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** An end user of your application. */
@Serializable
public data class User(
    val id: String,
    val region: String,
    /** The primary email; `null` when the account has none (phone or username accounts). */
    val email: String? = null,
    @SerialName("email_verified") val emailVerified: Boolean = false,
    val name: String? = null,
    val country: String,
    val status: String,
    /** Each value is a string ([LabelValue.Single]) or a list of strings ([LabelValue.Multiple]). */
    val labels: Map<String, LabelValue> = emptyMap(),
    @SerialName("created_at") val createdAt: String,
    @SerialName("last_sign_in_at") val lastSignInAt: String? = null,
    /** Values of the application's user fields (username, phone, custom fields…), or `null`. */
    val profile: Map<String, JsonElement>? = null,
    /** The primary phone number (E.164); `null` when none. */
    val phone: String? = null,
    @SerialName("phone_verified") val phoneVerified: Boolean = false,
    /** The primary username; `null` when none. */
    val username: String? = null,
    /** Every sign-in identifier of the user, when the server sends them; otherwise `null`. */
    val identifiers: List<Identifier>? = null,
    /** Whether identifier changes are frozen (an open dispute), when the server sends it. */
    val frozen: Boolean? = null,
    /** A pending identifier change (management view), as the server sends it; otherwise `null`. */
    @SerialName("identifier_change") val identifierChange: JsonElement? = null,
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

/**
 * Response of [FoxLoginClient.signUp]: `verification_sent` (also when the email or phone already
 * has an account) with the [channel] the code went to (`email` or `phone`), or, for a
 * username-only sign-up, the sign-in outcome in [result] ([status] is then `signed_in`,
 * `mfa_setup_required` or `requirements`).
 */
@Serializable
public data class SignUpResult(
    val status: String = "verification_sent",
    /** `email` or `phone` with `verification_sent`; `null` from older servers and for a username-only sign-up. */
    val channel: String? = null,
    /** The sign-in outcome of a username-only sign-up (immediate); `null` when a code was sent. */
    @Transient val result: SignInResult? = null,
)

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

    /**
     * Ask for the 6-digit (or recovery) code, then call [FoxLoginClient.verifyMfa]. [factors]
     * lists what the user has set up (`totp`, `sms`, `passkey`); empty from older servers. With
     * `sms`, [FoxLoginClient.sendMfaSmsCode] texts the code; with `passkey`,
     * [FoxLoginClient.startPasskeyMfa] starts the passkey prompt instead.
     */
    public data class MfaRequired(val mfaToken: String, val factors: List<String> = emptyList()) : SignInResult()

    /**
     * The application requires two-factor authentication and this user has none yet: show the
     * QR code from [FoxLoginClient.setupTotp] (with [mfaToken]), then
     * [FoxLoginClient.enableTotp] (with [mfaToken]) signs in; or SMS with
     * [FoxLoginClient.setupSmsMfa] and [FoxLoginClient.enableSmsMfa]. [factors] lists the
     * factors the user may set up; empty from older servers.
     */
    public data class MfaSetupRequired(val mfaToken: String, val factors: List<String> = emptyList()) : SignInResult()

    /**
     * Signed in, but the user still owes something before the session is a full one
     * ([requirements]: `data_required`, `mfa_setup_required`, `verification_required`; see
     * [details]). Nothing is stored: [requirementsToken] only works for
     * [FoxLoginClient.getProfile] / [FoxLoginClient.updateProfile] (with `requirementsToken`),
     * identifier changes that add or verify a value, and [FoxLoginClient.completeRequirements].
     * Every other call (and every server verifier) answers `403 requirements_pending`.
     */
    public data class Requirements(
        val requirements: List<String>,
        val details: RequirementDetails,
        val requirementsToken: String,
        val expiresIn: Long,
        /** The user the session belongs to, when the server sends it. */
        val user: User? = null,
    ) : SignInResult()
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
    val factors: List<String>? = null,
    @SerialName("session_id") val sessionId: String? = null,
    @SerialName("access_token") val accessToken: String? = null,
    @SerialName("refresh_token") val refreshToken: String? = null,
    @SerialName("token_type") val tokenType: String? = null,
    @SerialName("expires_in") val expiresIn: Long? = null,
    val requirements: List<String>? = null,
    val details: RequirementDetails? = null,
    @SerialName("requirements_token") val requirementsToken: String? = null,
    /** `email` or `phone` with `verification_sent` (sign-up). */
    val channel: String? = null,
)

/**
 * Whether a user field is shown at sign-up: [mode] is `off`, `optional` or `required` (`on` is
 * read as `optional`). `email`, `phone` and `username` are fields too: their mode says whether
 * the identifier is taken at sign-up.
 */
@Serializable
public data class FieldRule(val mode: String = "off", val editable: Boolean = false) {
    /** [mode] with the `on` alias read as `optional`. */
    val normalizedMode: String get() = if (mode == "on") "optional" else mode
}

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
    /** When the field was turned off (RFC 3339); `null` while it is on or from older servers. */
    @SerialName("off_since") val offSince: String? = null,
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
    /** Sign-in by emailed link ([FoxLoginClient.sendMagicLink]). */
    @SerialName("magic_link") val magicLink: Boolean = false,
    /**
     * Sign-in with the username instead of the email ([FoxLoginClient.signInWithIdentifier]);
     * `false` from servers before contract 0.11.
     */
    val username: Boolean = false,
)

/**
 * Whether a sign-in provider is on. [nativeOnly] (Apple): the provider works only for native
 * sign-in in the application's own iOS app; web pages and browser sign-in hide its button
 * (browser sign-in answers `apple_native_only`).
 */
@Serializable
public data class ProviderState(
    val enabled: Boolean = false,
    @SerialName("native_only") val nativeOnly: Boolean = false,
)

/** `{"google": {"enabled": true}, "microsoft": …, "github": …, "apple": …}` */
@Serializable
public data class Providers(
    val google: ProviderState = ProviderState(),
    val microsoft: ProviderState = ProviderState(),
    val github: ProviderState = ProviderState(),
    val apple: ProviderState = ProviderState(),
)

/**
 * How people join: [mode] is `public`, or `invitation_only` (hide the sign-up form; people join
 * with [FoxLoginClient.acceptInvitation]).
 */
@Serializable
public data class SignUpSettings(val mode: String = "public")

/**
 * How a password reset works: [method] is `code`, or `link` (the email links to your page with a
 * `prt_…` token for [FoxLoginClient.confirmPasswordResetLink]).
 */
@Serializable
public data class PasswordResetSettings(val method: String = "code")

/** Whether passkeys are on, and the WebAuthn relying party id. */
@Serializable
public data class PasskeySettings(
    val enabled: Boolean = false,
    @SerialName("rp_id") val rpId: String? = null,
)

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

/** Answer of [FoxLoginClient.locate]: the region of a user and the host where it signs in. */
public data class LocateResult(val region: String, val host: String)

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
    /** How people join; `null` from older servers. */
    @SerialName("sign_up") val signUp: SignUpSettings? = null,
    /** How a password reset works; `null` from older servers. */
    @SerialName("password_reset") val passwordReset: PasswordResetSettings? = null,
    /** Whether passkeys are on; `null` from older servers. */
    val passkeys: PasskeySettings? = null,
    /** Which identifiers sign-up takes and the default calling code; `null` from older servers. */
    val identifiers: IdentifierSettings? = null,
) {
    /** `off`, `optional` or `required` for a built-in or custom field; `off` when unknown (`on` reads as `optional`). */
    public fun fieldMode(key: String): String {
        val mode = userFields.fields[key]?.mode ?: userFields.custom.firstOrNull { it.key == key }?.mode ?: "off"
        return if (mode == "on") "optional" else mode
    }
}

/**
 * The query of the page a social sign-in (Google, Microsoft, GitHub, Apple) or a magic link
 * returned to, read by [parseGoogleRedirect]. Exactly one of [code], [ticket], [error] or
 * [magicToken] is set. With a [ticket], [status] is `country_required`, `profile_required`,
 * `email_code_required` (the provider did not verify the email: [FoxLoginClient.startSocialEmailCode])
 * or `social_link_ready` (a signed-in link: [FoxLoginClient.finishSocialLink]).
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
    /**
     * `fox_status`: `country_required` or `profile_required` for a new user,
     * `email_code_required` or `social_link_ready`, otherwise `null`.
     */
    val status: String? = null,
    /**
     * `fox_fields` with `profile_required`: the application's required fields Google doesn't
     * give (e.g. `["username", "phone"]`). Empty otherwise.
     */
    val fields: List<String> = emptyList(),
    /** `fox_country` with `profile_required`: the country already known, or `null` (ask for it too). */
    val country: String? = null,
    /**
     * `fox_magic`: the token of a magic link; pass it with [region] to
     * [FoxLoginClient.signInWithMagicLink]. Its `state` is not compared: the link is bound to the
     * client that asked for it by its PKCE verifier.
     */
    val magicToken: String? = null,
) {
    /** A magic link: call [FoxLoginClient.signInWithMagicLink] with [magicToken] and [region]. */
    val isMagicLink: Boolean get() = magicToken != null

    /** A new user whose country is needed: ask for it, then call [FoxLoginClient.completeGoogleSignUp]. */
    val countryRequired: Boolean get() = ticket != null && (status == null || status == "country_required")

    /**
     * The provider did not verify the email: send a code to it with
     * [FoxLoginClient.startSocialEmailCode] ([ticket], [region]), then
     * [FoxLoginClient.finishSocialEmailCode].
     */
    val emailCodeRequired: Boolean get() = ticket != null && status == "email_code_required"

    /** A signed-in link came back: call [FoxLoginClient.finishSocialLink] with [ticket]. */
    val socialLinkReady: Boolean get() = ticket != null && status == "social_link_ready"

    /**
     * A new user who must fill in the application's required [fields] (and the country when
     * [country] is `null`) before [FoxLoginClient.completeGoogleSignUp].
     */
    val profileRequired: Boolean get() = ticket != null && status == "profile_required"
}

/**
 * Result of [FoxLoginClient.handleRedirect]: the sign-in finished, or a new user must give the
 * country or the application's required fields first ([FoxLoginClient.completeGoogleSignUp]).
 */
public sealed class RedirectResult {
    /** The code (or magic link) was exchanged: [result] is the sign-in result (maybe a second factor). */
    public data class Completed(val result: SignInResult) : RedirectResult()

    /** A new user whose country is needed. */
    public data class CountryRequired(val ticket: String) : RedirectResult()

    /** A new user who must fill in [fields] (and the country when [country] is `null`). */
    public data class ProfileRequired(val ticket: String, val fields: List<String>, val country: String?) : RedirectResult()

    /**
     * The provider did not verify the email: nobody is signed in yet. Send a code with
     * [FoxLoginClient.startSocialEmailCode] ([ticket], [region]) and finish with
     * [FoxLoginClient.finishSocialEmailCode]. The ticket lives 15 minutes.
     */
    public data class EmailCodeRequired(val ticket: String, val region: String?) : RedirectResult()

    /**
     * A social account link started with [FoxLoginClient.startSocialLink] came back: finish it
     * with [FoxLoginClient.finishSocialLink] ([ticket]) while the same user is signed in.
     */
    public data class SocialLinkReady(val ticket: String, val region: String?) : RedirectResult()
}

/** Answer of [FoxLoginClient.startSocialEmailCode]: `code_sent` and the masked address the code went to. */
@Serializable
public data class SocialEmailCodeSent(val status: String = "code_sent", val email: String? = null)

/** A social account linked to the signed-in user ([FoxLoginClient.listSocialAccounts]). */
@Serializable
public data class SocialAccount(
    /** `google`, `microsoft`, `github`, `apple`, … */
    val provider: String,
    /** The email the provider gave, or `null`. */
    val email: String? = null,
    /** When it was linked (RFC 3339). */
    @SerialName("linked_at") val linkedAt: String? = null,
    /** When it was last used to sign in (RFC 3339), or `null`. */
    @SerialName("last_used_at") val lastUsedAt: String? = null,
)

@Serializable
internal data class SocialAccountList(val data: List<SocialAccount> = emptyList())

/**
 * Answer of [FoxLoginClient.startSocialLink]: open [url] in a browser (a Custom Tab on
 * Android) within [expiresIn] seconds.
 */
@Serializable
public data class SocialLinkStart(val url: String, @SerialName("expires_in") val expiresIn: Long = 0)

/** `{"status": …}` answers: `verification_sent`, `code_valid`, `valid`, `code_sent`, `link_sent`. */
@Serializable
public data class StatusResult(val status: String)

/**
 * Answer of [FoxLoginClient.stepUp]: the new `auth_time` (Unix seconds), the methods used
 * ([amr]) and whether the session has passed a second factor ([mfa]).
 */
public data class StepUpResult(val authTime: Long, val amr: List<String>, val mfa: Boolean)

/** Raw shape of `/v1/client/step_up`. */
@Serializable
internal data class StepUpResponse(
    @SerialName("access_token") val accessToken: String? = null,
    @SerialName("expires_in") val expiresIn: Long = 0,
    @SerialName("session_id") val sessionId: String? = null,
    @SerialName("auth_time") val authTime: Long = 0,
    val amr: List<String> = emptyList(),
    val mfa: Boolean = false,
)

/**
 * Answer of [FoxLoginClient.enableSmsMfa]: the (masked) [phone] and, when a waiting sign-in was
 * finished with an `mfaToken`, the signed-in [user] (otherwise `null`).
 */
public data class SmsMfaEnabled(val phone: String, val user: User?)

/** Raw shape of `/v1/client/mfa/sms/enable`: the phone, plus a session during a sign-in. */
@Serializable
internal data class SmsEnableResponse(
    val phone: String? = null,
    val user: User? = null,
    @SerialName("session_id") val sessionId: String? = null,
    @SerialName("access_token") val accessToken: String? = null,
    @SerialName("refresh_token") val refreshToken: String? = null,
    @SerialName("token_type") val tokenType: String? = null,
    @SerialName("expires_in") val expiresIn: Long? = null,
)

/** One of the signed-in user's passkeys. */
@Serializable
public data class Passkey(
    val id: String,
    val name: String = "",
    @SerialName("backed_up") val backedUp: Boolean = false,
    @SerialName("created_at") val createdAt: String? = null,
    @SerialName("last_used_at") val lastUsedAt: String? = null,
)

@Serializable
internal data class PasskeyList(val data: List<Passkey> = emptyList())

/**
 * The first half of a passkey ceremony: [passkeyToken] goes back with the answer, [options] are
 * the WebAuthn creation or request options as the server sends them (`{"publicKey": …}`, the
 * shape `navigator.credentials.create()` / `get()` take). On Android hand [optionsJson] (the
 * inner `publicKey` object, which is what Credential Manager expects) to
 * `CreatePublicKeyCredentialRequest` / `GetPublicKeyCredentialOption` and send the
 * `registrationResponseJson` / `authenticationResponseJson` back as the credential.
 */
@Serializable
public data class PasskeyChallenge(
    @SerialName("passkey_token") val passkeyToken: String,
    val options: JsonElement,
    @SerialName("expires_in") val expiresIn: Long = 0,
) {
    /**
     * The inner WebAuthn options (`PublicKeyCredentialCreationOptions` or
     * `PublicKeyCredentialRequestOptions` in JSON form): `options.publicKey`, or [options] itself
     * when it has no `publicKey` wrapper.
     */
    val publicKey: JsonElement
        get() = ((options as? JsonObject)?.get("publicKey") as? JsonObject) ?: options

    /**
     * [publicKey] as a JSON string: the `requestJson` of Android's
     * `CreatePublicKeyCredentialRequest` and `GetPublicKeyCredentialOption`.
     */
    val optionsJson: String get() = publicKey.toString()

    /** [options] as a JSON string, wrapper included (`{"publicKey": …}`), for WebView/JS code. */
    val fullOptionsJson: String get() = options.toString()

    /** The relying-party ID (the passkey domain): `rp.id` of a registration, `rpId` of a sign-in. */
    val rpId: String?
        get() {
            val inner = publicKey as? JsonObject ?: return null
            val rp = (inner["rp"] as? JsonObject)?.get("id") ?: inner["rpId"]
            return (rp as? JsonPrimitive)?.takeIf { it.isString }?.content
        }
}

/**
 * A PKCE pair for the hosted pages and for magic links, from [FoxLoginClient.createPkce]: keep
 * [verifier] (secret, never in a URL) until the return; [challenge] goes into
 * [FoxLoginClient.hostedSignInUrl] or [FoxLoginClient.sendMagicLink].
 */
public class Pkce(public val verifier: String, public val challenge: String) {
    override fun equals(other: Any?): Boolean = other is Pkce && other.verifier == verifier && other.challenge == challenge

    override fun hashCode(): Int = 31 * verifier.hashCode() + challenge.hashCode()

    /** Leaves the verifier out, so it does not end up in logs. */
    override fun toString(): String = "Pkce(challenge=$challenge)"
}

/**
 * What an invitation link invites to, from [FoxLoginClient.lookupInvitation]: the application,
 * the [email] (already verified), the [country], prefilled [name] and [profile], the fields to
 * fill in ([userFields]) and whether a password may or must be set ([password]).
 */
@Serializable
public data class InvitationInfo(
    val status: String = "",
    val application: InvitationApp? = null,
    val email: String = "",
    val country: String? = null,
    val name: String? = null,
    val profile: Map<String, JsonElement>? = null,
    @SerialName("inviter_name") val inviterName: String? = null,
    /** Each value is a string ([LabelValue.Single]) or a list of strings ([LabelValue.Multiple]). */
    val labels: Map<String, LabelValue> = emptyMap(),
    @SerialName("redirect_url") val redirectUrl: String? = null,
    @SerialName("expires_at") val expiresAt: String? = null,
    val password: InvitationPassword = InvitationPassword(),
    @SerialName("user_fields") val userFields: UserFields? = null,
)

/** The application an invitation is for. */
@Serializable
public data class InvitationApp(val id: String = "", val name: String = "")

/** Whether the invited user may ([allowed]) or must ([required]) set a password. */
@Serializable
public data class InvitationPassword(val allowed: Boolean = false, val required: Boolean = false)
