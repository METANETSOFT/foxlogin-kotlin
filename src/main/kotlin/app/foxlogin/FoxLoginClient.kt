package app.foxlogin

import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.frontend.hosted.exchangeHostedCode
import app.foxlogin.frontend.hosted.handleHostedRedirect
import app.foxlogin.frontend.hosted.hostedSignInUrl
import app.foxlogin.frontend.hosted.hostedSignOutUrl
import app.foxlogin.frontend.identifiers.cancelIdentifierChange
import app.foxlogin.frontend.identifiers.confirmIdentifierChange
import app.foxlogin.frontend.identifiers.disputeIdentifierChange
import app.foxlogin.frontend.identifiers.identifierChangePasskeyOptions
import app.foxlogin.frontend.identifiers.listIdentifiers
import app.foxlogin.frontend.identifiers.makeIdentifierPrimary
import app.foxlogin.frontend.identifiers.resendIdentifierChangeCode
import app.foxlogin.frontend.identifiers.restoreIdentifierDispute
import app.foxlogin.frontend.identifiers.startIdentifierChange
import app.foxlogin.frontend.identifiers.submitIdentifierChangeFactor
import app.foxlogin.frontend.identifiers.submitIdentifierChangeOldCode
import app.foxlogin.frontend.invitations.acceptInvitation
import app.foxlogin.frontend.invitations.lookupInvitation
import app.foxlogin.frontend.magiclink.handleMagicLinkRedirect
import app.foxlogin.frontend.magiclink.sendMagicLink
import app.foxlogin.frontend.magiclink.signInWithMagicLink
import app.foxlogin.frontend.magiclink.signInWithMagicLinkCode
import app.foxlogin.frontend.mfa.disableTotp
import app.foxlogin.frontend.mfa.enableSmsMfa
import app.foxlogin.frontend.mfa.enableTotp
import app.foxlogin.frontend.mfa.removeSmsMfa
import app.foxlogin.frontend.mfa.sendMfaSmsCode
import app.foxlogin.frontend.mfa.sendSmsMfaCode
import app.foxlogin.frontend.mfa.setupSmsMfa
import app.foxlogin.frontend.mfa.setupTotp
import app.foxlogin.frontend.mfa.changePassword
import app.foxlogin.frontend.mfa.stepUp
import app.foxlogin.frontend.passkeys.deletePasskey
import app.foxlogin.frontend.passkeys.finishPasskeyMfa
import app.foxlogin.frontend.passkeys.finishPasskeyRegistration
import app.foxlogin.frontend.passkeys.finishPasskeySignIn
import app.foxlogin.frontend.passkeys.listPasskeys
import app.foxlogin.frontend.passkeys.renamePasskey
import app.foxlogin.frontend.passkeys.startPasskeyMfa
import app.foxlogin.frontend.passkeys.startPasskeyRegistration
import app.foxlogin.frontend.passkeys.startPasskeySignIn
import app.foxlogin.frontend.passkeys.startPasskeyStepUp
import app.foxlogin.frontend.passkeys.stepUpWithPasskey
import app.foxlogin.frontend.sms.sendSmsCode
import app.foxlogin.frontend.sms.signInWithSms
import app.foxlogin.frontend.social.completeGoogleSignUp
import app.foxlogin.frontend.social.exchangeGoogleCode
import app.foxlogin.frontend.social.googleSignInUrl
import app.foxlogin.frontend.social.oauthSignInUrl
import app.foxlogin.frontend.social.NativeSignInResult
import app.foxlogin.frontend.social.signInWithIdToken
import app.foxlogin.frontend.social.finishSocialEmailCode
import app.foxlogin.frontend.social.finishSocialLink
import app.foxlogin.frontend.social.linkSocialNative
import app.foxlogin.frontend.social.listSocialAccounts
import app.foxlogin.frontend.social.startSocialEmailCode
import app.foxlogin.frontend.social.startSocialLink
import app.foxlogin.frontend.social.unlinkSocialAccount
import kotlinx.serialization.json.JsonElement
import okhttp3.OkHttpClient
import app.foxlogin.frontend.hosted.createPkce as hostedCreatePkce
import app.foxlogin.frontend.social.handleRedirect as socialHandleRedirect
import app.foxlogin.frontend.social.parseGoogleRedirect as socialParseGoogleRedirect

/** Reads the region (`eu`, `tr`, ...) out of a publishable key such as `pk_live_eu_abc123`. */
public fun regionFromPublishableKey(key: String): String = keyRegion(key)

/**
 * Reads the URL a social sign-in (Google, Microsoft, GitHub, Apple) or a magic link returned to
 * (e.g. `myapp://auth?fox_code=…&state=…`). Returns `null` when [url] is not a Fox Login return
 * (no `fox_code`, `fox_status`, `fox_error` or `fox_magic`). [FoxLoginClient.handleRedirect]
 * does the parsing and the next call for you. The same as
 * `app.foxlogin.frontend.social.parseGoogleRedirect`.
 * A new user may need the country first ([GoogleRedirect.countryRequired]) or the application's
 * required fields ([GoogleRedirect.profileRequired], with `fields` and maybe `country`); then
 * call [FoxLoginClient.completeGoogleSignUp].
 *
 * When you passed a `state` to [FoxLoginClient.googleSignInUrl], pass the same value as
 * [expectedState]: a different `state` throws [FoxLoginError] with code `invalid_state`. The state
 * of a magic link ([GoogleRedirect.magicToken]) is not compared: the link is bound to the client
 * that asked for it by its PKCE verifier.
 */
public fun parseGoogleRedirect(url: String, expectedState: String? = null): GoogleRedirect? =
    socialParseGoogleRedirect(url, expectedState)

/**
 * End-user client with every feature: [FoxLoginFrontend] (the core: sign-up, sign-in, tokens,
 * profile, sign-out, discovery) plus social sign-in, magic links, passkeys, two-factor, SMS
 * sign-in, hosted pages, invitations and identifier management as members. One instance per application.
 *
 * ```kotlin
 * val fox = FoxLoginClient(publishableKey = "pk_live_eu_...")
 * fox.signUp(email = "a@b.com", password = "secret", country = "TR")
 * fox.verifySignUp(email = "a@b.com", code = "123456")
 * val token = fox.getToken() // send to your backend as a Bearer token
 * ```
 *
 * Kept as it was for existing code. A new app that wants R8 / ProGuard to drop the features it
 * does not use takes [FoxLoginFrontend] and imports only the feature packages it needs
 * (`app.foxlogin.frontend.social`, `.magiclink`, `.passkeys`, `.mfa`, `.sms`, `.hosted`,
 * `.invitations`, `.identifiers`). See [FoxLoginFrontend] for routing, discovery and `FOXLOGIN_BASE_URL`.
 */
public class FoxLoginClient(
    publishableKey: String,
    baseUrl: String? = null,
    storage: SessionStorage = MemorySessionStorage(),
    httpClient: OkHttpClient = OkHttpClient(),
    regionHosts: Map<String, String> = emptyMap(),
    discoveryUrl: String? = null,
    allowedHosts: List<String> = emptyList(),
) : FoxLoginFrontend(publishableKey, baseUrl, storage, httpClient, regionHosts, discoveryUrl, allowedHosts) {
    /** This client as the core type, so the calls below reach the feature extensions. */
    private val core: FoxLoginFrontend get() = this

    // ---- SMS sign-in (app.foxlogin.frontend.sms) ----

    /**
     * SMS sign-in, step 1: sends a 6-digit code to the user with this [phone] number
     * (international format, e.g. `+905321234567`). Always resolves to `code_sent`, also when no
     * account has the number. Needs SMS sign-in turned on for the application. A number that is
     * not international throws [FoxLoginError] `invalid_field` (status 0) before anything is sent.
     */
    public suspend fun sendSmsCode(phone: String): CodeSentResult = core.sendSmsCode(phone)

    /** SMS sign-in, step 2: the [code] from the SMS signs the user in (or asks for 2FA). */
    public suspend fun signInWithSms(phone: String, code: String): SignInResult = core.signInWithSms(phone, code)

    // ---- Social sign-in (app.foxlogin.frontend.social) ----

    /**
     * The URL that starts Google sign-in; open it in a browser (a Custom Tab on Android).
     * [redirectUri] must be one of the application's redirect URLs. Read the return with
     * [handleRedirect] (or [parseGoogleRedirect]).
     */
    public fun googleSignInUrl(redirectUri: String, state: String? = null, country: String? = null, codeChallenge: String? = null): String =
        core.googleSignInUrl(redirectUri, state, country, codeChallenge)

    /**
     * The URL that starts sign-in with [provider] (`google`, `microsoft`, `github` or `apple`);
     * open it in a browser (a Custom Tab on Android). The return is handled the same way for
     * every provider: [handleRedirect] (or [parseGoogleRedirect]). Any other provider throws
     * [FoxLoginError] `invalid_provider` (status 0, `details["field"] = "provider"`).
     */
    public fun oauthSignInUrl(provider: String, redirectUri: String, state: String? = null, country: String? = null, codeChallenge: String? = null): String =
        core.oauthSignInUrl(provider, redirectUri, state, country, codeChallenge)

    /**
     * Call with the full URL a social sign-in or a magic link returned to. Returns `null` when
     * [url] is not a Fox Login return; otherwise signs in with a magic link (with the verifier
     * [sendMagicLink] kept; `link_other_browser` when this client did not ask for the link) or
     * exchanges `fox_code` at the user's region ([RedirectResult.Completed]), or, for a new user,
     * asks first ([RedirectResult.CountryRequired], [RedirectResult.ProfileRequired]; then call
     * [completeGoogleSignUp]). `fox_error` throws [FoxLoginError] with that code (not retryable
     * for `access_denied` and `email_not_verified`); a `state` of a social return other than
     * [expectedState] throws `invalid_state`.
     */
    public suspend fun handleRedirect(url: String, expectedState: String? = null, codeVerifier: String? = null): RedirectResult? =
        core.handleMagicLinkRedirect(url) ?: core.socialHandleRedirect(url, expectedState, codeVerifier)

    /**
     * Exchanges the `fox_code` from the Google sign-in return for a session, like [signIn].
     * Pass [GoogleRedirect.region] (`fox_region`) as [region]: the code is exchanged at the region
     * that issued it, which may not be the entry one.
     */
    public suspend fun exchangeGoogleCode(code: String, region: String? = null, codeVerifier: String? = null): SignInResult =
        core.exchangeGoogleCode(code, region, codeVerifier)

    /**
     * New Google user ([GoogleRedirect.countryRequired] or [GoogleRedirect.profileRequired]):
     * creates the account and signs in. [country] is needed unless the redirect carried one
     * ([GoogleRedirect.country]); [profile] holds the required fields from `profile_required`.
     */
    public suspend fun completeGoogleSignUp(
        ticket: String,
        country: String? = null,
        profile: Map<String, Any?>? = null,
    ): SignInResult = core.completeGoogleSignUp(ticket, country, profile)

    /**
     * Native sign-in with an ID token from the device: Google from Android's Credential Manager
     * bottom sheet, or Apple's identity token. [nonce] is `NativeNonce.raw`; its hash went to the
     * provider. See `app.foxlogin.frontend.social.signInWithIdToken`.
     */
    public suspend fun signInWithIdToken(
        provider: String,
        idToken: String,
        nonce: String,
        country: String? = null,
        profile: Map<String, Any?>? = null,
        name: String? = null,
    ): NativeSignInResult = core.signInWithIdToken(provider, idToken, nonce, country, profile, name)

    /**
     * The provider did not verify the email ([RedirectResult.EmailCodeRequired],
     * [NativeSignInResult.EmailCodeRequired]): emails a 6-digit code to that address. Pass
     * `fox_region` as [region]. Returns `code_sent` with the masked address.
     */
    public suspend fun startSocialEmailCode(ticket: String, region: String? = null): SocialEmailCodeSent =
        core.startSocialEmailCode(ticket, region)

    /**
     * Finishes `email_code_required` with the emailed [code]: signed in (or a second factor),
     * [NativeSignInResult.CountryRequired] or [NativeSignInResult.LinkRequired]. Wrong code:
     * `invalid_code`.
     */
    public suspend fun finishSocialEmailCode(
        ticket: String,
        code: String,
        country: String? = null,
        region: String? = null,
    ): NativeSignInResult = core.finishSocialEmailCode(ticket, code, country, region)

    // ---- Social accounts of the signed-in user (app.foxlogin.frontend.social) ----

    /** The social accounts linked to the signed-in user. */
    public suspend fun listSocialAccounts(): List<SocialAccount> = core.listSocialAccounts()

    /**
     * Starts linking a [provider] account to the signed-in user: open the returned URL in a
     * browser; the return ([RedirectResult.SocialLinkReady]) goes to [finishSocialLink]. Needs a
     * recent sign-in (`reauthentication_required`).
     */
    public suspend fun startSocialLink(provider: String, redirectUri: String, state: String? = null): SocialLinkStart =
        core.startSocialLink(provider, redirectUri, state)

    /** Finishes a link with the ticket of [RedirectResult.SocialLinkReady]; returns the linked account. */
    public suspend fun finishSocialLink(ticket: String): SocialAccount = core.finishSocialLink(ticket)

    /** Links a Google or Apple account to the signed-in user with an ID token from the device. */
    public suspend fun linkSocialNative(provider: String, idToken: String, nonce: String): SocialAccount =
        core.linkSocialNative(provider, idToken, nonce)

    /** Unlinks the signed-in user's [provider] account (`last_sign_in_method` when it is the only way in). */
    public suspend fun unlinkSocialAccount(provider: String): Unit = core.unlinkSocialAccount(provider)

    // ---- Two-factor and step-up (app.foxlogin.frontend.mfa) ----

    /**
     * Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code.
     * For the signed-in user, or with [mfaToken] from [SignInResult.MfaSetupRequired] during a
     * sign-in in an application that requires 2FA. Not active until [enableTotp].
     */
    public suspend fun setupTotp(mfaToken: String? = null): TotpSetup = core.setupTotp(mfaToken)

    /**
     * Turns 2FA on with the first [code] from the authenticator app. Returns the one-time recovery
     * codes — show them once. With [mfaToken] the waiting sign-in finishes too.
     */
    public suspend fun enableTotp(code: String, mfaToken: String? = null): TotpEnabled = core.enableTotp(code, mfaToken)

    /** Turns 2FA off for the signed-in user; needs a current [code] (or a recovery code). */
    public suspend fun disableTotp(code: String): Unit = core.disableTotp(code)

    /**
     * Texts the code during a sign-in that returned [SignInResult.MfaRequired] with `sms` in its
     * factors. Then call [verifyMfa] with factor `sms`.
     */
    public suspend fun sendMfaSmsCode(mfaToken: String): StatusResult = core.sendMfaSmsCode(mfaToken)

    /** Starts SMS two-factor setup: texts a code to [phone]. For the signed-in user, or with [mfaToken]. */
    public suspend fun setupSmsMfa(phone: String, mfaToken: String? = null): StatusResult = core.setupSmsMfa(phone, mfaToken)

    /** Turns SMS two-factor on with the texted [code]. With [mfaToken] the waiting sign-in finishes too. */
    public suspend fun enableSmsMfa(code: String, mfaToken: String? = null): SmsMfaEnabled = core.enableSmsMfa(code, mfaToken)

    /** Texts a code to the signed-in user's two-factor phone (to remove the factor, or for [stepUp]). */
    public suspend fun sendSmsMfaCode(): StatusResult = core.sendSmsMfaCode()

    /** Turns SMS two-factor off for the signed-in user; needs a current [code]. */
    public suspend fun removeSmsMfa(code: String): Unit = core.removeSmsMfa(code)

    /**
     * The signed-in user confirms it is them, with their [password] or a second-factor [code]
     * (give exactly one; [factor] `"sms"`, `"email"` or `"recovery_code"` names the code's kind);
     * the stored access token is replaced with a fresh one.
     */
    public suspend fun stepUp(password: String? = null, code: String? = null, factor: String? = null): StepUpResult =
        core.stepUp(password, code, factor)

    /**
     * The signed-in user changes their password. With a second factor on the account, one of
     * them must have been passed in the last 10 minutes ([stepUp], [stepUpWithPasskey]),
     * otherwise `reauthentication_required` (403). Returns how many other sessions ended.
     */
    public suspend fun changePassword(currentPassword: String? = null, newPassword: String): Int =
        core.changePassword(currentPassword, newPassword)

    // ---- Invitations (app.foxlogin.frontend.invitations) ----

    /** What an invitation link (`fit_…` token) invites to. */
    public suspend fun lookupInvitation(token: String): InvitationInfo = core.lookupInvitation(token)

    /** Accepts an invitation: creates the account (the email is already verified) and signs in. */
    public suspend fun acceptInvitation(
        token: String,
        password: String? = null,
        name: String? = null,
        profile: Map<String, Any?>? = null,
    ): SignInResult = core.acceptInvitation(token, password, name, profile)

    // ---- Magic link (app.foxlogin.frontend.magiclink) ----

    /**
     * Emails a sign-in link to [email]. [redirectUri] is the page or app link of yours the link
     * returns to, with `fox_magic` and `fox_region` in the query: [handleRedirect] signs in
     * there. Always resolves to `link_sent`. The link works once, for 15 minutes, and only with
     * the PKCE verifier this call keeps in the client's [SessionStorage]; asking again keeps the
     * verifier, so an earlier link still works. The email also carries a six-digit code for
     * [signInWithMagicLinkCode].
     */
    public suspend fun sendMagicLink(email: String, redirectUri: String): StatusResult = core.sendMagicLink(email, redirectUri)

    /**
     * [sendMagicLink] for an application that keeps the verifier itself (a web backend): sends
     * [codeChallenge] ([createPkce]) and stores nothing. `null` lets the client make and keep it.
     */
    public suspend fun sendMagicLink(email: String, redirectUri: String, codeChallenge: String?): StatusResult =
        core.sendMagicLink(email, redirectUri, codeChallenge)

    /**
     * Signs in with the token of a magic link (`fox_magic`), at the region the link names
     * (`fox_region`), with the verifier [sendMagicLink] kept. Throws `link_other_browser` (400)
     * when this client did not ask for the link: nobody is signed in and the link stays usable.
     */
    public suspend fun signInWithMagicLink(token: String, region: String? = null): SignInResult =
        core.signInWithMagicLink(token, region)

    /** [signInWithMagicLink] with the verifier the application kept (`null` uses the client's). */
    public suspend fun signInWithMagicLink(token: String, region: String?, codeVerifier: String?): SignInResult =
        core.signInWithMagicLink(token, region, codeVerifier)

    /**
     * For an email opened on another device: signs this client in with the six-digit [code] from
     * the magic-link email, with the verifier [sendMagicLink] kept (or [codeVerifier]). Without a
     * live verifier it throws `magic_link_not_started` (status 0) and sends nothing.
     */
    public suspend fun signInWithMagicLinkCode(email: String, code: String, codeVerifier: String? = null): SignInResult =
        core.signInWithMagicLinkCode(email, code, codeVerifier)

    // ---- Passkeys (app.foxlogin.frontend.passkeys) ----

    /** Step 1 of the signed-in user adding a passkey: the creation options. */
    public suspend fun startPasskeyRegistration(): PasskeyChallenge = core.startPasskeyRegistration()

    /** Step 2: the authenticator's answer ([credential]). Returns the new passkey. */
    public suspend fun finishPasskeyRegistration(passkeyToken: String, credential: JsonElement, name: String? = null): Passkey =
        core.finishPasskeyRegistration(passkeyToken, credential, name)

    /** [finishPasskeyRegistration] with the credential as JSON text (Android's `registrationResponseJson`). */
    public suspend fun finishPasskeyRegistration(passkeyToken: String, credentialJson: String, name: String? = null): Passkey =
        core.finishPasskeyRegistration(passkeyToken, credentialJson, name)

    /** The signed-in user's passkeys. */
    public suspend fun listPasskeys(): List<Passkey> = core.listPasskeys()

    /** Renames one of the signed-in user's passkeys. */
    public suspend fun renamePasskey(id: String, name: String): Passkey = core.renamePasskey(id, name)

    /** Removes one of the signed-in user's passkeys. */
    public suspend fun deletePasskey(id: String): Unit = core.deletePasskey(id)

    /** Starts a sign-in with a passkey, with no email typed: the request options. */
    public suspend fun startPasskeySignIn(): PasskeyChallenge = core.startPasskeySignIn()

    /** Sends the authenticator's answer and signs the user in. */
    public suspend fun finishPasskeySignIn(passkeyToken: String, credential: JsonElement): SignInResult =
        core.finishPasskeySignIn(passkeyToken, credential)

    /** [finishPasskeySignIn] with the credential as JSON text (Android's `authenticationResponseJson`). */
    public suspend fun finishPasskeySignIn(passkeyToken: String, credentialJson: String): SignInResult =
        core.finishPasskeySignIn(passkeyToken, credentialJson)

    /** The request options for the user's passkey during a sign-in that returned [SignInResult.MfaRequired]. */
    public suspend fun startPasskeyMfa(mfaToken: String): PasskeyChallenge = core.startPasskeyMfa(mfaToken)

    /** Uses the passkey as the second factor: finishes the sign-in, stores the session and returns the user. */
    public suspend fun finishPasskeyMfa(mfaToken: String, passkeyToken: String, credential: JsonElement): User =
        core.finishPasskeyMfa(mfaToken, passkeyToken, credential)

    /** [finishPasskeyMfa] with the credential as JSON text. */
    public suspend fun finishPasskeyMfa(mfaToken: String, passkeyToken: String, credentialJson: String): User =
        core.finishPasskeyMfa(mfaToken, passkeyToken, credentialJson)

    /** Step-up with a passkey, step 1: the request options with the signed-in user's passkeys. */
    public suspend fun startPasskeyStepUp(): PasskeyChallenge = core.startPasskeyStepUp()

    /** Step 2: the authenticator's answer; the stored access token is replaced with a fresh one. */
    public suspend fun stepUpWithPasskey(passkeyToken: String, credential: JsonElement): StepUpResult =
        core.stepUpWithPasskey(passkeyToken, credential)

    /** [stepUpWithPasskey] with the credential as JSON text. */
    public suspend fun stepUpWithPasskey(passkeyToken: String, credentialJson: String): StepUpResult =
        core.stepUpWithPasskey(passkeyToken, credentialJson)

    // ---- Sign-in identifiers (app.foxlogin.frontend.identifiers) ----

    /** The user's identifiers, enrolled strong factors and whether changes are frozen. */
    public suspend fun listIdentifiers(requirementsToken: String? = null): IdentifierList = core.listIdentifiers(requirementsToken)

    /** Starts adding (`add`), changing (`change`) or deleting (`delete`) an identifier of [kind]. */
    public suspend fun startIdentifierChange(
        action: String,
        kind: String,
        identifierId: String? = null,
        value: String? = null,
        requirementsToken: String? = null,
    ): IdentifierChange = core.startIdentifierChange(action, kind, identifierId, value, requirementsToken)

    /** The legacy `old_code` step of an identifier change (only changes started before 2026-12-15). */
    @Deprecated("No code goes to the old value any more; only changes started before 2026-12-15 carry an old_code step.")
    @Suppress("DEPRECATION")
    public suspend fun submitIdentifierChangeOldCode(changeId: String, code: String, requirementsToken: String? = null): IdentifierChange =
        core.submitIdentifierChangeOldCode(changeId, code, requirementsToken)

    /** Passkey request options for the `factor` step of an identifier change. */
    public suspend fun identifierChangePasskeyOptions(changeId: String, requirementsToken: String? = null): PasskeyChallenge =
        core.identifierChangePasskeyOptions(changeId, requirementsToken)

    /** The `factor` step: TOTP, recovery code or passkey (never SMS/email codes). */
    public suspend fun submitIdentifierChangeFactor(changeId: String, factor: StrongFactor, requirementsToken: String? = null): IdentifierChange =
        core.submitIdentifierChangeFactor(changeId, factor, requirementsToken)

    /** Applies the change with the code sent to the new value (none for usernames and deletes). */
    public suspend fun confirmIdentifierChange(changeId: String, code: String? = null, requirementsToken: String? = null): IdentifierChangeResult =
        core.confirmIdentifierChange(changeId, code, requirementsToken)

    /** Sends the pending code of an identifier change again. */
    public suspend fun resendIdentifierChangeCode(changeId: String, requirementsToken: String? = null): StatusResult =
        core.resendIdentifierChangeCode(changeId, requirementsToken)

    /** Cancels a pending identifier change. */
    public suspend fun cancelIdentifierChange(changeId: String, requirementsToken: String? = null): Unit =
        core.cancelIdentifierChange(changeId, requirementsToken)

    /** Makes a verified extra value the primary one of its kind. */
    public suspend fun makeIdentifierPrimary(identifierId: String): IdentifierList = core.makeIdentifierPrimary(identifierId)

    /** Disputes a change with the token from the notice link (no sign-in); freezes changes. */
    public suspend fun disputeIdentifierChange(token: String): JsonElement = core.disputeIdentifierChange(token)

    /** Restores the old value of a disputed change with a strong factor enrolled before it. */
    public suspend fun restoreIdentifierDispute(disputeId: String, factor: StrongFactor): IdentifierChangeResult =
        core.restoreIdentifierDispute(disputeId, factor)

    // ---- Hosted pages (app.foxlogin.frontend.hosted) ----

    /**
     * The URL of a page Fox Login hosts for the application; open it in a browser (a Custom Tab
     * on Android). [page] is `sign-in`, `sign-up` or `reset-password`. Keep [state] and the PKCE
     * verifier from [createPkce]; the page returns to [redirectUri] for [handleHostedRedirect].
     */
    public fun hostedSignInUrl(
        redirectUri: String,
        state: String,
        codeChallenge: String,
        page: String = "sign-in",
        locale: String? = null,
    ): String = core.hostedSignInUrl(redirectUri, state, codeChallenge, page, locale)

    /** Exchanges the [code] a hosted page returned for a session, at the region in `fox_region`. */
    public suspend fun exchangeHostedCode(code: String, codeVerifier: String, redirectUri: String, region: String? = null): SignInResult =
        core.exchangeHostedCode(code, codeVerifier, redirectUri, region)

    /** Call with the full [url] a hosted page returned to and what you kept; checks `state`, then signs in. */
    public suspend fun handleHostedRedirect(url: String, state: String, codeVerifier: String, redirectUri: String): SignInResult? =
        core.handleHostedRedirect(url, state, codeVerifier, redirectUri)

    /** The URL of the hosted sign-out page for the current session; `null` when nobody is signed in. */
    public suspend fun hostedSignOutUrl(redirectUri: String, state: String? = null, locale: String? = null): String? =
        core.hostedSignOutUrl(redirectUri, state, locale)

    public companion object {
        /**
         * A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages
         * and for magic links whose verifier the application keeps itself.
         */
        @JvmStatic
        public fun createPkce(): Pkce = hostedCreatePkce()
    }
}
