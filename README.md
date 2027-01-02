# Fox Login Kotlin SDK

Official **Kotlin client SDK** for [Fox Login](https://foxlogin.app) — end-user sign-up, sign-in
and session management for Android and JVM apps. It also verifies Fox Login session tokens on a
JVM backend (`TokenVerifier`, see [Server-side token verification](#server-side-token-verification));
for the management API use one of the Fox Login server SDKs (e.g. Java, Python, Go, ...).

## Install

`app.foxlogin:foxlogin-kotlin` is not on Maven Central yet. Until it is, use the
[JitPack](https://jitpack.io/#METANETSOFT/foxlogin-kotlin) build of a release tag:

```kotlin
repositories {
    maven("https://jitpack.io")
}
dependencies {
    implementation("com.github.METANETSOFT:foxlogin-kotlin:v1.12.1")
}
```

`1.12.1` is the current release (SDK contract 0.11). Maven Central publishing is prepared; the
coordinates below apply once the package is published there.

### Maven

```xml
<dependency>
  <groupId>app.foxlogin</groupId>
  <artifactId>foxlogin-kotlin</artifactId>
  <version>1.12.1</version>
</dependency>
```

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    implementation("app.foxlogin:foxlogin-kotlin:1.12.1")
}
```

Requires Kotlin 2.x and JVM 17+ (works on Android with minSdk 24+ via desugaring, or any JVM
server/desktop app). Built on OkHttp and `kotlinx.serialization`; add `kotlinx-coroutines-core`
if your project does not already depend on it.

This SDK takes only the publishable key (`pk_live_…`), which is safe to ship in an app. Secret
keys (`sk_live_…`) and organization API keys (`fk_live_…`) belong on your server, where a server
SDK calls the Management API with them. Never put them in an app.

## Two entry points: frontend and server

The import says which side code is for:

| Import | What | Key |
|---|---|---|
| `app.foxlogin.frontend.FoxLoginFrontend` | the core app client: configuration, sign-up (one call and in steps), password and email-code sign-in, password reset (code and link), `verifyMfa` with a code, tokens and refresh, profile, sign-out, `locate` / `checkAvailability` / `checkIp`, discovery and `request` (also for the user's own sessions) | publishable key (`pk_live_…`) |
| `app.foxlogin.server.TokenVerifier` | verify session tokens on your JVM backend (also `VerificationKey`, `VerifyOptions`, `SessionClaims`) | public keys only |
| `app.foxlogin.FoxLoginClient` | the frontend with every feature as a member (as before) | publishable key |

Each frontend feature is its own package of extension functions on `FoxLoginFrontend`, compiled
into its own classes. An app that does not import a feature never references those classes, so
R8 / ProGuard (Android release builds, `minifyEnabled true`) drop them:

| Import | Feature |
|---|---|
| `app.foxlogin.frontend.social.*` | Google, Microsoft, GitHub, Apple: `oauthSignInUrl`, `googleSignInUrl`, `handleRedirect` (social returns only), `exchangeGoogleCode`, `completeGoogleSignUp`, `parseGoogleRedirect` |
| `app.foxlogin.frontend.magiclink.*` | sign-in links: `sendMagicLink`, `handleMagicLinkRedirect`, `signInWithMagicLink`, `signInWithMagicLinkCode` |
| `app.foxlogin.frontend.passkeys.*` | passkeys: registration, list / rename / delete, passkey sign-in, passkey as second factor |
| `app.foxlogin.frontend.mfa.*` | authenticator app (TOTP), SMS second factor, `stepUp` |
| `app.foxlogin.frontend.sms.*` | sign-in with an SMS code: `sendSmsCode`, `signInWithSms` |
| `app.foxlogin.frontend.hosted.*` | hosted pages: `createPkce()`, `hostedSignInUrl`, `handleHostedRedirect`, `exchangeHostedCode`, `hostedSignOutUrl` |
| `app.foxlogin.frontend.invitations.*` | invitation links: `lookupInvitation`, `acceptInvitation` |

```kotlin
// Frontend (Android app): the core plus only the features you use.
import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.frontend.social.handleRedirect
import app.foxlogin.frontend.social.oauthSignInUrl

val fox = FoxLoginFrontend(publishableKey = "pk_live_eu_...")
fox.signIn(email = "a@b.com", password = "secret12")
val url = fox.oauthSignInUrl(provider = "github", redirectUri = "myapp://auth")
// back on myapp://auth:
val result = fox.handleRedirect(returnedUrl)
```

```kotlin
// Server (your JVM backend): verify the token the app sends.
import app.foxlogin.server.TokenVerifier

val verifier = TokenVerifier()
val claims = verifier.verify(bearerToken)
println(claims.sub)
```

`FoxLoginClient` stays and keeps every method; it is `FoxLoginFrontend` plus all features. Its
`handleRedirect` handles both social returns and sign-in links; with the feature packages, the
social `handleRedirect` returns `null` for a sign-in link and `handleMagicLinkRedirect` handles
it. The server names are type aliases of the classes in `app.foxlogin` (which keeps them for
existing code and Java callers); import them by name rather than together with a star import of
`app.foxlogin.*`. This SDK has no Management API client: use a server SDK for that (in their
naming, `FoxLoginServer`; also for `setLabels`, owner identifier management and `links.verify`). The model types (`User`, `SignInResult`, `FoxLoginError`, ...) stay in
`app.foxlogin`.

`state` and PKCE are mandatory. The SDK makes and keeps them in memory, which suits one user per
client. A server keeps them per visitor: `val pkce = createPkce()`, pass `state` and
`codeChallenge = pkce.challenge` to the URL, then `expectedState` and `codeVerifier = pkce.verifier`
to `handleRedirect`.

## Quick start

```kotlin
import app.foxlogin.FoxLoginClient
import app.foxlogin.SignInResult

val fox = FoxLoginClient(publishableKey = "pk_live_eu_...")

// Sign up (always resolves to "verification_sent", also when the email already has an account).
fox.signUp(email = "jane@example.com", password = "s3cret!", country = "TR")

// Verify the code sent by email.
when (val result = fox.verifySignUp(email = "jane@example.com", code = "123456")) {
    is SignInResult.SignedIn -> println("signed in as ${result.user.email}") // session is already stored
    is SignInResult.MfaRequired -> {
        // ask the user for their TOTP/recovery code, then:
        val user = fox.verifyMfa(mfaToken = result.mfaToken, code = "123456") // stores the session
    }
    is SignInResult.MfaSetupRequired -> {
        // the application requires 2FA: see "Two-factor authentication" below
    }
    is SignInResult.Requirements -> {
        // the user still owes data or a verification: see "Sign-in requirements" below
    }
}

// ... or sign in directly — same SignInResult shape:
val signInResult = fox.signIn(email = "jane@example.com", password = "s3cret!")

// A valid access token, refreshed automatically when it's about to expire.
// Send this to your backend as `Authorization: Bearer <token>`.
val token = fox.getToken()

// Observe auth state (sign-in, refresh, sign-out):
fox.authState.collect { state ->
    when (state) {
        is app.foxlogin.AuthState.SignedIn -> println("signed in as ${state.user.email}")
        app.foxlogin.AuthState.SignedOut -> println("signed out")
    }
}

fox.signOut()
```

### Sign-in with a username

When the application has username sign-in on (`fox.getAppConfig().signIn.username`), let people
type their email or username and pass it as the identifier:

```kotlin
val r = fox.signInWithIdentifier(identifier = "jane", password = "s3cret!") // or "jane@example.com"
```

It sends `{identifier, password}`. Before signing in the SDK finds the user's region: by
`username` when the identifier has no `@` and username sign-in is on, else by `email`. A wrong
or unknown username fails like a wrong password (`401 invalid_credentials`). `signIn(email, password)`
keeps sending `{email, password}`. To find a user's region yourself:
`fox.locate(username = "jane")` (or `email =` / `phone =`) returns `LocateResult(region, host)`.

`signIn`, `signInWithIdentifier`, `verifySignUp`, `signInWithCode`, `confirmPasswordReset`, `signInWithSms` and the
Google calls all return `SignInResult`: `SignedIn` when no second factor is configured,
`MfaRequired` when the user has TOTP on (nothing is stored until `verifyMfa` succeeds), or
`MfaSetupRequired` when the application requires 2FA and the user has none yet (nothing is
stored until `enableTotp` succeeds).

Every method on `FoxLoginClient` is a `suspend` function — call it from a coroutine (a
`viewModelScope` on Android, or any `CoroutineScope` on the JVM). `getToken()` refreshes the
access token when it has less than 60 seconds left; if several coroutines call `getToken()`
concurrently, they share exactly one network refresh (refresh tokens rotate, so running two
refreshes in parallel would be detected as reuse and end the session).

### Email, phone or username (flexible identifiers)

An application decides which identifiers people sign up and sign in with
(`fox.getAppConfig().identifiers`: `email`, `phone`, `username` each `off` / `optional` /
`required`, `defaultCallingCode`). A user may have no email: `User.email` is nullable,
and `User.phone`, `phoneVerified`, `username` and `identifiers` (each `Identifier` with `kind`,
`value`, `verified`, `primary`, `source`, `state`) tell the rest.

```kotlin
// Sign up with any identifier the application takes. Email or phone: a code is sent.
val r = fox.signUp(phone = "+905321234567", password = "s3cret!", country = "TR")
r.channel // "phone" (or "email")
fox.verifySignUp(phone = "+905321234567", code = "123456")

// Username only: the account is created at once; r.result is the SignInResult.
val u = fox.signUp(username = "jane", password = "s3cret!", country = "TR")

// Sign in with whatever was typed in one box (email, +phone, national number, username):
fox.signInWithIdentifier(identifier = "0532 123 45 67", password = "s3cret!")
fox.sendIdentifierSignInCode("jane@example.com")               // email code or SMS by kind
fox.signInWithIdentifierCode("jane@example.com", code = "123456")
fox.startPasswordResetWithIdentifier("+905321234567")           // SMS code for a phone
fox.confirmPasswordResetWithIdentifier("+905321234567", code = "123456", password = "new-s3cret!")
fox.locate(identifier = "jane")
```

`identifierKind(typed, defaultCallingCode)` reads the box the way the server does (`@` → email,
`+…` → phone, a national number with the application's calling code → phone, else username),
and `fox.hostForIdentifier(typed)` gives the region host the identifier signs in at. Users can no
longer pick labels at sign-up (the server answers `400 labels_not_allowed`); let your backend set
them with a server SDK's `setLabels` and the secret key.

### Sign-in requirements

A sign-in can succeed while the user still owes something: a required field
(`data_required`), a required identifier or its verification (`verification_required`), or
two-factor setup. Then every sign-in call returns `SignInResult.Requirements`, and nothing is
stored: its `requirementsToken` only works for meeting the requirements.

```kotlin
when (val r = fox.signInWithIdentifier("jane", "s3cret!")) {
    is SignInResult.Requirements -> {
        r.details.fields       // e.g. ["name"]
        r.details.identifiers  // missing kinds, e.g. ["email"]
        r.details.verify       // values waiting for a code
        fox.updateProfile(name = "Jane", requirementsToken = r.requirementsToken)
        fox.startIdentifierChange("add", "email", value = "jane@example.com", requirementsToken = r.requirementsToken)
        // ... confirmIdentifierChange(change.id, code, requirementsToken = r.requirementsToken)
        when (val done = fox.completeRequirements(r.requirementsToken)) {
            is SignInResult.SignedIn -> { /* stored */ }
            else -> { /* still owed: Requirements again, or MfaSetupRequired */ }
        }
    }
    else -> {}
}
```

Any other call with that token, and `TokenVerifier.verify` on your backend, answers
`403 requirements_pending`.

### Manage identifiers

The signed-in user adds, changes and deletes emails, phone numbers and usernames
(`app.foxlogin.frontend.identifiers`, or members of `FoxLoginClient`). Every change needs a strong
factor enrolled (an authenticator app, a passkey or recovery codes; otherwise
`403 strong_factor_required` with `details["factors"]`); SMS and email codes never count as one.
Email or phone add / change: step `factor`, then `new_code` (the code sent to the new value);
delete or username: `factor` only. No code goes to the old value. Exempt (`new_code` only, nothing
for a username): the first email or phone of an account with no verified channel, or a kind the
application requires and the account lacks.

```kotlin
val mine = fox.listIdentifiers() // identifiers, factors (totp, passkey, recoveryCodes), frozen
val change = fox.startIdentifierChange(action = "change", kind = "email", identifierId = "idn_…", value = "new@example.com")
fox.submitIdentifierChangeFactor(change.id, StrongFactor(totp = "222222")) // step factor
fox.confirmIdentifierChange(change.id, code = "333333")                // code sent to the new value
// also: resendIdentifierChangeCode, cancelIdentifierChange, makeIdentifierPrimary,
// identifierChangePasskeyOptions (passkey factor), disputeIdentifierChange(token) from the
// notice link, restoreIdentifierDispute(disputeId, StrongFactor(...))
```

`submitIdentifierChangeOldCode` is deprecated: only changes started before 2026-12-15 carry an
`old_code` step.

`updateProfile` no longer changes identifiers: `409 identifier_change_2fa_required`
(`FoxLoginErrorCodes.IDENTIFIER_CHANGE_2FA_REQUIRED`) with `details["field"]`,
`details["factors"]` (the strong factors the account has; empty means set one up first) and
`details["steps"]` (`factor`, `new_code`). `identifier_change_required` (409) is the Management
API code: an application owner changes identifiers directly, without codes or 2FA.

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the region the account lives in (`accountHost()` names its host). Your code is the same
for every user.

```kotlin
fox.regionForCountry("TR") // "TR"
fox.regionForCountry("DE") // "EU"
```

### Check input before sending

```kotlin
import app.foxlogin.isValidEmail
import app.foxlogin.isValidPhone
import app.foxlogin.isValidUsername
import app.foxlogin.normalizePhone

isValidEmail("ayse@anka.com.tr")    // true
normalizePhone("+90 532 123 45 67") // "+905321234567" (the country code is required)
isValidPhone("0532 123 45 67")      // false
isValidUsername("ece_k")            // true
fox.checkAvailability(field = "username", value = "ece") // Availability(field, value, available = true)
```

`checkAvailability` works for usernames and phone numbers (unique in the application across
all regions). Email addresses are never checked this way, so nobody can find out which
addresses have accounts. `signUp` throws `FoxLoginError` `invalid_email` (or `invalid_field`
with `details["field"] == "phone"`) before sending anything when the input is malformed.

### Passwordless sign-in and password reset

```kotlin
fox.sendSignInCode(email = "jane@example.com") // always CodeSentResult("code_sent")
val result = fox.signInWithCode(email = "jane@example.com", code = "123456")

fox.startPasswordReset(email = "jane@example.com") // always CodeSentResult("code_sent")
val reset = fox.confirmPasswordReset(email = "jane@example.com", code = "654321", password = "new-s3cret!")
// confirmPasswordReset ends every other session
```

When the application resets by link (`getAppConfig().passwordReset?.method == "link"`), pass
the page or app link the email should open; it arrives with a `token` (`prt_…`):

```kotlin
fox.startPasswordReset(email = "jane@example.com", redirectUrl = "myapp://reset")
// In the activity that receives myapp://reset?token=prt_tr_…:
fox.checkPasswordResetLink(token)                          // StatusResult("valid"), or FoxLoginError
fox.confirmPasswordResetLink(token, password = "new-s3cret!") // signs in, ends other sessions
```

The token names its region, so both calls go there.

### Sign in with Google

```kotlin
// Open the start URL in a Custom Tab. The redirect URI (an app link or custom scheme) must be
// listed under Redirect URLs in the dashboard.
val state = UUID.randomUUID().toString() // keep it until the app is opened again
CustomTabsIntent.Builder().build()
    .launchUrl(context, Uri.parse(fox.googleSignInUrl(redirectUri = "myapp://auth", state = state)))

// In the activity that receives myapp://auth:
val r = parseGoogleRedirect(intent.data.toString(), expectedState = state) ?: return
when {
    r.error != null -> showError(r.error)                     // e.g. "access_denied"
    r.countryRequired -> fox.completeGoogleSignUp(ticket = r.ticket!!, country = "TR") // ask the user
    r.profileRequired -> {
        // The application requires fields Google doesn't give (r.fields, e.g. ["username"]).
        // Ask for them (and the country when r.country is null); fix errors and send again.
        fox.completeGoogleSignUp(
            ticket = r.ticket!!,
            country = r.country ?: "TR",
            profile = mapOf("username" to "ada"),
        )
    }
    else -> fox.exchangeGoogleCode(r.code!!, region = r.region) // SignedIn, MfaRequired or MfaSetupRequired
}
```

`completeGoogleSignUp` throws `invalid_field` (with `details["field"] == "phone"`) before
sending anything when a `phone` in `profile` is not an international number; field errors from
the server (`missing_field`, `invalid_field`, `field_taken`) can be fixed and sent again with
the same ticket.

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign in with an SMS code

```kotlin
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
fox.sendSmsCode(phone = "+905321234567") // always CodeSentResult("code_sent")
val result = fox.signInWithSms(phone = "+905321234567", code = "123456")
```

The number must be international (`+` and the country code); otherwise `sendSmsCode` throws
`FoxLoginError` `invalid_field` before sending anything. The SDK asks `/v1/client/locate` which
region has the number, so the code is sent and checked there.

### Only some countries (IP check)

```kotlin
// Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
val ip = fox.checkIp() // IpCheck(country = "US", signUpAllowed = false, signInAllowed = true, ipCheck = true)
if (!ip.signUpAllowed) showMessage("Sign-up is not available in your country.")
// The server refuses anyway with FoxLoginError code "ip_country_not_allowed" (403).
```

### Two-factor authentication

```kotlin
// The signed-in user turns 2FA on in their settings:
val setup = fox.setupTotp()                       // show setup.otpauthUrl as a QR code
val enabled = fox.enableTotp(code = "123456")     // first code from the app; show enabled.recoveryCodes once
fox.disableTotp(code = "654321")

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA sets it
// up during sign-in, before getting a session.
val r = fox.signIn(email = "jane@example.com", password = "s3cret!")
if (r is SignInResult.MfaSetupRequired) {
    val qr = fox.setupTotp(mfaToken = r.mfaToken)
    val done = fox.enableTotp(code = "123456", mfaToken = r.mfaToken) // signed in: done.user
}
```

`recoveryCodes` is empty when the application turned recovery codes off. Without a session (and
without an `mfaToken`) the 2FA calls throw `FoxLoginError` `signed_out` (401).

### Sign-up fields

```kotlin
val app = fox.getAppConfig() // sign-in methods, providers and user fields of the application
// app.fieldMode("username") == "required" -> show a required username input
fox.signUp(email, password, country = "TR", profile = mapOf("username" to "ayse", "plan" to "pro"))
```

A missing or invalid field throws `FoxLoginError` with code `missing_field` / `invalid_field`
(400) or `field_taken` (409); `error.details["field"]` names the field. A sign-in method that is
off answers `method_disabled` (403). `User.profile` holds the field values.

### Other providers

```kotlin
// google, microsoft, github or apple (the provider must be on in the dashboard):
val url = fox.oauthSignInUrl(provider = "github", redirectUri = "myapp://auth", state = state)

// In the activity that receives myapp://auth — every provider and magic links (below) alike:
when (val r = fox.handleRedirect(intent.data.toString(), expectedState = state)) {
    null -> Unit                                       // not a Fox Login return
    is RedirectResult.Completed -> show(r.result)      // SignedIn, MfaRequired or MfaSetupRequired
    is RedirectResult.CountryRequired -> fox.completeGoogleSignUp(ticket = r.ticket, country = "TR")
    is RedirectResult.ProfileRequired -> fox.completeGoogleSignUp(r.ticket, r.country ?: "TR", mapOf("username" to "ada"))
    is RedirectResult.EmailCodeRequired -> askForEmailCode(r.ticket, r.region) // see below
    is RedirectResult.SocialLinkReady -> fox.finishSocialLink(r.ticket)        // see "Linked social accounts"
}
```

`handleRedirect` throws `FoxLoginError` with the `fox_error` code ("The sign-in did not finish
(access_denied).", not retryable for `access_denied` and `email_not_verified`) and
`invalid_state` for a different `state`. `parseGoogleRedirect` still only reads the URL
(`GoogleRedirect.magicToken` for a magic link, then `signInWithMagicLink(token, region)`).

When the provider gives an email it has not verified (and no account is linked to that provider
account yet), the return is `RedirectResult.EmailCodeRequired` (native sign-in:
`NativeSignInResult.EmailCodeRequired`). A 6-digit code goes to that address first; the ticket
lives 15 minutes:

```kotlin
val sent = fox.startSocialEmailCode(ticket = r.ticket, region = r.region) // email = "e•••@anka.io"
when (val done = fox.finishSocialEmailCode(ticket = r.ticket, code = "123456", country = "TR", region = r.region)) {
    is NativeSignInResult.Completed -> show(done.result)          // signed in (an existing account is linked) or 2FA
    is NativeSignInResult.CountryRequired -> fox.completeGoogleSignUp(done.ticket, country = "TR")
    is NativeSignInResult.LinkRequired -> Unit                    // the account lives in done.region
    is NativeSignInResult.EmailCodeRequired -> Unit               // not answered here
}
```

A wrong or expired code (or ticket) throws `invalid_code`; at most 3 codes per ticket
(`rate_limited`). `getAppConfig().providers.apple.nativeOnly` is `true` when Apple works only
through native sign-in: hide the browser Apple button then (`apple_native_only` otherwise).

### Magic links

The email carries a link to your redirect URI (with `fox_magic` and `fox_region`) and a six-digit
code. Both work once, for 15 minutes, and only for the client that asked (PKCE, S256).

**App or desktop: one client with a persistent storage.** `sendMagicLink` makes the PKCE verifier
and keeps it in the client's `SessionStorage` for 15 minutes; the sign-in calls use it and remove
it after a successful sign-in. With the default `MemorySessionStorage` the verifier is lost when
the app restarts before the link is opened.

```kotlin
val fox = FoxLoginClient(publishableKey = "pk_live_eu_...", storage = myStorage)
fox.sendMagicLink(email = "jane@example.com", redirectUri = "myapp://auth") // always "link_sent"

// When the link opens your app:
val back = fox.handleRedirect(intent.data.toString())                       // RedirectResult.Completed

// The email was opened on another device: the user types its six-digit code here.
val result = fox.signInWithMagicLinkCode(email = "jane@example.com", code = "482913")
```

Asking for another link keeps the verifier, so an earlier link still works.

**Web backend: keep the verifier in the visitor's own session.** One client must not be shared by
several visitors with the stored verifier: they would all use the same one, and a link one visitor
asked for would sign in another. Make a pair per visitor and pass it in; the client then stores no
verifier. The client also holds the signed-in user, so make one per request.

```kotlin
import app.foxlogin.frontend.magiclink.handleMagicLinkRedirect

val pkce = FoxLoginClient.createPkce()
visitorSession["magic_verifier"] = pkce.verifier // server side, this visitor only
fox.sendMagicLink(email, "https://app.example/callback", pkce.challenge)

// On https://app.example/callback, in the same visitor's session:
val back = fox.handleMagicLinkRedirect(currentUrl, visitorSession["magic_verifier"])
// or with the code from the email:
val result = fox.signInWithMagicLinkCode(email, "482913", visitorSession["magic_verifier"])
```

| Code | Meaning |
|---|---|
| `link_other_browser` (400) | The link is good, but this client did not ask for it. Nobody is signed in and the link stays usable: ask the user to open it where they asked for it, or to enter the six-digit code there |
| `magic_link_not_started` (0) | `signInWithMagicLinkCode` without a verifier: no link was asked for here in the last 15 minutes. Nothing was sent; send a new link |
| `invalid_link` (400) | The link was used, has expired or is wrong |
| `invalid_code` | Wrong six-digit code |
| `too_many_wrong_codes` | Wait `retryAfter` seconds; the link itself keeps working |

### Linked social accounts

A signed-in user can link and unlink social accounts. Every call except the list needs a recent
sign-in: `reauthentication_required` (403, `details["factors"]`) means step up first
(`stepUp`, `stepUpWithPasskey`) and call again.

```kotlin
fox.listSocialAccounts()                       // [SocialAccount(provider, email, linkedAt, lastUsedAt)]
val start = fox.startSocialLink(provider = "github", redirectUri = "myapp://auth", state = state)
openCustomTab(start.url)                       // comes back as RedirectResult.SocialLinkReady
fox.finishSocialLink(ticket)                   // the linked SocialAccount
fox.linkSocialNative(provider = "google", idToken = idToken, nonce = nonce.raw) // without a browser
fox.unlinkSocialAccount("github")
```

`social_account_in_use` (409) means that provider account belongs to another user;
`last_sign_in_method` (409) that it is the account's only way to sign in.

### Sign-up in steps

```kotlin
fox.startSignUp(email = "jane@example.com", country = "TR") // StatusResult("verification_sent")
fox.checkSignUpCode(email = "jane@example.com", code = "123456") // optional: StatusResult("code_valid")
val r = fox.completeSignUp(
    email = "jane@example.com",
    code = "123456",
    password = "s3cret!",
    name = "Jane",
    profile = mapOf("username" to "jane"),
)
```

`startSignUp` goes to the region of the country (following one `wrong_region` answer); the
code and the account are checked and created there. `signUp` + `verifySignUp` keep working.

### Invitations

When `getAppConfig().signUp?.mode == "invitation_only"`, people join through an emailed
invitation that opens your page or app link with a `token` (`fit_…`):

```kotlin
val invite = fox.lookupInvitation(token) // application, email, country, inviterName, userFields
val r = fox.acceptInvitation(
    token = token,
    password = if (invite.password.required) "s3cret!" else null,
    profile = mapOf("username" to "jane"),
)
```

### Step-up (confirm it is you)

When your backend answers `step_up_required` (403; `details["factor"]` is `password` or `mfa`),
ask again and retry the request:

```kotlin
fox.stepUp(password = "s3cret!")   // or stepUp(code = "123456") with a TOTP, recovery or SMS code
// StepUpResult(authTime, amr, mfa); getToken() now returns the fresh access token
```

The refresh token stays the same; only the access token and its expiry change.

### More two-factor: factors and SMS

`SignInResult.MfaRequired.factors` (and `MfaSetupRequired.factors`) list what the user has or
may set up: `totp`, `sms`, `passkey`.

```kotlin
val r = fox.signIn(email, password) as SignInResult.MfaRequired
if ("sms" in r.factors) {
    fox.sendMfaSmsCode(r.mfaToken)
    fox.verifyMfa(mfaToken = r.mfaToken, code = "123456", factor = "sms")
}

// SMS as the second factor (signed in, or with the mfaToken of MfaSetupRequired):
fox.setupSmsMfa(phone = "+905321234567")
val enabled = fox.enableSmsMfa(code = "123456") // SmsMfaEnabled(phone, user)
fox.sendSmsMfaCode()                            // later: a code to remove it or for stepUp
fox.removeSmsMfa(code = "654321")
```

### Passkeys

This SDK has no WebAuthn prompt of its own. Hand `PasskeyChallenge.optionsJson` to the platform
(on Android, Credential Manager) and pass the JSON it returns. `optionsJson` is the inner
`publicKey` object Credential Manager expects; `options` / `fullOptionsJson` keep the server's
`{"publicKey": …}` wrapper (for a WebView's `navigator.credentials`), and `rpId` is the passkey
domain.

Allow the app first: in the dashboard (Login settings › Passkeys › In Android and Apple apps) add
the package name and the SHA-256 fingerprints of its signing certificates
(`passkeys.android_apps`), and publish the `https://<rp_id>/.well-known/assetlinks.json` that
`GET /v1/applications/{app_id}/passkeys/app-links` gives. Until then Fox Login refuses the app's
answers with `passkey_origin_mismatch` (Credential Manager signs with
`android:apk-key-hash:<certificate hash>`, not a web origin).

```kotlin
// Add a passkey (signed in):
val c = fox.startPasskeyRegistration()
val created = credentialManager.createCredential(context, CreatePublicKeyCredentialRequest(c.optionsJson))
        as CreatePublicKeyCredentialResponse
fox.finishPasskeyRegistration(c.passkeyToken, created.registrationResponseJson, name = "Pixel")

fox.listPasskeys(); fox.renamePasskey(id, "Phone"); fox.deletePasskey(id)

// Sign in with a passkey (no email typed):
val s = fox.startPasskeySignIn()
val got = credentialManager.getCredential(context, GetCredentialRequest(listOf(GetPublicKeyCredentialOption(s.optionsJson))))
fox.finishPasskeySignIn(s.passkeyToken, (got.credential as PublicKeyCredential).authenticationResponseJson)

// As the second factor, when MfaRequired.factors has "passkey":
val m = fox.startPasskeyMfa(r.mfaToken)
fox.finishPasskeyMfa(r.mfaToken, m.passkeyToken, credentialJson)
```

A credential that is not JSON throws `invalid_field` (`details["field"] == "credential"`)
before sending.

### Hosted pages

Fox Login can host the sign-in, sign-up and reset pages for you (PKCE with S256 and a state):

```kotlin
val pkce = FoxLoginClient.createPkce()       // keep pkce.verifier and state until the return
val state = UUID.randomUUID().toString()
val url = fox.hostedSignInUrl(redirectUri = "myapp://done", state = state, codeChallenge = pkce.challenge,
    page = "sign-in", locale = "tr")         // or "sign-up", "reset-password"

// In the activity that receives myapp://done?code=…&state=…&fox_region=…:
val r = fox.handleHostedRedirect(intent.data.toString(), state, pkce.verifier, redirectUri = "myapp://done")

// Sign out on the hosted page too (null when signed out):
fox.hostedSignOutUrl(redirectUri = "myapp://bye")?.let { open(it) }
```

`handleHostedRedirect` compares the state first (`invalid_state`, 400, nothing sent) and
exchanges the code at the region in `fox_region` (`POST /v1/client/hosted/token`). A refused
code is `invalid_grant` (400).

### Users edit their profile

```kotlin
val me = fox.getProfile() // fresh from the server, with the profile
fox.updateProfile(name = "Ece", profile = mapOf("username" to "ece")) // only "user can edit" fields
```

Both need a signed-in user (otherwise `FoxLoginError` `signed_out`, 401) and update the stored
user and `authState`; with `requirementsToken = …` they work for a restricted session instead
and store nothing. Errors: `field_not_editable`, `missing_field`, `invalid_field` (400),
`field_taken` (409), with `details["field"]`.

## Session storage

By default the session (refresh token, access token and user) and the verifier of a magic link are
kept in memory only — they are lost when the process exits. Pass your own `SessionStorage` to
persist them securely:

```kotlin
interface SessionStorage {
    suspend fun get(key: String): String?
    suspend fun set(key: String, value: String)
    suspend fun remove(key: String)
}
```

### Android: `EncryptedSharedPreferences` adapter

```kotlin
import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import app.foxlogin.SessionStorage

class EncryptedPrefsSessionStorage(context: Context) : SessionStorage {
    private val prefs = EncryptedSharedPreferences.create(
        context,
        "foxlogin_session",
        MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )

    override suspend fun get(key: String): String? = prefs.getString(key, null)

    override suspend fun set(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
    }

    override suspend fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }
}

val fox = FoxLoginClient(
    publishableKey = "pk_live_eu_...",
    storage = EncryptedPrefsSessionStorage(applicationContext),
)
```

(This requires `androidx.security:security-crypto` in your own app; it is not a dependency of
this SDK.)

## Error handling

Every failed call throws `FoxLoginError`:

```kotlin
import app.foxlogin.FoxLoginError

try {
    fox.signIn(email = "jane@example.com", password = "wrong")
} catch (e: FoxLoginError) {
    println("${e.status} ${e.code}: ${e.message}") // e.g. 401 invalid_credentials: ...
    if (e.retryable) {
        // e.retryAfter: seconds to wait, from the Retry-After header (e.g. on 429/503)
    }
}
```

`FoxLoginErrorCodes` names the identifier and magic-link codes: `STRONG_FACTOR_REQUIRED` (403,
`details["factors"]`), `LINK_STALE` (410), `LINK_OTHER_BROWSER` (400), `MAGIC_LINK_NOT_STARTED`
(0, checked before sending), `REQUIREMENTS_PENDING` (403), `IDENTIFIER_TAKEN`,
`IDENTIFIER_CHANGE_REQUIRED`, `LAST_IDENTIFIER`, `REQUIRED_IDENTIFIER` (409),
`IDENTIFIERS_FROZEN` (423), `LABELS_NOT_ALLOWED`, `MISSING_IDENTIFIER` (400), `PLAN_LIMIT`
(402), `CUSTOM_FIELD_NOT_DELETABLE` (422), `INVALID_PHONE`, `INVALID_USERNAME`.

## Region

The entry region is parsed from the publishable key: `pk_live_eu_...` starts at
`https://eu.auth.foxlogin.app`, `pk_live_tr_...` at `https://tr.auth.foxlogin.app`. From there
each call goes to the user's region (see "Where users are stored"); you never pass a region
yourself. The hosts come from the discovery document (see "Hosts and paths"). Override them
for tests or self-hosting with `baseUrl` (the entry host) and `regionHosts`; overrides win over
the document and their hosts are trusted:

```kotlin
val fox = FoxLoginClient(
    publishableKey = "pk_test_eu_...",
    baseUrl = "http://localhost:8081",
    regionHosts = mapOf("EU" to "http://localhost:8081", "TR" to "http://localhost:8082"),
)
```

## Hosts and paths (discovery)

No server address or path is fixed in the SDK. On first use the client reads the deployment's
discovery document, `GET /.well-known/foxlogin-configuration` on the entry host, which lists
every region host and every operation (method, path, which server). Every typed method sends
its operation where the document says, so a region or path Fox Login adds after this release
is used without updating the package.

- The document is kept in memory and in your `SessionStorage` (key
  `foxlogin:discovery:<url>`), used for its `max-age` (300 s), then served while it is
  revalidated in the background with `If-None-Match` (a `304` keeps the copy).
- When it cannot be fetched (network, `5xx`, a body that is not a document) the last good copy
  is used, and without one the built-in hosts and paths of this release. Sign-in never fails
  because of discovery. After a failed fetch it is not asked again for 30 seconds.
- Every host in the document must be `https` under `foxlogin.app`; otherwise the whole
  document is refused and the previous copy kept, so a tampered document cannot send tokens
  elsewhere. Widen this only explicitly: `allowedHosts = listOf("auth.example.com")` (and names
  under it), `listOf("http://localhost")` for a local server (`http` is accepted only for
  `localhost` and `127.0.0.1`), or the hosts you pass as `baseUrl`, `discoveryUrl` or
  `regionHosts`.
- A region the document gives a status other than `active` gets no new sign-ups; sessions of
  that region keep working there.
- `FOXLOGIN_BASE_URL` (environment variable, JVM backends and scripts; Android apps normally
  leave it unset) names the deployment root where the document is served, e.g.
  `https://api-staging.foxlogin.app`. When you pass neither `baseUrl` nor `discoveryUrl`, the
  client reads the document there (region hosts then come from the document) and trusts its
  host. The value is trimmed, trailing `/` removed, and an empty value means unset. Precedence:
  `baseUrl` / `discoveryUrl` > `FOXLOGIN_BASE_URL` > built-in hosts.

```kotlin
val fox = FoxLoginClient(
    publishableKey = "pk_live_eu_...",
    discoveryUrl = "https://eu.auth.foxlogin.app", // optional: where to read the document
    allowedHosts = listOf("http://localhost"),      // optional: hosts trusted besides foxlogin.app
)

// Any end-user operation of the document, also one newer than this package:
val sessions = fox.request("client.sessions.list")
fox.request("client.sessions.revoke", params = mapOf("session_id" to "ses_…"))
fox.request("client.password.change", body = mapOf("current_password" to "old", "new_password" to "new"))

// The URL of a page the browser opens (hosted pages, provider sign-in):
val url = fox.operationUrl("hosted.sign_in", query = mapOf("publishable_key" to "pk_live_eu_..."))

fox.discoveryDocument() // the copy in use, or null while the built-ins are used
fox.refreshDiscovery()  // fetch now
```

`request` uses the same headers, token and errors as the typed methods: signed in, the account's
region with the access token; signed out, the entry host with the publishable key. It returns
the decoded JSON (`null` for an empty answer) and throws `FoxLoginError` with code
`unknown_operation` (a name nobody knows), `invalid_request` (a missing path parameter) or
`operation_not_callable` (a hosted page, a Management API or a provider callback operation).

## Server-side token verification

On your backend (Ktor, Spring, ...), check the access token the app sends before trusting it:

```kotlin
val verifier = TokenVerifier() // one per process: it caches the key set

suspend fun currentUser(authorization: String?): SessionClaims {
    val token = authorization?.removePrefix("Bearer ") ?: throw FoxLoginError(401, "invalid_token", "No token.")
    val claims = verifier.verify(token, VerifyOptions(applicationId = "app_123"))
    // claims.sub is the user id; claims.rgn, claims.labels, claims.amr, claims.mfa, ...
    return claims
}

// Before a sensitive action: a sign-in within 5 minutes, with a second factor.
TokenVerifier.requireFreshAuth(claims, maxAgeSeconds = 300, mfa = true) // throws step_up_required (403)
```

- Keys come from `https://api.foxlogin.app/.well-known/jwks.json` (option `jwksUrls`), cached for
  an hour; a token naming an unknown `kid` fetches the set again, at most every 30 seconds.
  `VerifyOptions(keys = mapOf(kid to VerificationKey.ed25519(raw)))` uses fixed keys instead.
- `VerifyOptions(discoveryUrl = …)`, else the `FOXLOGIN_BASE_URL` environment variable, names
  a deployment root (e.g. staging): its discovery document's `issuer` and key sets replace the
  built-in `issuer` and `jwksUrls` unless you set those yourself. Pinned `keys` read no document.
- Algorithms: **EdDSA** (Ed25519) and **ML-DSA-44** (FIPS 204, RFC 9964: JWK `kty: "AKP"`,
  `alg: "ML-DSA-44"`, key in `pub`; pure ML-DSA with an empty context over
  `base64url(header).base64url(payload)`). The key named by the token's `kid` decides the
  algorithm: a token whose `alg` differs from its key's is refused, and so is every other `alg`
  (`none`, `HS256`, `RS256`, ...). `VerifyOptions(algorithm = "ML-DSA-44")` also refuses tokens
  of the other algorithm for an application that signs with ML-DSA-44 only.
- Both signatures are checked with BouncyCastle (`org.bouncycastle:bcprov-jdk18on`, the same
  library and version as the Java SDK); it works on every Android version, also those without a
  platform Ed25519. No signature check is ever skipped.
- Then `iss` (`https://api.foxlogin.app`), `exp` and `nbf` (60 s leeway), `sub` and, when given,
  `applicationId` (`wrong_application`). Failures throw `FoxLoginError` with status 401 and code
  `invalid_token`; a key set that cannot be fetched gives `jwks_fetch_failed`.
- A token with a non-empty `req` claim (a sign-in that still owes requirements) is refused with
  status 403 `requirements_pending` (`details["requirements"]`); it is never a signed-in user.
- `claims.email` / `emailVerified` are `null` for a user without an email; with the
  application's identifier claims on, `phoneNumber`, `phoneNumberVerified` and
  `preferredUsername` are set.
- Verification needs no secret: it uses only public keys. Secret keys (`sk_live_…`) and
  organization API keys (`fk_live_…`) are server-only; never ship them in an Android app.

### Ktor server: `foxlogin-ktor`

A separate artifact. `foxlogin-kotlin` itself has no Ktor dependency, so Android apps and other
JVM code that do not run a Ktor server never compile or ship any of it. Built locally with
`mvn -f pom-modules.xml install`, the coordinates are `app.foxlogin:foxlogin-ktor:1.12.1`;
the application brings Ktor 3 (`io.ktor:ktor-server-auth`).

```kotlin
import app.foxlogin.ktor.FOXLOGIN_AUTH
import app.foxlogin.ktor.foxLogin
import app.foxlogin.ktor.foxUser
import app.foxlogin.ktor.requireFoxLabel
import app.foxlogin.ktor.requireFreshFoxAuth

install(Authentication) {
    foxLogin { applicationId = "app_…" }
}
routing {
    authenticate(FOXLOGIN_AUTH) {
        get("/api/me") { call.respond(mapOf("id" to call.foxUser!!.sub)) }
        requireFoxLabel("role", "admin", "owner") {
            delete("/api/stores/{id}") { /* … */ }
        }
        requireFreshFoxAuth(maxAgeSeconds = 300, mfa = true) {
            post("/api/payouts") { /* … */ }
        }
    }
    authenticate(FOXLOGIN_AUTH, optional = true) {
        get("/") { call.respondText(if (call.foxUser != null) "hi" else "sign in") }
    }
}
```

- The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie
  (`cookieName = null` reads the header only). Without a valid token the answer is `401` and
  `{"error": {"code": "signed_out" | "invalid_token" | "wrong_application", "message": …}}`
  (`403 requirements_pending` for a restricted token); `requireFoxLabel` answers `403 forbidden`
  and `requireFreshFoxAuth` `403 step_up_required`, the same answers as the other Fox Login SDKs.
- `applicationId` is required (installing fails without it), unless `multiApp = true` for a
  backend that serves several of your own applications and checks `SessionClaims.app` itself.
  `verifyOptions = VerifyOptions(…)` sets the rest (discovery URL, pinned keys, algorithm).
- `call.foxUser` is the verified `SessionClaims` (the principal); `call.foxLoginError` says why a
  call has none. `requireFox { check = { it.labels[…] … } }` takes your own rule.

Jetpack Compose helpers are not part of this SDK: the frontend client is plain Kotlin
(coroutines), so Compose apps call it from a `ViewModel` directly. Compose helpers would have to be
a separate Android (Gradle) module so that JVM and server users never build them; there is none yet.

## SDK contract

This SDK implements the client parts of [Fox Login's cross-SDK contract](SDK-SPEC.md) at
version 0.11 (discovery document, sign-in with an identifier, `locate` by username,
`sign_in.username`), and `verifyToken` of the server part (EdDSA and ML-DSA-44). The management
API, including the server-only `tokens.verify` fallback, lives in the server SDKs; local
`TokenVerifier` stays the way to verify tokens.

An AI agent can open a Fox Login account on its own: it starts with the MCP server at
`https://api.foxlogin.app/mcp` (tool `create_account`, no key needed). This SDK adds nothing for
that.

## License

MIT
