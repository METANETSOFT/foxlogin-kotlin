# Changelog

All notable changes to the Fox Login Kotlin SDK are documented here.

## 0.6.0 — 2026-12-04

This SDK skipped 0.5.0; its additions (`getProfile`, `updateProfile`) ship here.

- Multi-region: users are stored in their country's region. `signUp` sends to the region of
  `country` (and retries once at the right region on `wrong_region`); `signIn`, email codes and
  password reset ask `/v1/client/locate` first; refresh, sign-out, 2FA and profile calls go to
  the session's region; `exchangeGoogleCode(code, region)` exchanges at `fox_region`
  (`GoogleRedirect.region`). New `regionForCountry(country)`, the `regionHosts` constructor
  option and `AppConfig.regions`. `getAppConfig()` is cached.
- `isValidEmail`, `isValidPhone`, `normalizePhone`, `isValidUsername` (international phone
  numbers with the country code) and `checkAvailability(field, value)` for usernames and phone
  numbers. `signUp` rejects a malformed email (`invalid_email`) or phone (`invalid_field`)
  before sending.
- `getProfile()` and `updateProfile(name, profile)`: the signed-in user reads and changes their
  own details (only fields the application marks "user can edit"); `signed_out` (401) without
  a session.

## 0.4.0 — 2026-12-03

- Google sign-in: `googleSignInUrl(redirectUri, state, country)`,
  `parseGoogleRedirect(url, expectedState)` (reads `fox_code`, `fox_status=country_required` +
  `fox_ticket` or `fox_error`, and checks the state), `exchangeGoogleCode(code)` (returns a
  `SignInResult` like `signIn`) and `completeGoogleSignUp(ticket, country)`. Works the same with
  Fox Login's Google app and with an application's own Google app.
- `getAppConfig()` returns an `AppConfig` with the application's sign-in methods, providers and
  user fields (`fieldMode(key)`); `signUp` takes `profile` with the values of those fields and
  `User.profile` holds them.
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `FoxLoginError`; `details["field"]` names the field.

## 0.3.0

- **Breaking:** `signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` now return
  a `SignInResult` sealed class instead of `User` directly: either `SignInResult.SignedIn` (with
  the user, stored as before) or `SignInResult.MfaRequired` (with an `mfaToken`; nothing is
  stored) when the user has two-factor authentication on.
- `verifyMfa(mfaToken, code)` completes a sign-in for users with two-factor authentication,
  posting `{"mfa_token", "code"}` to `/v1/client/sign_in/mfa` and storing the session.
- `sendSignInCode(email)` / `signInWithCode(email, code)`: passwordless sign-in via an emailed
  code.
- `startPasswordReset(email)` / `confirmPasswordReset(email, code, password)`: password reset via
  an emailed code; confirming ends all other sessions and signs in.

## 0.1.0

Initial release.

- `FoxLoginClient`: publishable-key end-user client for Android and JVM apps — `signUp`,
  `verifySignUp`, `signIn`, `getToken`, `refresh`, `signOut`, and an `authState: StateFlow<AuthState>`
  observable for sign-in/refresh/sign-out.
- Region is parsed from the publishable key (`pk_live_<region>_…`) and used to build the
  `https://<region>.auth.foxlogin.app` host; overridable with `baseUrl`.
- `getToken()` refreshes automatically when the access token has less than 60 seconds left.
  Concurrent callers share exactly one in-flight refresh via a coroutine `Mutex` and a shared
  `Deferred`; a `401` on refresh clears the session.
- Pluggable `SessionStorage` (`get`/`set`/`remove`, all `suspend`) with `MemorySessionStorage` as
  the safe default; the README shows an Android `EncryptedSharedPreferences` adapter snippet.
- `FoxLoginError`: `status`, `code`, `message`, `retryable`, `retryAfter`, `region`, `details`,
  matching the Fox Login error envelope across every official SDK.
- Built on OkHttp and `kotlinx.serialization`; targets Kotlin 2.x / JVM 17 (Android and
  server-side JVM apps). Client part only — no server token verification or management API in
  this package.
