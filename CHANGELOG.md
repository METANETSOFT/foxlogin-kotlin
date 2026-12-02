# Changelog

All notable changes to the Fox Login Kotlin SDK are documented here.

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
