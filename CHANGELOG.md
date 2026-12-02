# Changelog

All notable changes to the Fox Login Kotlin SDK are documented here.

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
