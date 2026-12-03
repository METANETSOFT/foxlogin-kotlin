# Fox Login Kotlin SDK

Official **Kotlin client SDK** for [Fox Login](https://foxlogin.app) — end-user sign-up, sign-in
and session management for Android and JVM apps. This package is the client part only; for
server-side token verification and the management API use one of the Fox Login server SDKs
(e.g. Java, Python, Go, ...).

## Install

### Maven

```xml
<dependency>
  <groupId>app.foxlogin</groupId>
  <artifactId>foxlogin-kotlin</artifactId>
  <version>0.6.0</version>
</dependency>
```

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    implementation("app.foxlogin:foxlogin-kotlin:0.6.0")
}
```

Requires Kotlin 2.x and JVM 17+ (works on Android with minSdk 24+ via desugaring, or any JVM
server/desktop app). Built on OkHttp and `kotlinx.serialization`; add `kotlinx-coroutines-core`
if your project does not already depend on it.

This SDK takes only the publishable key (`pk_live_…`), which is safe to ship in an app. Secret
keys (`sk_live_…`) and organization API keys (`fk_live_…`) belong on your server, where a server
SDK calls the Management API with them. Never put them in an app.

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

`signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` all return `SignInResult`:
`SignedIn` when no second factor is configured, or `MfaRequired` when the user has TOTP on —
nothing is stored until `verifyMfa` succeeds.

Every method on `FoxLoginClient` is a `suspend` function — call it from a coroutine (a
`viewModelScope` on Android, or any `CoroutineScope` on the JVM). `getToken()` refreshes the
access token when it has less than 60 seconds left; if several coroutines call `getToken()`
concurrently, they share exactly one network refresh (refresh tokens rotate, so running two
refreshes in parallel would be detected as reuse and end the session).

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
session calls (refresh, sign-out, 2FA, profile) to the user's region. Your code is the same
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
    else -> fox.exchangeGoogleCode(r.code!!, region = r.region) // SignedIn or MfaRequired
}
```

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign-up fields

```kotlin
val app = fox.getAppConfig() // sign-in methods, providers and user fields of the application
// app.fieldMode("username") == "required" -> show a required username input
fox.signUp(email, password, country = "TR", profile = mapOf("username" to "ayse", "plan" to "pro"))
```

A missing or invalid field throws `FoxLoginError` with code `missing_field` / `invalid_field`
(400) or `field_taken` (409); `error.details["field"]` names the field. A sign-in method that is
off answers `method_disabled` (403). `User.profile` holds the field values.

### Users edit their profile

```kotlin
val me = fox.getProfile() // fresh from the server, with the profile
fox.updateProfile(name = "Ece", profile = mapOf("username" to "ece")) // only "user can edit" fields
```

Both need a signed-in user (otherwise `FoxLoginError` `signed_out`, 401) and update the stored
user and `authState`. Errors: `field_not_editable`, `missing_field`, `invalid_field` (400),
`field_taken` (409), with `details["field"]`.

## Session storage

By default the session (refresh token, access token and user) is kept in memory only — it is
lost when the process exits. Pass your own `SessionStorage` to persist it securely:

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

## Region

The entry region is parsed from the publishable key: `pk_live_eu_...` starts at
`https://eu.auth.foxlogin.app`, `pk_live_tr_...` at `https://tr.auth.foxlogin.app`. From there
each call goes to the user's region (see "Where users are stored"); you never pass a region
yourself. Override the hosts for tests or self-hosting with `baseUrl` (the entry host) and
`regionHosts`:

```kotlin
val fox = FoxLoginClient(
    publishableKey = "pk_test_eu_...",
    baseUrl = "http://localhost:8081",
    regionHosts = mapOf("EU" to "http://localhost:8081", "TR" to "http://localhost:8082"),
)
```

## SDK contract

This SDK implements the client parts of [Fox Login's cross-SDK contract](SDK-SPEC.md) at
version 0.3 (two-factor sign-in).

## License

MIT
