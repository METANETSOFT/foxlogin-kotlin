package app.foxlogin

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import java.net.URI
import java.net.URLDecoder

private val REGION_PATTERN = Regex("^pk_(?:live|test)_([a-z]{2})_")

/** Reads the region (`eu`, `tr`, ...) out of a publishable key such as `pk_live_eu_abc123`. */
public fun regionFromPublishableKey(key: String): String {
    val match =
        REGION_PATTERN.find(key)
            ?: throw FoxLoginError(
                status = 0,
                code = "invalid_publishable_key",
                message = "The publishable key must look like pk_live_<region>_…",
            )
    return match.groupValues[1]
}

/**
 * Reads the URL Google sign-in returned to (e.g. `myapp://auth?fox_code=…&state=…`). Returns
 * `null` when [url] is not a Fox Login return (no `fox_code`, `fox_status` or `fox_error`).
 *
 * When you passed a `state` to [FoxLoginClient.googleSignInUrl], pass the same value as
 * [expectedState]: a different `state` throws [FoxLoginError] with code `invalid_state`.
 */
public fun parseGoogleRedirect(url: String, expectedState: String? = null): GoogleRedirect? {
    val query = runCatching { URI(url).rawQuery }.getOrNull() ?: return null
    val q =
        query.split('&').filter { it.isNotEmpty() }.associate { pair ->
            val i = pair.indexOf('=')
            val k = if (i < 0) pair else pair.substring(0, i)
            val v = if (i < 0) "" else pair.substring(i + 1)
            URLDecoder.decode(k, "UTF-8") to URLDecoder.decode(v, "UTF-8")
        }
    if ("fox_code" !in q && "fox_status" !in q && "fox_error" !in q) return null
    if (expectedState != null && q["state"] != expectedState) {
        throw FoxLoginError(
            status = 400,
            code = "invalid_state",
            message = "The sign-in did not start in this app. Start again.",
        )
    }
    q["fox_error"]?.let { return GoogleRedirect(error = it, state = q["state"]) }
    if (q["fox_status"] == "country_required") return GoogleRedirect(ticket = q["fox_ticket"] ?: "", state = q["state"])
    return GoogleRedirect(code = q["fox_code"], state = q["state"])
}

private fun toJsonElement(value: Any?): JsonElement =
    when (value) {
        null -> JsonNull
        is JsonElement -> value
        is String -> JsonPrimitive(value)
        is Number -> JsonPrimitive(value)
        is Boolean -> JsonPrimitive(value)
        is Map<*, *> -> JsonObject(value.entries.associate { (k, v) -> k.toString() to toJsonElement(v) })
        is Iterable<*> -> JsonArray(value.map { toJsonElement(it) })
        else -> JsonPrimitive(value.toString())
    }

@Serializable
private data class StoredSession(
    val user: User,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("access_token") val accessToken: String,
    @SerialName("expires_at") val expiresAtEpochMillis: Long,
)

/**
 * End-user client: sign-up, sign-in, sessions. One instance per application.
 *
 * ```kotlin
 * val fox = FoxLoginClient(publishableKey = "pk_live_eu_...")
 * fox.signUp(email = "a@b.com", password = "secret", country = "TR")
 * fox.verifySignUp(email = "a@b.com", code = "123456")
 * val token = fox.getToken() // send to your backend as a Bearer token
 * ```
 *
 * Every instance method is a `suspend` function; call them from a coroutine (a `ViewModel`
 * scope on Android, or any `CoroutineScope` on the JVM). Observe [authState] to react to
 * sign-in, refresh and sign-out.
 */
public class FoxLoginClient(
    publishableKey: String,
    baseUrl: String? = null,
    private val storage: SessionStorage = MemorySessionStorage(),
    httpClient: OkHttpClient = OkHttpClient(),
) {
    private val key: String = publishableKey

    /** The region host this client talks to, e.g. `https://eu.auth.foxlogin.app`. */
    public val baseUrl: String =
        (baseUrl ?: "https://${regionFromPublishableKey(publishableKey)}.auth.foxlogin.app").trimEnd('/')

    private val http = HttpSupport(httpClient)
    private val storageKey: String = "foxlogin:${publishableKey.take(24)}"

    private val loadLock = Mutex()

    @Volatile private var loaded = false

    @Volatile private var session: StoredSession? = null

    private val refreshLock = Mutex()
    private val refreshScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var refreshJob: Deferred<String?>? = null

    private val _authState = MutableStateFlow<AuthState>(AuthState.SignedOut)

    /** Current authentication state. Updated on sign-in, sign-up verification, refresh and sign-out. */
    public val authState: StateFlow<AuthState> = _authState.asStateFlow()

    private suspend fun ensureLoaded() {
        if (loaded) return
        loadLock.withLock {
            if (loaded) return
            val raw = storage.get(storageKey)
            session =
                if (raw != null) {
                    runCatching { json.decodeFromString<StoredSession>(raw) }.getOrElse {
                        storage.remove(storageKey)
                        null
                    }
                } else {
                    null
                }
            _authState.value = session?.let { AuthState.SignedIn(it.user) } ?: AuthState.SignedOut
            loaded = true
        }
    }

    private suspend fun save(user: User, tokens: TokenPair) {
        val stored =
            StoredSession(
                user = user,
                refreshToken = tokens.refreshToken,
                accessToken = tokens.accessToken,
                expiresAtEpochMillis = System.currentTimeMillis() + tokens.expiresIn * 1000,
            )
        session = stored
        storage.set(storageKey, json.encodeToString(stored))
        _authState.value = AuthState.SignedIn(user)
    }

    private suspend fun clear() {
        val had = session != null
        session = null
        storage.remove(storageKey)
        if (had) _authState.value = AuthState.SignedOut
    }

    /** The signed-in user, or `null` when signed out. Suspends until the stored session is loaded. */
    public suspend fun currentUser(): User? {
        ensureLoaded()
        return session?.user
    }

    /**
     * The application's public configuration: name, region, which sign-in methods are on, the
     * providers and the user fields the sign-up form should show (off / optional / required).
     */
    public suspend fun getAppConfig(): AppConfig =
        http.get("$baseUrl/v1/client/app", mapOf("X-Fox-Publishable-Key" to key)) {
            json.decodeFromString<AppConfig>(it)
        }

    /**
     * Always resolves to `verification_sent`, also when [email] already has an account. [country]
     * must be an ISO 3166-1 alpha-2 code. [profile] holds the values of the application's user
     * fields (see [getAppConfig]); values may be strings, numbers, booleans, lists or maps.
     */
    public suspend fun signUp(
        email: String,
        password: String,
        country: String,
        name: String? = null,
        profile: Map<String, Any?>? = null,
    ): SignUpResult {
        val body =
            buildJsonObject {
                put("email", email)
                put("password", password)
                put("country", country)
                if (name != null) put("name", name)
                if (profile != null) put("profile", toJsonElement(profile))
            }
        return post("/v1/client/sign_up", body.toString()) { json.decodeFromString<SignUpResult>(it) }
    }

    /** Completes sign-up with the code sent to [email] and stores the resulting session. */
    public suspend fun verifySignUp(email: String, code: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("code", code) }.toString()
        return completeSignIn("/v1/client/sign_up/verify", body)
    }

    /** Signs in with email and password and stores the resulting session. */
    public suspend fun signIn(email: String, password: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("password", password) }.toString()
        return completeSignIn("/v1/client/sign_in", body)
    }

    /** Emails a sign-in code. Always resolves to `code_sent`. */
    public suspend fun sendSignInCode(email: String): CodeSentResult {
        val body = buildJsonObject { put("email", email) }.toString()
        return post("/v1/client/sign_in/email_code", body) { json.decodeFromString<CodeSentResult>(it) }
    }

    /** Signs in with the emailed code (passwordless) and stores the resulting session. */
    public suspend fun signInWithCode(email: String, code: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("code", code) }.toString()
        return completeSignIn("/v1/client/sign_in/email_code/verify", body)
    }

    /** Emails a password reset code. Always resolves to `code_sent`. */
    public suspend fun startPasswordReset(email: String): CodeSentResult {
        val body = buildJsonObject { put("email", email) }.toString()
        return post("/v1/client/password_reset", body) { json.decodeFromString<CodeSentResult>(it) }
    }

    /** Sets the new password with the emailed code, ends all other sessions and signs in. */
    public suspend fun confirmPasswordReset(email: String, code: String, password: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("code", code); put("password", password) }.toString()
        return completeSignIn("/v1/client/password_reset/confirm", body)
    }

    /**
     * The URL that starts Google sign-in; open it in a browser (a Custom Tab on Android).
     * [redirectUri] must be one of the application's redirect URLs. Fox Login picks the Google
     * app itself (its own, or the application's own when set up in the dashboard), so the URL is
     * the same in both modes. Read the return with [parseGoogleRedirect].
     */
    public fun googleSignInUrl(redirectUri: String, state: String? = null, country: String? = null): String {
        val url =
            "$baseUrl/v1/oauth/google/start".toHttpUrl().newBuilder()
                .addQueryParameter("publishable_key", key)
                .addQueryParameter("redirect_uri", redirectUri)
        if (!state.isNullOrEmpty()) url.addQueryParameter("state", state)
        if (!country.isNullOrEmpty()) url.addQueryParameter("country", country)
        return url.build().toString()
    }

    /** Exchanges the `fox_code` from the Google sign-in return for a session, like [signIn]. */
    public suspend fun exchangeGoogleCode(code: String): SignInResult {
        val body = buildJsonObject { put("code", code) }.toString()
        return completeSignIn("/v1/client/oauth/token", body)
    }

    /** New Google user ([GoogleRedirect.countryRequired]): creates the account in [country] and signs in. */
    public suspend fun completeGoogleSignUp(ticket: String, country: String): SignInResult {
        val body = buildJsonObject { put("ticket", ticket); put("country", country) }.toString()
        return completeSignIn("/v1/client/oauth/complete", body)
    }

    /** Second step when a sign-in returned [SignInResult.MfaRequired]: a TOTP or recovery code. */
    public suspend fun verifyMfa(mfaToken: String, code: String): User {
        val body = buildJsonObject { put("mfa_token", mfaToken); put("code", code) }.toString()
        val result = post("/v1/client/sign_in/mfa", body) { json.decodeFromString<Session>(it) }
        save(result.user, result.toTokenPair())
        return result.user
    }

    /**
     * Posts a sign-in-shaped request and interprets the response: either a [Session] (stored,
     * [SignInResult.SignedIn] returned) or `{"status":"mfa_required","mfa_token"}` (nothing
     * stored, [SignInResult.MfaRequired] returned).
     */
    private suspend fun completeSignIn(path: String, body: String): SignInResult {
        val r = post(path, body) { json.decodeFromString<SignInResponse>(it) }
        if (r.status == "mfa_required") {
            return SignInResult.MfaRequired(requireNotNull(r.mfaToken))
        }
        val user = requireNotNull(r.user)
        val tokens =
            TokenPair(
                sessionId = requireNotNull(r.sessionId),
                accessToken = requireNotNull(r.accessToken),
                refreshToken = requireNotNull(r.refreshToken),
                tokenType = r.tokenType ?: "Bearer",
                expiresIn = requireNotNull(r.expiresIn),
            )
        save(user, tokens)
        return SignInResult.SignedIn(user)
    }

    /**
     * A valid access token, refreshing first when it expires within 60 seconds; `null` when
     * signed out. Concurrent callers share one in-flight refresh (refresh tokens rotate, so a
     * second parallel refresh would be detected as reuse and end the session).
     */
    public suspend fun getToken(): String? {
        ensureLoaded()
        val current = session ?: return null
        val msLeft = current.expiresAtEpochMillis - System.currentTimeMillis()
        if (msLeft > 60_000L) return current.accessToken
        return refresh()
    }

    /**
     * Forces a refresh, returning the new access token (or `null` when signed out, or when the
     * refresh token was no longer valid). Only one refresh runs at a time; concurrent callers
     * await the same in-flight call.
     */
    public suspend fun refresh(): String? {
        val job =
            refreshLock.withLock {
                refreshJob ?: refreshScope.async { doRefresh() }.also { refreshJob = it }
            }
        return try {
            job.await()
        } finally {
            refreshLock.withLock { if (refreshJob === job) refreshJob = null }
        }
    }

    private suspend fun doRefresh(): String? {
        ensureLoaded()
        val current = session ?: return null
        val body = buildJsonObject { put("refresh_token", current.refreshToken) }.toString()
        return try {
            val tokens = post("/v1/client/token", body) { json.decodeFromString<TokenPair>(it) }
            save(current.user, tokens)
            tokens.accessToken
        } catch (e: FoxLoginError) {
            if (e.status == 401) {
                clear()
                null
            } else {
                throw e
            }
        }
    }

    /** Ends the session on the server (best-effort) and always clears it locally. */
    public suspend fun signOut() {
        ensureLoaded()
        val current = session
        clear()
        if (current != null) {
            runCatching {
                val body = buildJsonObject { put("refresh_token", current.refreshToken) }.toString()
                post<Unit>("/v1/client/sign_out", body) { }
            }
        }
    }

    /** Releases background resources held for in-flight refresh coordination. */
    public fun close() {
        refreshScope.cancel()
    }

    private suspend fun <T> post(path: String, body: String, decode: (String) -> T): T =
        http.post(
            url = "$baseUrl$path",
            headers = mapOf("X-Fox-Publishable-Key" to key),
            body = body,
            decode = decode,
        )
}
