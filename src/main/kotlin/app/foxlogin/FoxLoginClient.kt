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
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.OkHttpClient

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
     * Always resolves to `verification_sent`, also when [email] already has an account. [country]
     * must be an ISO 3166-1 alpha-2 code.
     */
    public suspend fun signUp(
        email: String,
        password: String,
        country: String,
        name: String? = null,
    ): SignUpResult {
        val body =
            buildJsonObject {
                put("email", email)
                put("password", password)
                put("country", country)
                if (name != null) put("name", name)
            }
        return post("/v1/client/sign_up", body.toString()) { json.decodeFromString<SignUpResult>(it) }
    }

    /** Completes sign-up with the code sent to [email] and stores the resulting session. */
    public suspend fun verifySignUp(email: String, code: String): User {
        val body = buildJsonObject { put("email", email); put("code", code) }.toString()
        val result = post("/v1/client/sign_up/verify", body) { json.decodeFromString<Session>(it) }
        save(result.user, result.toTokenPair())
        return result.user
    }

    /** Signs in with email and password and stores the resulting session. */
    public suspend fun signIn(email: String, password: String): User {
        val body = buildJsonObject { put("email", email); put("password", password) }.toString()
        val result = post("/v1/client/sign_in", body) { json.decodeFromString<Session>(it) }
        save(result.user, result.toTokenPair())
        return result.user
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
