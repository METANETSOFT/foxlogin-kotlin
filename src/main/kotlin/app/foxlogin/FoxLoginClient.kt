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
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.cancellation.CancellationException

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
 * A new user may need the country first ([GoogleRedirect.countryRequired]) or the application's
 * required fields ([GoogleRedirect.profileRequired], with `fields` and maybe `country`); then
 * call [FoxLoginClient.completeGoogleSignUp].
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
    if (q["fox_status"] == "country_required") {
        return GoogleRedirect(ticket = q["fox_ticket"] ?: "", state = q["state"], status = "country_required")
    }
    if (q["fox_status"] == "profile_required") {
        return GoogleRedirect(
            ticket = q["fox_ticket"] ?: "",
            state = q["state"],
            status = "profile_required",
            fields = (q["fox_fields"] ?: "").split(',').filter { it.isNotEmpty() },
            country = q["fox_country"]?.takeIf { it.isNotEmpty() },
        )
    }
    return GoogleRedirect(code = q["fox_code"], state = q["state"], region = q["fox_region"]?.takeIf { it.isNotEmpty() })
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
    /** Host of the user's region: refresh, sign-out and profile calls go there. */
    val host: String? = null,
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
 *
 * Users are stored in their country's region. The client sends every call to the right region
 * host by itself: sign-up to the country's region, sign-in and codes to the region that has the
 * address, session calls to the user's region. [regionHosts] overrides region hosts (tests,
 * self-hosting), e.g. `mapOf("EU" to "http://localhost:8081", "TR" to "http://localhost:8082")`.
 */
public class FoxLoginClient(
    publishableKey: String,
    baseUrl: String? = null,
    private val storage: SessionStorage = MemorySessionStorage(),
    httpClient: OkHttpClient = OkHttpClient(),
    regionHosts: Map<String, String> = emptyMap(),
) {
    private val key: String = publishableKey

    /** The entry region host, from the publishable key, e.g. `https://eu.auth.foxlogin.app`. */
    public val baseUrl: String =
        (baseUrl ?: "https://${regionFromPublishableKey(publishableKey)}.auth.foxlogin.app").trimEnd('/')

    private val hostOverrides: Map<String, String> =
        regionHosts.entries.associate { (k, v) -> k.uppercase() to v.trimEnd('/') }

    private val configLock = Mutex()

    @Volatile private var config: AppConfig? = null

    /** Email → host of its region (from sign-up or `locate`), so codes are checked where they were sent. */
    private val emailHosts = ConcurrentHashMap<String, String>()
    private val mfaHosts = ConcurrentHashMap<String, String>()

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

    private suspend fun save(user: User, tokens: TokenPair, host: String? = null) {
        val stored =
            StoredSession(
                host = host ?: session?.host,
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
     * providers, the user fields the sign-up form should show (off / optional / required) and
     * where users are stored ([AppConfig.regions]). Fetched once and cached; a failed fetch is
     * not cached.
     */
    public suspend fun getAppConfig(): AppConfig {
        config?.let { return it }
        return configLock.withLock {
            config
                ?: http.get("$baseUrl/v1/client/app", mapOf("X-Fox-Publishable-Key" to key)) {
                    json.decodeFromString<AppConfig>(it)
                }.also { config = it }
        }
    }

    private suspend fun configOrNull(): AppConfig? =
        try {
            getAppConfig()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }

    /** Host of a region: an override, the application's map, or `https://<region>.auth.foxlogin.app`. */
    private suspend fun hostOf(region: String): String {
        val r = region.uppercase()
        hostOverrides[r]?.let { return it }
        return configOrNull()?.regions?.hosts?.get(r)?.trimEnd('/') ?: "https://${r.lowercase()}.auth.foxlogin.app"
    }

    /**
     * Which region a country's users are stored in (`EU`, `TR`), from the application's map
     * ([AppConfig.regions]); without one, Türkiye → `TR` and every other country → `EU`.
     */
    public suspend fun regionForCountry(country: String): String {
        val c = country.trim().uppercase()
        val regions = configOrNull()?.regions
        return regions?.countries?.get(c) ?: regions?.defaultRegion ?: if (c == "TR") "TR" else "EU"
    }

    /**
     * The region host where this address signs in (asks Fox Login once per address and caches
     * it). Fox Login answers without telling whether the address has an account. Older,
     * single-region servers fall back to [baseUrl].
     */
    private suspend fun hostForEmail(email: String): String {
        val k = email.trim().lowercase()
        emailHosts[k]?.let { return it }
        val body = buildJsonObject { put("email", email) }.toString()
        val r =
            try {
                post("/v1/client/locate", body) { json.decodeFromString<LocateResponse>(it) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: FoxLoginError) {
                if (e.code == "rate_limited" || e.code == "invalid_publishable_key") throw e
                return baseUrl
            } catch (_: Exception) {
                return baseUrl
            }
        val host = hostOverrides[r.region.uppercase()] ?: r.host.trimEnd('/')
        emailHosts[k] = host
        return host
    }

    /** The region host of the user with this phone number (SMS sign-in); cached like addresses. */
    private suspend fun hostForPhone(phone: String): String {
        val k = "phone:${normalizePhone(phone) ?: phone.trim()}"
        emailHosts[k]?.let { return it }
        val body = buildJsonObject { put("phone", phone) }.toString()
        val r =
            try {
                post("/v1/client/locate", body) { json.decodeFromString<LocateResponse>(it) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: FoxLoginError) {
                if (e.code == "rate_limited" || e.code == "invalid_publishable_key") throw e
                return baseUrl
            } catch (_: Exception) {
                return baseUrl
            }
        val host = hostOverrides[r.region.uppercase()] ?: r.host.trimEnd('/')
        emailHosts[k] = host
        return host
    }

    private suspend fun sessionHost(): String {
        val s = session ?: return baseUrl
        return s.host ?: hostOf(s.user.region)
    }

    /**
     * Is this username or phone number valid and still free in the application (all regions)?
     * [field] is `username` or `phone`. Use it while the user types in a sign-up or profile
     * form. Email addresses can't be checked (that would reveal which addresses have accounts);
     * an unknown field throws [FoxLoginError] with code `invalid_field`.
     */
    public suspend fun checkAvailability(field: String, value: String): Availability {
        val body = buildJsonObject { put("field", field); put("value", value) }.toString()
        return post("/v1/client/check", body) { json.decodeFromString<Availability>(it) }
    }

    /**
     * The visitor's IP country and whether the application lets them sign up / sign in from
     * there (dashboard: Login settings › General › only listed countries + IP check). Use it to
     * explain before the form; the server enforces it anyway (`ip_country_not_allowed`, 403).
     * [IpCheck.country] is `null` when unknown.
     */
    public suspend fun checkIp(): IpCheck =
        http.get("$baseUrl/v1/client/ip", mapOf("X-Fox-Publishable-Key" to key)) {
            json.decodeFromString<IpCheck>(it)
        }

    /**
     * Always resolves to `verification_sent`, also when [email] already has an account. [country]
     * must be an ISO 3166-1 alpha-2 code; the user is stored in that country's region and the
     * request goes there. [profile] holds the values of the application's user fields (see
     * [getAppConfig]); values may be strings, numbers, booleans, lists or maps.
     *
     * A malformed [email] throws [FoxLoginError] `invalid_email`, a `phone` in [profile] that is
     * not an international number throws `invalid_field` (both with status 0, before anything is
     * sent; see [isValidEmail] and [normalizePhone]).
     */
    public suspend fun signUp(
        email: String,
        password: String,
        country: String,
        name: String? = null,
        profile: Map<String, Any?>? = null,
    ): SignUpResult {
        if (!isValidEmail(email)) {
            throw FoxLoginError(
                status = 0,
                code = "invalid_email",
                message = "Enter a valid email address.",
                details = mapOf("field" to "email"),
            )
        }
        val phone = profile?.get("phone")
        if (phone is String && phone.isNotBlank() && normalizePhone(phone) == null) {
            throw FoxLoginError(
                status = 0,
                code = "invalid_field",
                message = "phone: an international number such as +905321234567.",
                details = mapOf("field" to "phone"),
            )
        }
        val body =
            buildJsonObject {
                put("email", email)
                put("password", password)
                put("country", country)
                if (name != null) put("name", name)
                if (profile != null) put("profile", toJsonElement(profile))
            }.toString()
        var host = hostOf(regionForCountry(country))
        val result =
            try {
                post("/v1/client/sign_up", body, host) { json.decodeFromString<SignUpResult>(it) }
            } catch (e: FoxLoginError) {
                val other = e.details["host"] as? String
                if (e.code != "wrong_region" || other == null) throw e
                host = hostOverrides[e.details["region"]?.toString()?.uppercase()] ?: other.trimEnd('/')
                post("/v1/client/sign_up", body, host) { json.decodeFromString<SignUpResult>(it) }
            }
        emailHosts[email.trim().lowercase()] = host
        return result
    }

    /** Completes sign-up with the code sent to [email] and stores the resulting session. */
    public suspend fun verifySignUp(email: String, code: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("code", code) }.toString()
        return completeSignIn("/v1/client/sign_up/verify", body, hostForEmail(email))
    }

    /** Signs in with email and password and stores the resulting session. */
    public suspend fun signIn(email: String, password: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("password", password) }.toString()
        return completeSignIn("/v1/client/sign_in", body, hostForEmail(email))
    }

    /** Emails a sign-in code. Always resolves to `code_sent`. */
    public suspend fun sendSignInCode(email: String): CodeSentResult {
        val body = buildJsonObject { put("email", email) }.toString()
        return post("/v1/client/sign_in/email_code", body, hostForEmail(email)) { json.decodeFromString<CodeSentResult>(it) }
    }

    /** Signs in with the emailed code (passwordless) and stores the resulting session. */
    public suspend fun signInWithCode(email: String, code: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("code", code) }.toString()
        return completeSignIn("/v1/client/sign_in/email_code/verify", body, hostForEmail(email))
    }

    /** Emails a password reset code. Always resolves to `code_sent`. */
    public suspend fun startPasswordReset(email: String): CodeSentResult {
        val body = buildJsonObject { put("email", email) }.toString()
        return post("/v1/client/password_reset", body, hostForEmail(email)) { json.decodeFromString<CodeSentResult>(it) }
    }

    /** Sets the new password with the emailed code, ends all other sessions and signs in. */
    public suspend fun confirmPasswordReset(email: String, code: String, password: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("code", code); put("password", password) }.toString()
        return completeSignIn("/v1/client/password_reset/confirm", body, hostForEmail(email))
    }

    /**
     * SMS sign-in, step 1: sends a 6-digit code to the user with this [phone] number
     * (international format, e.g. `+905321234567`). Always resolves to `code_sent`, also when no
     * account has the number. Needs SMS sign-in turned on for the application. A number that is
     * not international throws [FoxLoginError] `invalid_field` (status 0) before anything is sent.
     */
    public suspend fun sendSmsCode(phone: String): CodeSentResult {
        val normalized = normalizePhone(phone) ?: throw invalidPhone()
        val body = buildJsonObject { put("phone", normalized) }.toString()
        return post("/v1/client/sign_in/sms", body, hostForPhone(normalized)) { json.decodeFromString<CodeSentResult>(it) }
    }

    /** SMS sign-in, step 2: the [code] from the SMS signs the user in (or asks for 2FA). */
    public suspend fun signInWithSms(phone: String, code: String): SignInResult {
        val normalized = normalizePhone(phone) ?: phone
        val body = buildJsonObject { put("phone", normalized); put("code", code) }.toString()
        return completeSignIn("/v1/client/sign_in/sms/verify", body, hostForPhone(normalized))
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

    /**
     * Exchanges the `fox_code` from the Google sign-in return for a session, like [signIn].
     * Pass [GoogleRedirect.region] (`fox_region`) as [region]: the code is exchanged at the region
     * that issued it, which may not be the entry one.
     */
    public suspend fun exchangeGoogleCode(code: String, region: String? = null): SignInResult {
        val body = buildJsonObject { put("code", code) }.toString()
        val host = if (region.isNullOrEmpty()) baseUrl else hostOf(region)
        return completeSignIn("/v1/client/oauth/token", body, host)
    }

    /**
     * New Google user ([GoogleRedirect.countryRequired] or [GoogleRedirect.profileRequired]):
     * creates the account and signs in. [country] is needed unless the redirect carried one
     * ([GoogleRedirect.country]); [profile] holds the required fields from `profile_required`
     * (and optional ones). Field errors (`missing_field`, `invalid_field`, `field_taken`) can be
     * fixed and sent again with the same [ticket]. A `phone` in [profile] that is not an
     * international number throws `invalid_field` (status 0) before anything is sent.
     */
    public suspend fun completeGoogleSignUp(
        ticket: String,
        country: String? = null,
        profile: Map<String, Any?>? = null,
    ): SignInResult {
        val phone = profile?.get("phone")
        if (phone is String && phone.isNotBlank() && normalizePhone(phone) == null) throw invalidPhone()
        val body =
            buildJsonObject {
                put("ticket", ticket)
                if (country != null) put("country", country)
                if (profile != null) put("profile", toJsonElement(profile))
            }.toString()
        return completeSignIn("/v1/client/oauth/complete", body)
    }

    /** Second step when a sign-in returned [SignInResult.MfaRequired]: a TOTP or recovery code. */
    public suspend fun verifyMfa(mfaToken: String, code: String): User {
        val body = buildJsonObject { put("mfa_token", mfaToken); put("code", code) }.toString()
        val host = mfaHosts[mfaToken] ?: baseUrl
        val result = post("/v1/client/sign_in/mfa", body, host) { json.decodeFromString<Session>(it) }
        mfaHosts.remove(mfaToken)
        save(result.user, result.toTokenPair(), host)
        return result.user
    }

    /**
     * Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code.
     * For the signed-in user, or with [mfaToken] from [SignInResult.MfaSetupRequired] during a
     * sign-in in an application that requires 2FA. Not active until [enableTotp].
     */
    public suspend fun setupTotp(mfaToken: String? = null): TotpSetup =
        mfaCall("/v1/client/mfa/totp/setup", emptyMap(), mfaToken) { json.decodeFromString<TotpSetup>(it) }

    /**
     * Turns 2FA on with the first [code] from the authenticator app. Returns the one-time recovery
     * codes (empty when the application turned them off) — show them once. With [mfaToken] the
     * waiting sign-in finishes too: the session is stored and [TotpEnabled.user] is the
     * signed-in user.
     */
    public suspend fun enableTotp(code: String, mfaToken: String? = null): TotpEnabled {
        val r = mfaCall("/v1/client/mfa/totp/enable", mapOf("code" to code), mfaToken) { json.decodeFromString<TotpEnableResponse>(it) }
        var user: User? = null
        if (mfaToken != null && r.user != null && r.accessToken != null) {
            val host = mfaHosts[mfaToken] ?: baseUrl
            mfaHosts.remove(mfaToken)
            val tokens =
                TokenPair(
                    sessionId = requireNotNull(r.sessionId),
                    accessToken = r.accessToken,
                    refreshToken = requireNotNull(r.refreshToken),
                    tokenType = r.tokenType ?: "Bearer",
                    expiresIn = requireNotNull(r.expiresIn),
                )
            save(r.user, tokens, host)
            user = r.user
        }
        return TotpEnabled(recoveryCodes = r.recoveryCodes ?: emptyList(), user = user)
    }

    /** Turns 2FA off for the signed-in user; needs a current [code] (or a recovery code). */
    public suspend fun disableTotp(code: String) {
        mfaCall<Unit>("/v1/client/mfa/totp/disable", mapOf("code" to code), null) { }
    }

    /** A 2FA call with the access token, or (during a sign-in) with the setup `mfaToken` in the body. */
    private suspend fun <T> mfaCall(path: String, fields: Map<String, String>, mfaToken: String?, decode: (String) -> T): T {
        if (mfaToken != null) {
            val body =
                buildJsonObject {
                    for ((k, v) in fields) put(k, v)
                    put("mfa_token", mfaToken)
                }.toString()
            return post(path, body, mfaHosts[mfaToken] ?: baseUrl, decode)
        }
        val token = getToken() ?: throw signedOut()
        val body = buildJsonObject { for ((k, v) in fields) put(k, v) }.toString()
        return http.post(
            url = "${sessionHost()}$path",
            headers = mapOf("X-Fox-Publishable-Key" to key, "Authorization" to "Bearer $token"),
            body = body,
            decode = decode,
        )
    }

    /**
     * Posts a sign-in-shaped request and interprets the response: either a [Session] (stored,
     * [SignInResult.SignedIn] returned) or `{"status":"mfa_required"|"mfa_setup_required",
     * "mfa_token"}` (nothing stored, [SignInResult.MfaRequired] / [SignInResult.MfaSetupRequired]
     * returned).
     */
    private suspend fun completeSignIn(path: String, body: String, host: String = baseUrl): SignInResult {
        val r = post(path, body, host) { json.decodeFromString<SignInResponse>(it) }
        if (r.status == "mfa_required" || r.status == "mfa_setup_required") {
            val mfaToken = requireNotNull(r.mfaToken)
            mfaHosts[mfaToken] = host
            return if (r.status == "mfa_required") SignInResult.MfaRequired(mfaToken) else SignInResult.MfaSetupRequired(mfaToken)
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
        // The session belongs to the user's region (a Google sign-up may be created elsewhere).
        save(user, tokens, if (user.region.isNotEmpty()) hostOf(user.region) else host)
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
            val tokens = post("/v1/client/token", body, sessionHost()) { json.decodeFromString<TokenPair>(it) }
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

    /** The signed-in user, fresh from the server, with their profile. */
    public suspend fun getProfile(): User {
        val token = getToken() ?: throw signedOut()
        val user =
            http.get("${sessionHost()}/v1/client/profile", mapOf("Authorization" to "Bearer $token")) {
                json.decodeFromString<User>(it)
            }
        updateStoredUser(user)
        return user
    }

    /**
     * The signed-in user changes their own details: [name] and the application's user fields
     * marked "user can edit" in [profile]. Omitted (`null`) arguments are left unchanged; an
     * empty [name] or a `null`/empty field value in [profile] removes the value unless the field
     * is required. Errors: `field_not_editable`, `missing_field`, `invalid_field` (400) and
     * `field_taken` (409), with `details["field"]`.
     *
     * ```kotlin
     * fox.updateProfile(name = "Ece", profile = mapOf("username" to "ece"))
     * ```
     */
    public suspend fun updateProfile(name: String? = null, profile: Map<String, Any?>? = null): User {
        val token = getToken() ?: throw signedOut()
        val body =
            buildJsonObject {
                if (name != null) put("name", name)
                if (profile != null) put("profile", toJsonElement(profile))
            }.toString()
        val user =
            http.patch("${sessionHost()}/v1/client/profile", mapOf("Authorization" to "Bearer $token"), body) {
                json.decodeFromString<User>(it)
            }
        updateStoredUser(user)
        return user
    }

    private fun invalidPhone(): FoxLoginError =
        FoxLoginError(
            status = 0,
            code = "invalid_field",
            message = "phone: an international number such as +905321234567.",
            details = mapOf("field" to "phone"),
        )

    private fun signedOut(): FoxLoginError =
        FoxLoginError(status = 401, code = "signed_out", message = "Sign in first.", retryable = false)

    private suspend fun updateStoredUser(user: User) {
        val current = session ?: return
        val stored = current.copy(user = user)
        session = stored
        storage.set(storageKey, json.encodeToString(stored))
        _authState.value = AuthState.SignedIn(user)
    }

    /** Ends the session on the server (best-effort) and always clears it locally. */
    public suspend fun signOut() {
        ensureLoaded()
        val current = session
        val host = sessionHost()
        clear()
        if (current != null) {
            runCatching {
                val body = buildJsonObject { put("refresh_token", current.refreshToken) }.toString()
                post<Unit>("/v1/client/sign_out", body, host) { }
            }
        }
    }

    /** Releases background resources held for in-flight refresh coordination. */
    public fun close() {
        refreshScope.cancel()
    }

    private suspend fun <T> post(path: String, body: String, host: String = baseUrl, decode: (String) -> T): T =
        http.post(
            url = "$host$path",
            headers = mapOf("X-Fox-Publishable-Key" to key),
            body = body,
            decode = decode,
        )
}
