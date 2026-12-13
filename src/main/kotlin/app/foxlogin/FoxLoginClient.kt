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
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.cancellation.CancellationException

private val REGION_PATTERN = Regex("^pk_(?:live|test)_([a-z]{2})_")
private val TOKEN_REGION_PATTERN = Regex("^(prt|fit)_([a-z]{2})_")
private val SOCIAL_PROVIDERS = listOf("google", "microsoft", "github", "apple")
private val HOSTED_PAGES = listOf("sign-in", "sign-up", "reset-password")
private val RANDOM = SecureRandom()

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
 * Reads the URL a social sign-in (Google, Microsoft, GitHub, Apple) or a magic link returned to
 * (e.g. `myapp://auth?fox_code=…&state=…`). Returns `null` when [url] is not a Fox Login return
 * (no `fox_code`, `fox_status`, `fox_error` or `fox_magic`). [FoxLoginClient.handleRedirect]
 * does the parsing and the next call for you.
 * A new user may need the country first ([GoogleRedirect.countryRequired]) or the application's
 * required fields ([GoogleRedirect.profileRequired], with `fields` and maybe `country`); then
 * call [FoxLoginClient.completeGoogleSignUp].
 *
 * When you passed a `state` to [FoxLoginClient.googleSignInUrl], pass the same value as
 * [expectedState]: a different `state` throws [FoxLoginError] with code `invalid_state`. A magic
 * link ([GoogleRedirect.magicToken]) is not checked: it may be opened on another device than the
 * one that asked for it.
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
    if ("fox_code" !in q && "fox_status" !in q && "fox_error" !in q && "fox_magic" !in q) return null
    q["fox_magic"]?.takeIf { it.isNotEmpty() }?.let {
        return GoogleRedirect(magicToken = it, state = q["state"], region = q["fox_region"]?.takeIf { r -> r.isNotEmpty() })
    }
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
    /**
     * A host a region named for this account with `409 wrong_region` ([hostRegion] is set then).
     * Without [hostRegion] it is the host the sign-in went to, kept by older versions and not
     * used: calls after sign-in go to the host of the account's region.
     */
    val host: String? = null,
    @SerialName("host_region") val hostRegion: String? = null,
    val user: User,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("access_token") val accessToken: String,
    @SerialName("expires_at") val expiresAtEpochMillis: Long,
    /** Id of the session (for the hosted sign-out page); `null` in sessions stored before 0.10.0. */
    @SerialName("session_id") val sessionId: String? = null,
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
 *
 * Hosts and paths are not built in: the client reads the deployment's discovery document
 * (`/.well-known/foxlogin-configuration`, fetched from the entry host on first use, or from
 * [discoveryUrl], else from the `FOXLOGIN_BASE_URL` environment variable when set) and sends every call where it says, so regions and paths added after this
 * version are used without an update. A document naming a host outside `foxlogin.app` is
 * refused unless the host is in [allowedHosts] (`"auth.example.com"`, `"http://localhost"`) or
 * is the host of [baseUrl], [discoveryUrl] or a [regionHosts] value. When the document cannot
 * be fetched the last good copy is used, then the built-in hosts and paths.
 */
public class FoxLoginClient(
    publishableKey: String,
    baseUrl: String? = null,
    private val storage: SessionStorage = MemorySessionStorage(),
    httpClient: OkHttpClient = OkHttpClient(),
    regionHosts: Map<String, String> = emptyMap(),
    discoveryUrl: String? = null,
    allowedHosts: List<String> = emptyList(),
) {
    private val key: String = publishableKey

    /** The entry host the developer set, if any; it wins over the discovery document. */
    private val explicitBaseUrl: String? = baseUrl?.trimEnd('/')

    /** The entry region host, from the publishable key, e.g. `https://eu.auth.foxlogin.app`. */
    public val baseUrl: String =
        (baseUrl ?: "https://${regionFromPublishableKey(publishableKey)}.auth.foxlogin.app").trimEnd('/')

    private val hostOverrides: Map<String, String> =
        regionHosts.entries.associate { (k, v) -> k.uppercase() to v.trimEnd('/') }

    /** The region of the publishable key (`EU` for `pk_live_eu_…`). */
    private val entryRegion: String =
        Regex("^pk_(?:live|test)_([a-z]{2})_").find(publishableKey)?.groupValues?.get(1)?.uppercase() ?: ""

    private val configLock = Mutex()

    @Volatile private var config: AppConfig? = null

    /** Email → host of its region (from sign-up or `locate`), so codes are checked where they were sent. */
    private val emailHosts = ConcurrentHashMap<String, String>()
    private val mfaHosts = ConcurrentHashMap<String, String>()

    private val http = HttpSupport(httpClient)

    /**
     * `FOXLOGIN_BASE_URL` (JVM backends, scripts) names the deployment root, where the document
     * is read; region hosts then come from the document. Explicit [baseUrl] / [discoveryUrl] win.
     */
    private val envBase: String? = if (baseUrl.isNullOrBlank() && discoveryUrl.isNullOrBlank()) envBaseUrl() else null

    internal val discovery: Discovery =
        Discovery(
            url = discoveryDocumentUrl(discoveryUrl ?: envBase ?: this.baseUrl),
            httpClient = httpClient,
            policy = HostPolicy(allowedHosts + listOfNotNull(explicitBaseUrl, discoveryUrl, envBase) + regionHosts.values),
            storage = storage,
        )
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
                // A new sign-in (host given) drops a host learned from wrong_region.
                hostRegion = if (host == null) session?.hostRegion else null,
                user = user,
                refreshToken = tokens.refreshToken,
                accessToken = tokens.accessToken,
                expiresAtEpochMillis = System.currentTimeMillis() + tokens.expiresIn * 1000,
                sessionId = tokens.sessionId.ifEmpty { session?.sessionId },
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
                ?: resolve("client.app").let { op ->
                    http.send("${entryHost()}${op.path}", mapOf("X-Fox-Publishable-Key" to key), null, op.method) {
                        json.decodeFromString<AppConfig>(it)
                    }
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

    /**
     * Host of a region: an override, the discovery document's `regions`, the application's map,
     * or `https://<region>.auth.foxlogin.app`.
     */
    private suspend fun hostOf(region: String): String {
        val r = region.uppercase()
        hostOverrides[r]?.let { return it }
        discovery.current()?.regions?.get(r)?.let { return it.host }
        return configOrNull()?.regions?.hosts?.get(r)?.trimEnd('/') ?: "https://${r.lowercase()}.auth.foxlogin.app"
    }

    /**
     * Where a new account of [country] is created: the host of its region, or the entry host when
     * the discovery document gives that region a status other than `active` (no new sign-ups).
     */
    private suspend fun signUpHost(country: String): String {
        val region = regionForCountry(country).uppercase()
        val status = discovery.current()?.regions?.get(region)?.status
        if (status != null && status != "active" && hostOverrides[region] == null) return entryHost()
        return hostOf(region)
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
        return locatedHost(email.trim().lowercase(), "email", email)
    }

    /**
     * The region host of the user with this username (username sign-in); cached like addresses.
     * Falls back to the entry host like [hostForEmail].
     */
    private suspend fun hostForUsername(username: String): String {
        return locatedHost("username:${username.trim().lowercase()}", "username", username)
    }

    /**
     * Host for a sign-in [identifier]: located by `username` when it has no `@` and the
     * application has username sign-in on ([SignInMethods.username]), else by `email`.
     */
    private suspend fun hostForIdentifier(identifier: String): String {
        if (!identifier.contains('@') && configOrNull()?.signIn?.username == true) return hostForUsername(identifier)
        return hostForEmail(identifier)
    }

    /**
     * The region of a user (`POST /v1/client/locate`), by exactly one of [email], [phone] or
     * [username]. Fox Login answers without telling whether the account exists. The sign-in
     * methods locate on their own; this is for apps that route other calls themselves.
     */
    public suspend fun locate(email: String? = null, phone: String? = null, username: String? = null): LocateResult {
        val given = listOfNotNull(email?.let { "email" to it }, phone?.let { "phone" to it }, username?.let { "username" to it })
        if (given.size != 1) {
            throw FoxLoginError(status = 0, code = "invalid_field", message = "Pass exactly one of email, phone or username.")
        }
        val (field, value) = given.single()
        val body = buildJsonObject { put(field, value) }.toString()
        val r = post("client.locate", body) { json.decodeFromString<LocateResponse>(it) }
        return LocateResult(region = r.region, host = hostOverrides[r.region.uppercase()] ?: r.host.trimEnd('/'))
    }

    /**
     * `POST /v1/client/locate` with `{field: value}`, cached under [cacheKey]. Falls back to the
     * entry host (older, single-region servers) unless the call is rate-limited or the key is bad.
     */
    private suspend fun locatedHost(cacheKey: String, field: String, value: String): String {
        emailHosts[cacheKey]?.let { return it }
        val body = buildJsonObject { put(field, value) }.toString()
        val r =
            try {
                post("client.locate", body) { json.decodeFromString<LocateResponse>(it) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: FoxLoginError) {
                if (e.code == "rate_limited" || e.code == "invalid_publishable_key") throw e
                return entryHost()
            } catch (_: Exception) {
                return entryHost()
            }
        val host = hostOverrides[r.region.uppercase()] ?: r.host.trimEnd('/')
        emailHosts[cacheKey] = host
        return host
    }

    /** The region host of the user with this phone number (SMS sign-in); cached like addresses. */
    private suspend fun hostForPhone(phone: String): String {
        return locatedHost("phone:${normalizePhone(phone) ?: phone.trim()}", "phone", phone)
    }

    /**
     * Host of the region the signed-in account lives in: every call after sign-in (refresh,
     * sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes there, whichever
     * host the sign-in went to. The entry host when signed out.
     */
    private suspend fun sessionHost(): String {
        ensureLoaded()
        val s = session ?: return entryHost()
        if (s.host != null && s.hostRegion != null) return s.host
        val region = accountRegion(s) ?: return s.host ?: entryHost()
        hostOverrides[region]?.let { return it }
        // The entry region's host is the entry host ([baseUrl] when overridden).
        if (region == entryRegion) return entryHost()
        return hostOf(region)
    }

    /**
     * The host of the region the signed-in user's account lives in (the entry host when signed
     * out). For your own calls to the end-user API with [getToken].
     */
    public suspend fun accountHost(): String = sessionHost()

    /**
     * A call after sign-in at the account's host; follows one `409 wrong_region` and remembers
     * the host it names.
     */
    private suspend fun <T> atAccountHost(
        method: String,
        path: String,
        headers: Map<String, String>,
        body: String?,
        emptyValue: T? = null,
        decode: (String) -> T,
    ): T =
        try {
            http.send("${sessionHost()}$path", headers, body, method, emptyValue, decode)
        } catch (e: FoxLoginError) {
            val next = (if (e.code == "wrong_region") wrongRegionHost(e) else null) ?: throw e
            val region = e.details["region"]?.toString()?.uppercase().orEmpty()
            session?.let {
                val stored = it.copy(host = next, hostRegion = region.ifEmpty { "?" })
                session = stored
                storage.set(storageKey, json.encodeToString(stored))
            }
            http.send("$next$path", headers, body, method, emptyValue, decode)
        }

    /**
     * Is this username or phone number valid and still free in the application (all regions)?
     * [field] is `username` or `phone`. Use it while the user types in a sign-up or profile
     * form. Email addresses can't be checked (that would reveal which addresses have accounts);
     * an unknown field throws [FoxLoginError] with code `invalid_field`.
     */
    public suspend fun checkAvailability(field: String, value: String): Availability {
        val body = buildJsonObject { put("field", field); put("value", value) }.toString()
        return post("client.check", body) { json.decodeFromString<Availability>(it) }
    }

    /**
     * The visitor's IP country and whether the application lets them sign up / sign in from
     * there (dashboard: Login settings › General › only listed countries + IP check). Use it to
     * explain before the form; the server enforces it anyway (`ip_country_not_allowed`, 403).
     * [IpCheck.country] is `null` when unknown.
     */
    public suspend fun checkIp(): IpCheck {
        val op = resolve("client.ip")
        return http.send("${entryHost()}${op.path}", mapOf("X-Fox-Publishable-Key" to key), null, op.method) {
            json.decodeFromString<IpCheck>(it)
        }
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
        var host = signUpHost(country)
        val result =
            try {
                post("client.sign_up", body, host) { json.decodeFromString<SignUpResult>(it) }
            } catch (e: FoxLoginError) {
                val other = e.details["host"] as? String
                if (e.code != "wrong_region" || other == null) throw e
                host = hostOverrides[e.details["region"]?.toString()?.uppercase()] ?: other.trimEnd('/')
                post("client.sign_up", body, host) { json.decodeFromString<SignUpResult>(it) }
            }
        emailHosts[email.trim().lowercase()] = host
        return result
    }

    /** Completes sign-up with the code sent to [email] and stores the resulting session. */
    public suspend fun verifySignUp(email: String, code: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("code", code) }.toString()
        return completeSignIn("client.sign_up.verify", body, hostForEmail(email))
    }

    /** Signs in with email and password and stores the resulting session. */
    public suspend fun signIn(email: String, password: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("password", password) }.toString()
        return completeSignIn("client.sign_in", body, hostForEmail(email))
    }

    /**
     * Signs in with an [identifier] and password and stores the resulting session, like [signIn].
     * The identifier is the email, or the username when the application has username sign-in on
     * ([SignInMethods.username]); it is sent as `{identifier, password}`. A wrong or unknown
     * username fails like a wrong password (`401 invalid_credentials`).
     */
    public suspend fun signInWithIdentifier(identifier: String, password: String): SignInResult {
        val body = buildJsonObject { put("identifier", identifier); put("password", password) }.toString()
        return completeSignIn("client.sign_in", body, hostForIdentifier(identifier))
    }

    /** Emails a sign-in code. Always resolves to `code_sent`. */
    public suspend fun sendSignInCode(email: String): CodeSentResult {
        val body = buildJsonObject { put("email", email) }.toString()
        return post("client.sign_in.email_code", body, hostForEmail(email)) { json.decodeFromString<CodeSentResult>(it) }
    }

    /** Signs in with the emailed code (passwordless) and stores the resulting session. */
    public suspend fun signInWithCode(email: String, code: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("code", code) }.toString()
        return completeSignIn("client.sign_in.email_code.verify", body, hostForEmail(email))
    }

    /**
     * Emails a password reset. When the application resets by link
     * ([AppConfig.passwordReset] `method` `link`), the email links to [redirectUrl] (one of the
     * application's redirect URLs) with a `prt_…` token: read it there and call
     * [confirmPasswordResetLink]. Always resolves to `code_sent`.
     */
    public suspend fun startPasswordReset(email: String, redirectUrl: String? = null): CodeSentResult {
        val body =
            buildJsonObject {
                put("email", email)
                if (!redirectUrl.isNullOrEmpty()) put("redirect_url", redirectUrl)
            }.toString()
        return post("client.password_reset", body, hostForEmail(email)) { json.decodeFromString<CodeSentResult>(it) }
    }

    /** Sets the new password with the emailed code, ends all other sessions and signs in. */
    public suspend fun confirmPasswordReset(email: String, code: String, password: String): SignInResult {
        val body = buildJsonObject { put("email", email); put("code", code); put("password", password) }.toString()
        return completeSignIn("client.password_reset.confirm", body, hostForEmail(email))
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
        return post("client.sign_in.sms", body, hostForPhone(normalized)) { json.decodeFromString<CodeSentResult>(it) }
    }

    /** SMS sign-in, step 2: the [code] from the SMS signs the user in (or asks for 2FA). */
    public suspend fun signInWithSms(phone: String, code: String): SignInResult {
        val normalized = normalizePhone(phone) ?: phone
        val body = buildJsonObject { put("phone", normalized); put("code", code) }.toString()
        return completeSignIn("client.sign_in.sms.verify", body, hostForPhone(normalized))
    }

    /**
     * The URL that starts Google sign-in; open it in a browser (a Custom Tab on Android).
     * [redirectUri] must be one of the application's redirect URLs. Fox Login picks the Google
     * app itself (its own, or the application's own when set up in the dashboard), so the URL is
     * the same in both modes. Read the return with [parseGoogleRedirect].
     */
    public fun googleSignInUrl(redirectUri: String, state: String? = null, country: String? = null): String =
        oauthSignInUrl("google", redirectUri, state, country)

    /**
     * The URL that starts sign-in with [provider] (`google`, `microsoft`, `github` or `apple`);
     * open it in a browser (a Custom Tab on Android). The return is handled the same way for
     * every provider: [handleRedirect] (or [parseGoogleRedirect]). Any other provider throws
     * [FoxLoginError] `invalid_provider` (status 0, `details["field"] = "provider"`).
     */
    public fun oauthSignInUrl(provider: String, redirectUri: String, state: String? = null, country: String? = null): String {
        if (provider !in SOCIAL_PROVIDERS) {
            throw FoxLoginError(
                status = 0,
                code = "invalid_provider",
                message = "Provider must be one of: google, microsoft, github, apple.",
                details = mapOf("field" to "provider"),
            )
        }
        val doc = discovery.peek()
        val url =
            urlNow(doc, "oauth.start", mapOf("provider" to provider)).toHttpUrl().newBuilder()
                .addQueryParameter("publishable_key", key)
                .addQueryParameter("redirect_uri", redirectUri)
        if (!state.isNullOrEmpty()) url.addQueryParameter("state", state)
        if (!country.isNullOrEmpty()) url.addQueryParameter("country", country)
        return url.build().toString()
    }

    /**
     * Call with the full URL a social sign-in or a magic link returned to. Returns `null` when
     * [url] is not a Fox Login return; otherwise signs in with a magic link (no state check) or
     * exchanges `fox_code` at the user's region ([RedirectResult.Completed]), or, for a new user,
     * asks first ([RedirectResult.CountryRequired], [RedirectResult.ProfileRequired]; then call
     * [completeGoogleSignUp]). `fox_error` throws [FoxLoginError] with that code (not retryable
     * for `access_denied` and `email_not_verified`); a `state` other than [expectedState] throws
     * `invalid_state`.
     */
    public suspend fun handleRedirect(url: String, expectedState: String? = null): RedirectResult? {
        val r = parseGoogleRedirect(url, expectedState) ?: return null
        r.magicToken?.let { return RedirectResult.Completed(signInWithMagicLink(it, r.region)) }
        r.error?.let { err ->
            throw FoxLoginError(
                status = 400,
                code = err,
                message = "The sign-in did not finish ($err).",
                retryable = err != "access_denied" && err != "email_not_verified",
            )
        }
        if (r.profileRequired) return RedirectResult.ProfileRequired(r.ticket ?: "", r.fields, r.country)
        if (r.countryRequired) return RedirectResult.CountryRequired(r.ticket ?: "")
        val code = r.code?.takeIf { it.isNotEmpty() } ?: return null
        return RedirectResult.Completed(exchangeGoogleCode(code, r.region))
    }

    /**
     * Exchanges the `fox_code` from the Google sign-in return for a session, like [signIn].
     * Pass [GoogleRedirect.region] (`fox_region`) as [region]: the code is exchanged at the region
     * that issued it, which may not be the entry one.
     */
    public suspend fun exchangeGoogleCode(code: String, region: String? = null): SignInResult {
        val body = buildJsonObject { put("code", code) }.toString()
        val host = if (region.isNullOrEmpty()) null else hostOf(region)
        return completeSignIn("client.oauth.token", body, host)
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
        return completeSignIn("client.oauth.complete", body)
    }

    /**
     * Second step when a sign-in returned [SignInResult.MfaRequired]: a TOTP, recovery or SMS
     * code. [factor] names it (`totp`, `recovery`, `sms` after [sendMfaSmsCode]); `null` lets the
     * server decide and is not sent.
     */
    public suspend fun verifyMfa(mfaToken: String, code: String, factor: String? = null): User {
        val body =
            buildJsonObject {
                put("mfa_token", mfaToken)
                put("code", code)
                if (!factor.isNullOrEmpty()) put("factor", factor)
            }.toString()
        val host = mfaHosts[mfaToken] ?: entryHost()
        val result = post("client.sign_in.mfa", body, host) { json.decodeFromString<Session>(it) }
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
        mfaCall("client.mfa.totp.setup", emptyMap(), mfaToken) { json.decodeFromString<TotpSetup>(it) }

    /**
     * Turns 2FA on with the first [code] from the authenticator app. Returns the one-time recovery
     * codes (empty when the application turned them off) — show them once. With [mfaToken] the
     * waiting sign-in finishes too: the session is stored and [TotpEnabled.user] is the
     * signed-in user.
     */
    public suspend fun enableTotp(code: String, mfaToken: String? = null): TotpEnabled {
        val r = mfaCall("client.mfa.totp.enable", mapOf("code" to code), mfaToken) { json.decodeFromString<TotpEnableResponse>(it) }
        var user: User? = null
        if (mfaToken != null && r.user != null && r.accessToken != null) {
            val host = mfaHosts[mfaToken] ?: entryHost()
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
        mfaCall<Unit>("client.mfa.totp.disable", mapOf("code" to code), null) { }
    }

    /** A 2FA call with the access token, or (during a sign-in) with the setup `mfaToken` in the body. */
    private suspend fun <T> mfaCall(
        operation: String,
        fields: Map<String, String>,
        mfaToken: String?,
        emptyValue: T? = null,
        decode: (String) -> T,
    ): T {
        if (mfaToken != null) {
            val body =
                buildJsonObject {
                    for ((k, v) in fields) put(k, v)
                    put("mfa_token", mfaToken)
                }.toString()
            return post(operation, body, mfaHosts[mfaToken], emptyValue, decode = decode)
        }
        val body = buildJsonObject { for ((k, v) in fields) put(k, v) }.toString()
        return authed(operation, body, emptyValue, decode = decode)
    }

    /** A call for the signed-in user, at their region. Throws `signed_out` (401) without a session. */
    private suspend fun <T> authed(
        operation: String,
        body: String?,
        emptyValue: T? = null,
        params: Map<String, String> = emptyMap(),
        decode: (String) -> T,
    ): T {
        val token = getToken() ?: throw signedOut()
        val op = resolve(operation, params)
        return atAccountHost(
            method = op.method,
            path = op.path,
            headers = mapOf("X-Fox-Publishable-Key" to key, "Authorization" to "Bearer $token"),
            body = body,
            emptyValue = emptyValue,
            decode = decode,
        )
    }

    /**
     * Posts a sign-in-shaped request and interprets the response: either a [Session] (stored,
     * [SignInResult.SignedIn] returned) or `{"status":"mfa_required"|"mfa_setup_required",
     * "mfa_token"}` (nothing stored, [SignInResult.MfaRequired] / [SignInResult.MfaSetupRequired]
     * returned).
     */
    private suspend fun completeSignIn(operation: String, body: String, host: String? = null): SignInResult {
        val at = host ?: entryHost()
        val r = post(operation, body, at) { json.decodeFromString<SignInResponse>(it) }
        if (r.status == "mfa_required" || r.status == "mfa_setup_required") {
            val mfaToken = requireNotNull(r.mfaToken)
            mfaHosts[mfaToken] = at
            val factors = r.factors ?: emptyList()
            return if (r.status == "mfa_required") {
                SignInResult.MfaRequired(mfaToken, factors)
            } else {
                SignInResult.MfaSetupRequired(mfaToken, factors)
            }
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
        save(user, tokens, if (user.region.isNotEmpty()) hostOf(user.region) else at)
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
            val tokens =
                atAccount("client.token.refresh", mapOf("X-Fox-Publishable-Key" to key), body) {
                    json.decodeFromString<TokenPair>(it)
                }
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
            atAccount("client.profile.get", authHeaders(token), null) {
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
            atAccount("client.profile.update", authHeaders(token), body) {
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

    private fun authHeaders(token: String): Map<String, String> =
        mapOf("X-Fox-Publishable-Key" to key, "Authorization" to "Bearer $token")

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
                post<Unit>("client.sign_out", body, host) { }
            }
        }
    }

    // ---- Discovery: hosts and paths ----

    /**
     * The discovery document in use: the copy this client holds (fetched on first use, refreshed
     * after its `max-age`), or `null` while the built-in hosts and paths are used because no copy
     * could be fetched.
     */
    public suspend fun discoveryDocument(): DiscoveryDocument? = discovery.current()

    /**
     * Fetches the discovery document now (with `If-None-Match` when a copy is held) and returns
     * the copy in use afterwards. A failure keeps the previous copy; it never throws.
     */
    public suspend fun refreshDiscovery(): DiscoveryDocument? = discovery.refresh()

    /**
     * Sends any end-user operation of the discovery document by its `operationId`
     * (`client.sessions.list`, an operation newer than this package, ...), with the same
     * headers, authentication and errors as the typed methods. [params] fill the `{name}`
     * placeholders of the path, [query] is added to the URL, [body] (a map, list, string, number
     * or `JsonElement`) is sent as JSON. Signed in, the call goes to the account's region with
     * the access token (following one `409 wrong_region`); signed out, to the entry host.
     * Returns the decoded JSON answer, or `null` for an empty one.
     *
     * Throws [FoxLoginError] `unknown_operation` for a name neither the document nor this SDK
     * knows, `invalid_request` for a missing path parameter, and `operation_not_callable` for an
     * operation that is not an end-user API call (a `hosted` page: use [operationUrl]; a
     * `management` or `callback` operation).
     */
    public suspend fun request(
        operation: String,
        params: Map<String, String> = emptyMap(),
        query: Map<String, String> = emptyMap(),
        body: Any? = null,
    ): JsonElement? {
        val op = operationOf(operation)
        if (op.server != "region") throw notCallable(operation, op.server)
        val path = fillPath(op.path, params) + queryString(query)
        val encoded = body?.let { toJsonElement(it).toString() }
        val decode: (String) -> JsonElement = { json.parseToJsonElement(it) }
        ensureLoaded()
        val token = if (session != null) getToken() else null
        val answer =
            if (token != null) {
                atAccountHost(op.method, path, authHeaders(token), encoded, JsonNull, decode)
            } else {
                http.send("${entryHost()}$path", mapOf("X-Fox-Publishable-Key" to key), encoded, op.method, JsonNull, decode)
            }
        return answer.takeIf { it !is JsonNull }
    }

    /**
     * The full URL of an operation of the discovery document, for pages the browser opens
     * (`hosted.sign_in`, `oauth.start`, ...): at the account's region when signed in, else at
     * the entry host. Throws like [request]; `management` and `callback` operations throw
     * `operation_not_callable`.
     */
    public suspend fun operationUrl(
        operation: String,
        params: Map<String, String> = emptyMap(),
        query: Map<String, String> = emptyMap(),
    ): String {
        val op = operationOf(operation)
        if (op.server != "region" && op.server != "hosted") throw notCallable(operation, op.server)
        ensureLoaded()
        val host = if (session != null) sessionHost() else entryHost()
        return host + fillPath(op.path, params) + queryString(query)
    }

    /** The operation named [id]: from the discovery document, else this SDK's built-in table. */
    private suspend fun operationOf(id: String): DiscoveryOperation =
        discovery.current()?.operations?.get(id) ?: BUILT_IN_OPERATIONS[id] ?: throw unknownOperation(id)

    private class ResolvedOperation(val method: String, val path: String)

    /** Method and path (placeholders filled in) of [operation]. */
    private suspend fun resolve(operation: String, params: Map<String, String> = emptyMap()): ResolvedOperation {
        val op = operationOf(operation)
        return ResolvedOperation(op.method, fillPath(op.path, params))
    }

    /** [atAccountHost] for an operation of the document. */
    private suspend fun <T> atAccount(
        operation: String,
        headers: Map<String, String>,
        body: String?,
        decode: (String) -> T,
    ): T {
        val op = resolve(operation)
        return atAccountHost(op.method, op.path, headers, body, decode = decode)
    }

    /**
     * The entry host: [baseUrl] when the developer set it, else an override of the key's region,
     * else that region's host in the discovery document, else `https://<region>.auth.foxlogin.app`.
     */
    private suspend fun entryHost(): String = entryHostOf(discovery.current())

    private fun entryHostOf(doc: DiscoveryDocument?): String =
        explicitBaseUrl ?: hostOverrides[entryRegion] ?: doc?.regions?.get(entryRegion)?.host ?: baseUrl

    /** URL of [operation] at the entry host, from the copy held now (for builders that cannot suspend). */
    private fun urlNow(doc: DiscoveryDocument?, operation: String, params: Map<String, String>): String {
        val op = doc?.operations?.get(operation) ?: BUILT_IN_OPERATIONS.getValue(operation)
        return entryHostOf(doc) + fillPath(op.path, params)
    }

    /** Releases background resources held for in-flight refresh coordination. */
    public fun close() {
        refreshScope.cancel()
        discovery.close()
    }

    /**
     * Sends [operation] (method and path from the discovery document) with the publishable key to
     * [host] (`null`: the entry host).
     */
    private suspend fun <T> post(
        operation: String,
        body: String?,
        host: String? = null,
        emptyValue: T? = null,
        params: Map<String, String> = emptyMap(),
        decode: (String) -> T,
    ): T {
        val op = resolve(operation, params)
        return http.send(
            url = "${host ?: entryHost()}${op.path}",
            headers = mapOf("X-Fox-Publishable-Key" to key),
            body = body,
            method = op.method,
            emptyValue = emptyValue,
            decode = decode,
        )
    }

    private suspend fun postStatus(operation: String, body: String?, host: String?, default: String): StatusResult =
        post(operation, body, host, StatusResult(default)) { json.decodeFromString<StatusResult>(it) }

    private fun decodeStatus(text: String): StatusResult = json.decodeFromString<StatusResult>(text)

    /** The host of the region a token names (`prt_tr_…`, `fit_eu_…`), or the entry host. */
    private suspend fun hostOfToken(token: String, prefix: String): String {
        val m = TOKEN_REGION_PATTERN.find(token) ?: return entryHost()
        return if (m.groupValues[1] == prefix) hostOf(m.groupValues[2]) else entryHost()
    }

    /**
     * The region the signed-in account lives in: the user's `region`, else the `rgn` claim of
     * the access token, else the region in the user id (`usr_tr_…`). `null` when none names one.
     */
    private fun accountRegion(s: StoredSession): String? {
        if (s.user.region.isNotBlank()) return s.user.region.uppercase()
        rgnOfToken(s.accessToken)?.let { return it }
        return Regex("^usr_([a-z]{2})_").find(s.user.id)?.groupValues?.get(1)?.uppercase()
    }

    /** The `rgn` claim of a JWT (read, not verified); `null` when it has none. */
    private fun rgnOfToken(token: String): String? {
        val part = token.split('.').getOrNull(1) ?: return null
        return runCatching {
            val claims = json.parseToJsonElement(String(Base64.getUrlDecoder().decode(part.trimEnd('='))))
            ((claims as? JsonObject)?.get("rgn") as? JsonPrimitive)?.takeIf { it.isString }?.content
        }.getOrNull()?.takeIf { it.isNotBlank() }?.uppercase()
    }

    /** The host to retry at for a 409 `wrong_region` answer, or `null`. */
    private fun wrongRegionHost(e: FoxLoginError): String? {
        val other = e.details["host"] as? String
        if (e.code != "wrong_region" || other.isNullOrEmpty()) return null
        return hostOverrides[e.details["region"]?.toString()?.uppercase()] ?: other.trimEnd('/')
    }

    private fun profileOrThrow(profile: Map<String, Any?>?) {
        val phone = profile?.get("phone")
        if (phone is String && phone.isNotBlank() && normalizePhone(phone) == null) throw invalidPhone()
    }

    // ---- Sign-up in steps (contract 0.10) ----

    /**
     * Sign-up in steps, step 1: emails a code to [email]. Always resolves to `verification_sent`,
     * also when the address already has an account. The request goes to the region of
     * [country] (an ISO 3166-1 alpha-2 code) and follows one `wrong_region` answer. A malformed
     * [email] throws `invalid_email` (status 0) before anything is sent.
     */
    public suspend fun startSignUp(email: String, country: String): StatusResult {
        if (!isValidEmail(email)) {
            throw FoxLoginError(
                status = 0,
                code = "invalid_email",
                message = "Enter a valid email address.",
                details = mapOf("field" to "email"),
            )
        }
        val body = buildJsonObject { put("email", email); put("country", country) }.toString()
        var host = signUpHost(country)
        val result =
            try {
                postStatus("client.sign_up.start", body, host, "verification_sent")
            } catch (e: FoxLoginError) {
                host = wrongRegionHost(e) ?: throw e
                postStatus("client.sign_up.start", body, host, "verification_sent")
            }
        emailHosts[email.trim().lowercase()] = host
        return result
    }

    /**
     * Step 2 (optional): is the emailed [code] right? Resolves to `code_valid`; the code stays
     * usable for [completeSignUp]. A wrong code throws [FoxLoginError].
     */
    public suspend fun checkSignUpCode(email: String, code: String): StatusResult {
        val body = buildJsonObject { put("email", email); put("code", code) }.toString()
        return postStatus("client.sign_up.code", body, hostForEmail(email), "code_valid")
    }

    /**
     * Step 3: creates the account with the [code], the [password] and optionally the [name] and
     * the values of the application's user fields ([profile]), and signs in. A `phone` in
     * [profile] that is not an international number throws `invalid_field` (status 0) before
     * anything is sent.
     */
    public suspend fun completeSignUp(
        email: String,
        code: String,
        password: String,
        name: String? = null,
        profile: Map<String, Any?>? = null,
    ): SignInResult {
        profileOrThrow(profile)
        val body =
            buildJsonObject {
                put("email", email)
                put("code", code)
                put("password", password)
                if (name != null) put("name", name)
                if (profile != null) put("profile", toJsonElement(profile))
            }.toString()
        return completeSignIn("client.sign_up.complete", body, hostForEmail(email))
    }

    // ---- Password reset by link ----

    /** Whether the token of a password reset link (`prt_…`) is still usable: resolves to `valid`. */
    public suspend fun checkPasswordResetLink(token: String): StatusResult {
        val body = buildJsonObject { put("token", token) }.toString()
        return postStatus("client.password_reset.link.check", body, hostOfToken(token, "prt"), "valid")
    }

    /** Sets the new [password] with the token of a reset link, ends all other sessions and signs in. */
    public suspend fun confirmPasswordResetLink(token: String, password: String): SignInResult {
        val body = buildJsonObject { put("token", token); put("password", password) }.toString()
        return completeSignIn("client.password_reset.link.confirm", body, hostOfToken(token, "prt"))
    }

    // ---- Step-up ----

    /**
     * The signed-in user confirms it is them, with their [password] or a second-factor [code]
     * (TOTP, recovery or SMS; give exactly one). The stored access token is replaced with a
     * fresh one whose `auth_time` (and `mfa_time` for a code) is now; the refresh token stays.
     * Call it when your backend answers `step_up_required`, then send the request again. Both or
     * neither throws `invalid_field` (status 0) before anything is sent.
     */
    public suspend fun stepUp(password: String? = null, code: String? = null): StepUpResult {
        val hasPassword = !password.isNullOrEmpty()
        val hasCode = !code.isNullOrEmpty()
        if (hasPassword == hasCode) {
            throw FoxLoginError(
                status = 0,
                code = "invalid_field",
                message = "Give the password or a code, not both.",
                details = mapOf("field" to if (hasPassword) "code" else "password"),
            )
        }
        val body =
            buildJsonObject {
                if (hasPassword) put("password", password) else put("code", code)
            }.toString()
        val r = authed("client.step_up", body) { json.decodeFromString<StepUpResponse>(it) }
        val current = session
        if (current != null && !r.accessToken.isNullOrEmpty()) {
            val stored =
                current.copy(
                    accessToken = r.accessToken,
                    expiresAtEpochMillis = System.currentTimeMillis() + r.expiresIn * 1000,
                    sessionId = r.sessionId?.takeIf { it.isNotEmpty() } ?: current.sessionId,
                )
            session = stored
            storage.set(storageKey, json.encodeToString(stored))
        }
        return StepUpResult(authTime = r.authTime, amr = r.amr, mfa = r.mfa)
    }

    // ---- Invitations ----

    /**
     * What an invitation link (`fit_…` token) invites to: the application, the email, the
     * country, the fields to fill in and whether a password is needed. Sent to the region the
     * token names (following one `wrong_region` answer).
     */
    public suspend fun lookupInvitation(token: String): InvitationInfo {
        val body = buildJsonObject { put("token", token) }.toString()
        val decode: (String) -> InvitationInfo = { json.decodeFromString<InvitationInfo>(it) }
        val host = hostOfToken(token, "fit")
        return try {
            post("client.invitations.lookup", body, host, decode = decode)
        } catch (e: FoxLoginError) {
            post("client.invitations.lookup", body, wrongRegionHost(e) ?: throw e, decode = decode)
        }
    }

    /**
     * Accepts an invitation: creates the account (the email is already verified) and signs in.
     * [password] when [InvitationInfo.password] asks for one. A malformed `phone` in [profile]
     * throws `invalid_field` (status 0) before anything is sent.
     */
    public suspend fun acceptInvitation(
        token: String,
        password: String? = null,
        name: String? = null,
        profile: Map<String, Any?>? = null,
    ): SignInResult {
        profileOrThrow(profile)
        val body =
            buildJsonObject {
                put("token", token)
                if (password != null) put("password", password)
                if (name != null) put("name", name)
                if (profile != null) put("profile", toJsonElement(profile))
            }.toString()
        val host = hostOfToken(token, "fit")
        return try {
            completeSignIn("client.invitations.accept", body, host)
        } catch (e: FoxLoginError) {
            completeSignIn("client.invitations.accept", body, wrongRegionHost(e) ?: throw e)
        }
    }

    // ---- Magic link ----

    /**
     * Emails a sign-in link to [email]. [redirectUri] is the page or app link of yours the link
     * returns to (one of the application's redirect URLs), with `fox_magic` and `fox_region` in
     * the query: [handleRedirect] signs in there. Always resolves to `link_sent`.
     */
    public suspend fun sendMagicLink(email: String, redirectUri: String): StatusResult {
        val body = buildJsonObject { put("email", email); put("redirect_uri", redirectUri) }.toString()
        return postStatus("client.sign_in.magic_link", body, hostForEmail(email), "link_sent")
    }

    /**
     * Signs in with the token of a magic link (`fox_magic`), at the region the link names
     * (`fox_region`; `null` uses the entry host). There is no state check: the link may be opened
     * on another device than the one that asked for it.
     */
    public suspend fun signInWithMagicLink(token: String, region: String? = null): SignInResult {
        val body = buildJsonObject { put("token", token) }.toString()
        val host = if (region.isNullOrBlank()) null else hostOf(region)
        return completeSignIn("client.sign_in.magic_link.verify", body, host)
    }

    // ---- SMS two-factor ----

    /**
     * Texts the code during a sign-in that returned [SignInResult.MfaRequired] with `sms` in its
     * factors. Then call [verifyMfa] with factor `sms`.
     */
    public suspend fun sendMfaSmsCode(mfaToken: String): StatusResult {
        val body = buildJsonObject { put("mfa_token", mfaToken) }.toString()
        return postStatus("client.sign_in.mfa.sms", body, mfaHosts[mfaToken], "code_sent")
    }

    /**
     * Starts SMS two-factor setup: texts a code to [phone]. For the signed-in user, or with
     * [mfaToken] from [SignInResult.MfaSetupRequired]. A malformed number throws `invalid_field`
     * (status 0) before anything is sent.
     */
    public suspend fun setupSmsMfa(phone: String, mfaToken: String? = null): StatusResult {
        val normalized = normalizePhone(phone) ?: throw invalidPhone()
        return mfaCall("client.mfa.sms.setup", mapOf("phone" to normalized), mfaToken, StatusResult("code_sent"), ::decodeStatus)
    }

    /**
     * Turns SMS two-factor on with the texted [code]. With [mfaToken] the waiting sign-in
     * finishes too: the session is stored and [SmsMfaEnabled.user] is the signed-in user.
     */
    public suspend fun enableSmsMfa(code: String, mfaToken: String? = null): SmsMfaEnabled {
        val r = mfaCall("client.mfa.sms.enable", mapOf("code" to code), mfaToken) { json.decodeFromString<SmsEnableResponse>(it) }
        var user: User? = null
        if (mfaToken != null && r.user != null && r.accessToken != null) {
            val host = mfaHosts[mfaToken] ?: entryHost()
            mfaHosts.remove(mfaToken)
            val tokens =
                TokenPair(
                    sessionId = r.sessionId ?: "",
                    accessToken = r.accessToken,
                    refreshToken = requireNotNull(r.refreshToken),
                    tokenType = r.tokenType ?: "Bearer",
                    expiresIn = requireNotNull(r.expiresIn),
                )
            save(r.user, tokens, host)
            user = r.user
        }
        return SmsMfaEnabled(phone = r.phone ?: "", user = user)
    }

    /** Texts a code to the signed-in user's two-factor phone (to remove the factor, or for [stepUp]). */
    public suspend fun sendSmsMfaCode(): StatusResult =
        mfaCall("client.mfa.sms.send", emptyMap(), null, StatusResult("code_sent"), ::decodeStatus)

    /** Turns SMS two-factor off for the signed-in user; needs a current [code]. */
    public suspend fun removeSmsMfa(code: String) {
        mfaCall<Unit>("client.mfa.sms.remove", mapOf("code" to code), null) { }
    }

    // ---- Passkeys ----
    // This SDK runs on the JVM and on Android and has no WebAuthn prompt of its own: hand
    // PasskeyChallenge.optionsJson to the platform (Android Credential Manager) and pass the
    // credential JSON it returns.

    /** Step 1 of the signed-in user adding a passkey: the creation options. */
    public suspend fun startPasskeyRegistration(): PasskeyChallenge =
        authed("client.passkeys.register.start", null) { json.decodeFromString<PasskeyChallenge>(it) }

    /** Step 2: the authenticator's answer ([credential]). [name] `null` lets the server name it. Returns the new passkey. */
    public suspend fun finishPasskeyRegistration(passkeyToken: String, credential: JsonElement, name: String? = null): Passkey {
        val body =
            buildJsonObject {
                put("passkey_token", passkeyToken)
                put("credential", credential)
                if (!name.isNullOrEmpty()) put("name", name)
            }.toString()
        return authed("client.passkeys.register.finish", body) { json.decodeFromString<Passkey>(it) }
    }

    /** [finishPasskeyRegistration] with the credential as JSON text (Android's `registrationResponseJson`). */
    public suspend fun finishPasskeyRegistration(passkeyToken: String, credentialJson: String, name: String? = null): Passkey =
        finishPasskeyRegistration(passkeyToken, parseCredential(credentialJson), name)

    /** The signed-in user's passkeys. */
    public suspend fun listPasskeys(): List<Passkey> =
        authed("client.passkeys.list", null, PasskeyList()) { json.decodeFromString<PasskeyList>(it) }.data

    /** Renames one of the signed-in user's passkeys. */
    public suspend fun renamePasskey(id: String, name: String): Passkey {
        val body = buildJsonObject { put("name", name) }.toString()
        return authed("client.passkeys.update", body, params = mapOf("passkey_id" to id)) { json.decodeFromString<Passkey>(it) }
    }

    /** Removes one of the signed-in user's passkeys. */
    public suspend fun deletePasskey(id: String) {
        authed<Unit>("client.passkeys.delete", null, params = mapOf("passkey_id" to id)) { }
    }

    /** Starts a sign-in with a passkey, with no email typed: the request options. */
    public suspend fun startPasskeySignIn(): PasskeyChallenge =
        post("client.sign_in.passkey", null) { json.decodeFromString<PasskeyChallenge>(it) }

    /** Sends the authenticator's answer and signs the user in. */
    public suspend fun finishPasskeySignIn(passkeyToken: String, credential: JsonElement): SignInResult {
        val body = buildJsonObject { put("passkey_token", passkeyToken); put("credential", credential) }.toString()
        return completeSignIn("client.sign_in.passkey.verify", body)
    }

    /** [finishPasskeySignIn] with the credential as JSON text (Android's `authenticationResponseJson`). */
    public suspend fun finishPasskeySignIn(passkeyToken: String, credentialJson: String): SignInResult =
        finishPasskeySignIn(passkeyToken, parseCredential(credentialJson))

    /**
     * The request options for the user's passkey during a sign-in that returned
     * [SignInResult.MfaRequired] with `passkey` in its factors.
     */
    public suspend fun startPasskeyMfa(mfaToken: String): PasskeyChallenge {
        val body = buildJsonObject { put("mfa_token", mfaToken) }.toString()
        return post("client.sign_in.mfa.passkey", body, mfaHosts[mfaToken]) { json.decodeFromString<PasskeyChallenge>(it) }
    }

    /** Uses the passkey as the second factor: finishes the sign-in, stores the session and returns the user. */
    public suspend fun finishPasskeyMfa(mfaToken: String, passkeyToken: String, credential: JsonElement): User {
        val body =
            buildJsonObject {
                put("mfa_token", mfaToken)
                put("passkey_token", passkeyToken)
                put("credential", credential)
            }.toString()
        val host = mfaHosts[mfaToken] ?: entryHost()
        val s = post("client.sign_in.mfa.passkey.verify", body, host) { json.decodeFromString<Session>(it) }
        mfaHosts.remove(mfaToken)
        save(s.user, s.toTokenPair(), host)
        return s.user
    }

    /** [finishPasskeyMfa] with the credential as JSON text. */
    public suspend fun finishPasskeyMfa(mfaToken: String, passkeyToken: String, credentialJson: String): User =
        finishPasskeyMfa(mfaToken, passkeyToken, parseCredential(credentialJson))

    private fun parseCredential(text: String): JsonElement =
        try {
            json.parseToJsonElement(text)
        } catch (e: kotlinx.serialization.SerializationException) {
            throw FoxLoginError(
                status = 0,
                code = "invalid_field",
                message = "credential: the authenticator's answer must be JSON.",
                details = mapOf("field" to "credential"),
            )
        }

    // ---- Hosted pages ----

    /**
     * The URL of a page Fox Login hosts for the application; open it in a browser (a Custom Tab
     * on Android). [page] is `sign-in`, `sign-up` or `reset-password`; [locale] `en`, `tr` or
     * `de` (`null` leaves it out). Keep [state] (required) and the PKCE verifier from
     * [createPkce]; the page returns to [redirectUri] with `code`, `state` and `fox_region` for
     * [handleHostedRedirect].
     */
    public fun hostedSignInUrl(
        redirectUri: String,
        state: String,
        codeChallenge: String,
        page: String = "sign-in",
        locale: String? = null,
    ): String {
        if (page !in HOSTED_PAGES) {
            throw FoxLoginError(
                status = 0,
                code = "invalid_field",
                message = "page must be sign-in, sign-up or reset-password.",
                details = mapOf("field" to "page"),
            )
        }
        if (state.isEmpty()) {
            throw FoxLoginError(status = 0, code = "invalid_state", message = "state is required: keep it and compare it on return.")
        }
        val operation =
            when (page) {
                "sign-up" -> "hosted.sign_up"
                "reset-password" -> "hosted.reset_password"
                else -> "hosted.sign_in"
            }
        val url =
            urlNow(discovery.peek(), operation, emptyMap()).toHttpUrl().newBuilder()
                .addQueryParameter("publishable_key", key)
                .addQueryParameter("redirect_uri", redirectUri)
                .addQueryParameter("state", state)
                .addQueryParameter("code_challenge", codeChallenge)
                .addQueryParameter("code_challenge_method", "S256")
        if (!locale.isNullOrEmpty()) url.addQueryParameter("locale", locale)
        return url.build().toString()
    }

    /**
     * Exchanges the [code] a hosted page returned for a session, at the region in `fox_region`
     * ([region]; `null` uses the entry host). A refusal is `invalid_grant` (400) with
     * `details["reason"]`.
     */
    public suspend fun exchangeHostedCode(code: String, codeVerifier: String, redirectUri: String, region: String? = null): SignInResult {
        val body =
            buildJsonObject {
                put("code", code)
                put("code_verifier", codeVerifier)
                put("redirect_uri", redirectUri)
            }.toString()
        val host = if (region.isNullOrBlank()) null else hostOf(region)
        return completeSignIn("client.hosted.token", body, host)
    }

    /**
     * Call with the full [url] a hosted page returned to and what you kept. Returns `null` when
     * the URL carries no `code`; throws `invalid_state` (400) unless its `state` is [state];
     * otherwise exchanges the code at `fox_region` and signs the user in.
     */
    public suspend fun handleHostedRedirect(url: String, state: String, codeVerifier: String, redirectUri: String): SignInResult? {
        val q = queryOf(url)
        val code = q["code"]?.takeIf { it.isNotEmpty() } ?: return null
        val returned = q["state"]
        if (state.isEmpty() || returned == null ||
            !MessageDigest.isEqual(returned.toByteArray(Charsets.UTF_8), state.toByteArray(Charsets.UTF_8))
        ) {
            throw FoxLoginError(status = 400, code = "invalid_state", message = "The sign-in did not start in this app. Start again.")
        }
        return exchangeHostedCode(code, codeVerifier, redirectUri, q["fox_region"])
    }

    /**
     * The URL of the hosted sign-out page for the current session, at the user's region; `null`
     * when nobody is signed in or the stored session has no id (sessions stored before 0.10.0).
     */
    public suspend fun hostedSignOutUrl(redirectUri: String, state: String? = null, locale: String? = null): String? {
        ensureLoaded()
        val s = session ?: return null
        val sessionId = s.sessionId?.takeIf { it.isNotEmpty() } ?: return null
        val url =
            "${sessionHost()}${resolve("hosted.sign_out").path}".toHttpUrl().newBuilder()
                .addQueryParameter("publishable_key", key)
                .addQueryParameter("redirect_uri", redirectUri)
                .addQueryParameter("session_id", sessionId)
        if (!state.isNullOrEmpty()) url.addQueryParameter("state", state)
        if (!locale.isNullOrEmpty()) url.addQueryParameter("locale", locale)
        return url.build().toString()
    }

    public companion object {
        /** A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages. */
        @JvmStatic
        public fun createPkce(): Pkce {
            val bytes = ByteArray(32)
            RANDOM.nextBytes(bytes)
            val b64 = Base64.getUrlEncoder().withoutPadding()
            val verifier = b64.encodeToString(bytes)
            val challenge = b64.encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
            return Pkce(verifier, challenge)
        }
    }
}

/** Query parameters of a URL (first value of each name, decoded); empty when it has none. */
private fun queryOf(url: String): Map<String, String> {
    val query = runCatching { URI(url).rawQuery }.getOrNull() ?: return emptyMap()
    val out = LinkedHashMap<String, String>()
    for (pair in query.split('&')) {
        if (pair.isEmpty()) continue
        val i = pair.indexOf('=')
        val k = URLDecoder.decode(if (i < 0) pair else pair.substring(0, i), "UTF-8")
        val v = if (i < 0) "" else URLDecoder.decode(pair.substring(i + 1), "UTF-8")
        out.putIfAbsent(k, v)
    }
    return out
}

private fun unknownOperation(id: String): FoxLoginError =
    FoxLoginError(status = 0, code = "unknown_operation", message = "No operation named $id in the discovery document or this SDK.")

private fun notCallable(id: String, server: String): FoxLoginError =
    FoxLoginError(
        status = 0,
        code = "operation_not_callable",
        message = "$id is served by the $server server; this client calls only end-user (region) operations.",
    )

/** [value] percent-encoded as one path segment: only `A-Z a-z 0-9 - . _ ~` stay as they are. */
internal fun encodePathSegment(value: String): String {
    val out = StringBuilder()
    for (b in value.toByteArray(Charsets.UTF_8)) {
        val c = b.toInt() and 0xff
        val ch = c.toChar()
        if (ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch == '-' || ch == '.' || ch == '_' || ch == '~') {
            out.append(ch)
        } else {
            out.append('%').append("0123456789ABCDEF"[c shr 4]).append("0123456789ABCDEF"[c and 15])
        }
    }
    return out.toString()
}

private val PLACEHOLDER = Regex("\\{([^}/]+)\\}")

/** [template] with every `{name}` replaced by the encoded value of [params]; a missing one throws `invalid_request`. */
internal fun fillPath(template: String, params: Map<String, String>): String =
    PLACEHOLDER.replace(template) { m ->
        val name = m.groupValues[1]
        val value =
            params[name]
                ?: throw FoxLoginError(status = 0, code = "invalid_request", message = "The path parameter $name is missing.")
        encodePathSegment(value)
    }

/** `?k=v&…` with every name and value percent-encoded; empty for no parameters. */
internal fun queryString(query: Map<String, String>): String =
    if (query.isEmpty()) "" else query.entries.joinToString("&", prefix = "?") { (k, v) -> "${encodePathSegment(k)}=${encodePathSegment(v)}" }
