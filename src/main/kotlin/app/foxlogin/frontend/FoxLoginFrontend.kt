package app.foxlogin.frontend

import app.foxlogin.AppConfig
import app.foxlogin.AuthState
import app.foxlogin.Availability
import app.foxlogin.BUILT_IN_OPERATIONS
import app.foxlogin.CodeSentResult
import app.foxlogin.Discovery
import app.foxlogin.DiscoveryDocument
import app.foxlogin.DiscoveryOperation
import app.foxlogin.FoxLoginError
import app.foxlogin.HostPolicy
import app.foxlogin.HttpSupport
import app.foxlogin.IpCheck
import app.foxlogin.LocateResponse
import app.foxlogin.LocateResult
import app.foxlogin.MemorySessionStorage
import app.foxlogin.RequirementDetails
import app.foxlogin.Session
import app.foxlogin.SessionStorage
import app.foxlogin.SignInMethods
import app.foxlogin.SignInResponse
import app.foxlogin.SignInResult
import app.foxlogin.SignUpResult
import app.foxlogin.StatusResult
import app.foxlogin.TOKEN_REGION_PATTERN
import app.foxlogin.TokenPair
import app.foxlogin.User
import app.foxlogin.discoveryDocumentUrl
import app.foxlogin.envBaseUrl
import app.foxlogin.fillPath
import app.foxlogin.identifierKind
import app.foxlogin.isValidEmail
import app.foxlogin.json
import app.foxlogin.keyRegion
import app.foxlogin.normalizePhone
import app.foxlogin.notCallable
import app.foxlogin.queryString
import app.foxlogin.toJsonElement
import app.foxlogin.unknownOperation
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
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.OkHttpClient
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.cancellation.CancellationException

/** The session kept in [SessionStorage]. Internal: the storage format, not API. */
@Serializable
internal data class StoredSession(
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
 * The frontend core of Fox Login (publishable key; Android and JVM apps): configuration,
 * sign-up (one call and in steps), password and email-code sign-in, password reset (code and
 * link), the second sign-in step with a code ([verifyMfa]), tokens and refresh, profile,
 * sign-out, [locate] / [checkAvailability] / [checkIp], the discovery document and [request]
 * (also for the user's own sessions: `client.sessions.list`, ...). One instance per application.
 *
 * ```kotlin
 * import app.foxlogin.frontend.FoxLoginFrontend
 *
 * val fox = FoxLoginFrontend(publishableKey = "pk_live_eu_...")
 * fox.signUp(email = "a@b.com", password = "secret", country = "TR")
 * fox.verifySignUp(email = "a@b.com", code = "123456")
 * val token = fox.getToken() // send to your backend as a Bearer token
 * ```
 *
 * Every other feature is a package of extension functions on this class, imported only when
 * used, so R8 / ProGuard drop the ones an app does not import: `app.foxlogin.frontend.social`
 * (Google, Microsoft, GitHub, Apple), `.magiclink`, `.passkeys`, `.mfa` (TOTP, SMS second
 * factor, step-up), `.sms` (SMS sign-in), `.hosted`, `.invitations`. [app.foxlogin.FoxLoginClient]
 * is this class with every feature as a member.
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
public open class FoxLoginFrontend(
    publishableKey: String,
    baseUrl: String? = null,
    internal val storage: SessionStorage = MemorySessionStorage(),
    httpClient: OkHttpClient = OkHttpClient(),
    regionHosts: Map<String, String> = emptyMap(),
    discoveryUrl: String? = null,
    allowedHosts: List<String> = emptyList(),
) {
    internal val key: String = publishableKey

    /** The entry host the developer set, if any; it wins over the discovery document. */
    private val explicitBaseUrl: String? = baseUrl?.trimEnd('/')

    /** The entry region host, from the publishable key, e.g. `https://eu.auth.foxlogin.app`. */
    public val baseUrl: String =
        (baseUrl ?: "https://${keyRegion(publishableKey)}.auth.foxlogin.app").trimEnd('/')

    private val hostOverrides: Map<String, String> =
        regionHosts.entries.associate { (k, v) -> k.uppercase() to v.trimEnd('/') }

    /** The region of the publishable key (`EU` for `pk_live_eu_…`). */
    private val entryRegion: String =
        Regex("^pk_(?:live|test)_([a-z]{2})_").find(publishableKey)?.groupValues?.get(1)?.uppercase() ?: ""

    private val configLock = Mutex()

    @Volatile private var config: AppConfig? = null

    /** Email → host of its region (from sign-up or `locate`), so codes are checked where they were sent. */
    private val emailHosts = ConcurrentHashMap<String, String>()
    internal val mfaHosts = ConcurrentHashMap<String, String>()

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
    internal val storageKey: String = "foxlogin:${publishableKey.take(24)}"

    private val loadLock = Mutex()

    @Volatile private var loaded = false

    @Volatile internal var session: StoredSession? = null

    private val refreshLock = Mutex()
    private val refreshScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var refreshJob: Deferred<String?>? = null

    private val _authState = MutableStateFlow<AuthState>(AuthState.SignedOut)

    /** Current authentication state. Updated on sign-in, sign-up verification, refresh and sign-out. */
    public val authState: StateFlow<AuthState> = _authState.asStateFlow()

    internal suspend fun ensureLoaded() {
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

    internal suspend fun save(user: User, tokens: TokenPair, host: String? = null) {
        // A restricted (requirements) token is never stored as a signed-in session.
        val req = reqOfToken(tokens.accessToken)
        if (req.isNotEmpty()) {
            requirementsHosts[tokens.accessToken] = host ?: session?.host ?: entryHost()
            throw FoxLoginError(
                status = 403,
                code = "requirements_pending",
                message = "This sign-in still has requirements to meet.",
                details = mapOf("requirements" to req, "requirements_token" to tokens.accessToken),
            )
        }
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

    /** Replaces the stored session (feature packages: step-up's fresh access token). */
    internal suspend fun storeSession(stored: StoredSession) {
        session = stored
        storage.set(storageKey, json.encodeToString(stored))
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
    internal suspend fun hostOf(region: String): String {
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
    internal suspend fun hostForEmail(email: String): String {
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
     * The region host where a sign-in [identifier] (what the user typed in the sign-in box)
     * signs in, located once and cached. Read like the server reads it ([identifierKind] with
     * the application's `default_calling_code`): an email, a phone number, or a username (by
     * `email` when the application has neither username sign-in nor identifier settings, like
     * older servers). Falls back to the entry host.
     */
    public suspend fun hostForIdentifier(identifier: String): String {
        val cfg = configOrNull()
        val (kind, value) = identifierKind(identifier, cfg?.identifiers?.defaultCallingCode)
        return when (kind) {
            "email" -> hostForEmail(value)
            "phone" -> hostForPhone(value)
            else ->
                if (cfg?.signIn?.username == true || (cfg?.identifiers?.username ?: "off") != "off") hostForUsername(value)
                else hostForEmail(identifier)
        }
    }

    /** Host for a body that names exactly one of [email], [phone] or [identifier]. */
    private suspend fun hostForChannel(email: String?, phone: String?, identifier: String?): String =
        when {
            email != null -> hostForEmail(email)
            phone != null -> hostForPhone(phone)
            identifier != null -> hostForIdentifier(identifier)
            else -> entryHost()
        }

    /**
     * The region of a user (`POST /v1/client/locate`), by exactly one of [email], [phone],
     * [username] or [identifier] (what the user typed in the sign-in box; the server reads it).
     * Fox Login answers without telling whether the account exists. The sign-in methods locate
     * on their own; this is for apps that route other calls themselves.
     */
    public suspend fun locate(
        email: String? = null,
        phone: String? = null,
        username: String? = null,
        identifier: String? = null,
    ): LocateResult {
        val given =
            listOfNotNull(
                email?.let { "email" to it },
                phone?.let { "phone" to it },
                username?.let { "username" to it },
                identifier?.let { "identifier" to it },
            )
        if (given.size != 1) {
            throw FoxLoginError(status = 0, code = "invalid_field", message = "Pass exactly one of email, phone, username or identifier.")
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
    internal suspend fun hostForPhone(phone: String): String {
        return locatedHost("phone:${normalizePhone(phone) ?: phone.trim()}", "phone", phone)
    }

    /**
     * Host of the region the signed-in account lives in: every call after sign-in (refresh,
     * sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes there, whichever
     * host the sign-in went to. The entry host when signed out.
     */
    internal suspend fun sessionHost(): String {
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
     * Creates an account with any of [email], [phone] (international, e.g. `+905321234567`)
     * and [username], as the application's identifier settings allow ([AppConfig.identifiers]).
     * With an email or a phone a code is sent (to the email when given, else by SMS) and the
     * result is `verification_sent` with its [SignUpResult.channel], also when the value already
     * has an account; finish with [verifySignUp]. With only a username the account is created
     * at once and [SignUpResult.result] holds the sign-in outcome (the session is stored when
     * signed in). [password] may be left out when the application signs in without one.
     * [country] must be an ISO 3166-1 alpha-2 code; the user is stored in that country's
     * region and the request goes there. [profile] holds the values of the application's user
     * fields (see [getAppConfig]). Users can no longer pick labels at sign-up.
     *
     * A malformed [email] throws [FoxLoginError] `invalid_email`, a [phone] (or a `phone` in
     * [profile]) that is not an international number throws `invalid_field`, and no identifier
     * at all throws `missing_identifier` (all with status 0, before anything is sent).
     */
    public suspend fun signUp(
        email: String? = null,
        password: String? = null,
        country: String,
        name: String? = null,
        profile: Map<String, Any?>? = null,
        phone: String? = null,
        username: String? = null,
    ): SignUpResult {
        if (email != null && !isValidEmail(email)) {
            throw FoxLoginError(
                status = 0,
                code = "invalid_email",
                message = "Enter a valid email address.",
                details = mapOf("field" to "email"),
            )
        }
        if (phone != null && normalizePhone(phone) == null) throw invalidPhone()
        if (email == null && phone == null && username == null) throw missingIdentifier()
        profileOrThrow(profile)
        val body =
            buildJsonObject {
                if (email != null) put("email", email)
                if (phone != null) put("phone", normalizePhone(phone))
                if (username != null) put("username", username)
                if (password != null) put("password", password)
                put("country", country)
                if (name != null) put("name", name)
                if (profile != null) put("profile", toJsonElement(profile))
            }.toString()
        var host = signUpHost(country)
        val answer =
            try {
                post("client.sign_up", body, host) { json.decodeFromString<SignInResponse>(it) }
            } catch (e: FoxLoginError) {
                val other = e.details["host"] as? String
                if (e.code != "wrong_region" || other == null) throw e
                host = hostOverrides[e.details["region"]?.toString()?.uppercase()] ?: other.trimEnd('/')
                post("client.sign_up", body, host) { json.decodeFromString<SignInResponse>(it) }
            }
        if (email != null) emailHosts[email.trim().lowercase()] = host
        if (phone != null) emailHosts["phone:${normalizePhone(phone)}"] = host
        if (username != null) emailHosts["username:${username.trim().lowercase()}"] = host
        if (answer.user == null && answer.mfaToken == null && answer.requirementsToken == null) {
            return SignUpResult(status = answer.status ?: "verification_sent", channel = answer.channel)
        }
        val result = interpretSignIn(answer, host)
        val status =
            when (result) {
                is SignInResult.SignedIn -> "signed_in"
                is SignInResult.MfaRequired -> "mfa_required"
                is SignInResult.MfaSetupRequired -> "mfa_setup_required"
                is SignInResult.Requirements -> "requirements"
            }
        return SignUpResult(status = status, result = result)
    }

    /**
     * Creates a guest account (`POST /v1/client/sign_up/guest`): no email, phone or password;
     * the user gets a random username (`guest-…`) and is signed in. Only when the application
     * has guests on ([IdentifierSettings.guest]); otherwise `403 guest_disabled`.
     */
    public suspend fun signUpAsGuest(country: String, name: String? = null): SignInResult {
        val body =
            buildJsonObject {
                put("country", country)
                if (name != null) put("name", name)
            }.toString()
        var host = signUpHost(country)
        return try {
            completeSignIn("client.sign_up.guest", body, host)
        } catch (e: FoxLoginError) {
            host = wrongRegionHost(e) ?: throw e
            completeSignIn("client.sign_up.guest", body, host)
        }
    }

    /**
     * Completes sign-up with the [code] sent to [email] or [phone] (or the [identifier] the code
     * went to) and stores the resulting session. Give exactly one of them.
     */
    public suspend fun verifySignUp(
        email: String? = null,
        code: String,
        phone: String? = null,
        identifier: String? = null,
    ): SignInResult {
        val body = buildJsonObject { putChannel(email, phone, identifier); put("code", code) }.toString()
        return completeSignIn("client.sign_up.verify", body, hostForChannel(email, phone, identifier))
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
     * Passwordless sign-in with what the user typed in the sign-in box
     * (`POST /v1/client/sign_in/code`): an email gets an emailed code, a phone number an SMS.
     * Always resolves to `code_sent`. Then [signInWithIdentifierCode].
     */
    public suspend fun sendIdentifierSignInCode(identifier: String): CodeSentResult {
        val body = buildJsonObject { put("identifier", identifier) }.toString()
        return post("client.sign_in.code", body, hostForIdentifier(identifier), CodeSentResult()) {
            json.decodeFromString<CodeSentResult>(it)
        }
    }

    /** Signs in with the code from [sendIdentifierSignInCode] and stores the resulting session. */
    public suspend fun signInWithIdentifierCode(identifier: String, code: String): SignInResult {
        val body = buildJsonObject { put("identifier", identifier); put("code", code) }.toString()
        return completeSignIn("client.sign_in.code.verify", body, hostForIdentifier(identifier))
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
     * [startPasswordReset] for what the user typed in the sign-in box: an email works as
     * before, a phone number gets an SMS code. Always resolves to `code_sent`.
     */
    public suspend fun startPasswordResetWithIdentifier(identifier: String, redirectUrl: String? = null): CodeSentResult {
        val body =
            buildJsonObject {
                put("identifier", identifier)
                if (!redirectUrl.isNullOrEmpty()) put("redirect_url", redirectUrl)
            }.toString()
        return post("client.password_reset", body, hostForIdentifier(identifier)) { json.decodeFromString<CodeSentResult>(it) }
    }

    /** [confirmPasswordReset] with the identifier the code went to. */
    public suspend fun confirmPasswordResetWithIdentifier(identifier: String, code: String, password: String): SignInResult {
        val body = buildJsonObject { put("identifier", identifier); put("code", code); put("password", password) }.toString()
        return completeSignIn("client.password_reset.confirm", body, hostForIdentifier(identifier))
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

    /** A 2FA call with the access token, or (during a sign-in) with the setup `mfaToken` in the body. */
    internal suspend fun <T> mfaCall(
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
    internal suspend fun <T> authed(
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
     * [SignInResult.SignedIn] returned), `{"status":"mfa_required"|"mfa_setup_required",
     * "mfa_token"}` (nothing stored, [SignInResult.MfaRequired] / [SignInResult.MfaSetupRequired]
     * returned) or `{"status":"requirements", …}` (nothing stored, [SignInResult.Requirements]).
     */
    internal suspend fun completeSignIn(operation: String, body: String, host: String? = null): SignInResult {
        val at = host ?: entryHost()
        val r = post(operation, body, at) { json.decodeFromString<SignInResponse>(it) }
        return interpretSignIn(r, at)
    }

    /** Hosts where requirements tokens were issued (their session's region). */
    internal val requirementsHosts = ConcurrentHashMap<String, String>()

    /** Turns a sign-in-shaped answer into a [SignInResult]; stores a full session only. */
    internal suspend fun interpretSignIn(r: SignInResponse, at: String): SignInResult {
        if (r.status == "requirements" || r.requirementsToken != null) {
            // A restricted session: never stored as signed in.
            val token = r.requirementsToken ?: requireNotNull(r.accessToken)
            val host = r.user?.region?.takeIf { it.isNotEmpty() }?.let { hostOf(it) } ?: at
            requirementsHosts[token] = host
            return SignInResult.Requirements(
                requirements = r.requirements ?: emptyList(),
                details = r.details ?: RequirementDetails(),
                requirementsToken = token,
                expiresIn = r.expiresIn ?: 0,
                user = r.user,
            )
        }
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

    /**
     * The signed-in user, fresh from the server, with their profile. With a [requirementsToken]
     * (from [SignInResult.Requirements]) the restricted session's user is read instead and
     * nothing is stored.
     */
    public suspend fun getProfile(requirementsToken: String? = null): User {
        if (requirementsToken != null) {
            return restricted("client.profile.get", null, requirementsToken) { json.decodeFromString<User>(it) }
        }
        val token = getToken() ?: throw signedOut()
        val user =
            atAccount("client.profile.get", authHeaders(token), null) {
                json.decodeFromString<User>(it)
            }
        updateStoredUser(user)
        return user
    }

    /**
     * Finishes a [SignInResult.Requirements] sign-in once the user has met what it asked for
     * (`POST /v1/client/requirements/complete` with the [requirementsToken]): signs in and
     * stores the session, or returns [SignInResult.MfaSetupRequired] or a new
     * [SignInResult.Requirements] when something is still owed.
     */
    public suspend fun completeRequirements(requirementsToken: String): SignInResult {
        val host = requirementsHosts[requirementsToken] ?: entryHost()
        val op = resolve("client.requirements.complete")
        val answer =
            try {
                http.send(
                    "$host${op.path}",
                    mapOf("X-Fox-Publishable-Key" to key, "Authorization" to "Bearer $requirementsToken"),
                    null,
                    op.method,
                ) { json.decodeFromString<SignInResponse>(it) }
            } catch (e: FoxLoginError) {
                if (e.code != "requirements_pending") throw e
                // Still owed: the same restricted token keeps working.
                @Suppress("UNCHECKED_CAST")
                val list = (e.details["requirements"] as? List<Any?>)?.map { it.toString() } ?: emptyList()
                val details =
                    (e.details["details"] as? Map<*, *>)?.let {
                        runCatching { json.decodeFromJsonElement(RequirementDetails.serializer(), toJsonElement(it)) }.getOrNull()
                    } ?: RequirementDetails()
                return SignInResult.Requirements(list, details, requirementsToken, 0)
            }
        requirementsHosts.remove(requirementsToken)
        return interpretSignIn(answer, host)
    }

    /**
     * A call with a restricted (requirements) session's [requirementsToken], at the host the
     * token was issued by. Nothing is stored.
     */
    internal suspend fun <T> restricted(
        operation: String,
        body: String?,
        requirementsToken: String,
        params: Map<String, String> = emptyMap(),
        emptyValue: T? = null,
        decode: (String) -> T,
    ): T {
        val op = resolve(operation, params)
        val host = requirementsHosts[requirementsToken] ?: entryHost()
        return http.send("$host${op.path}", authHeaders(requirementsToken), body, op.method, emptyValue, decode)
    }

    /**
     * A call for the signed-in user ([authed]), or for a restricted session when
     * [requirementsToken] is given ([restricted]).
     */
    internal suspend fun <T> bearerCall(
        operation: String,
        body: String?,
        requirementsToken: String? = null,
        params: Map<String, String> = emptyMap(),
        emptyValue: T? = null,
        decode: (String) -> T,
    ): T =
        if (requirementsToken != null) restricted(operation, body, requirementsToken, params, emptyValue, decode)
        else authed(operation, body, emptyValue, params, decode)

    /**
     * The signed-in user changes their own details: [name] and the application's user fields
     * marked "user can edit" in [profile]. Omitted (`null`) arguments are left unchanged; an
     * empty [name] or a `null`/empty field value in [profile] removes the value unless the field
     * is required. Errors: `field_not_editable`, `missing_field`, `invalid_field` (400) and
     * `field_taken` (409), with `details["field"]`. Identifiers (`email`, `phone`, `username`)
     * can't be changed here (`409 identifier_change_2fa_required`, `details["field"]`,
     * `details["factors"]` and `details["steps"]`): use the identifier change flow
     * (`app.foxlogin.frontend.identifiers`). With a [requirementsToken] the restricted
     * session's profile is updated (to fill in `data_required` fields) and nothing is stored.
     *
     * ```kotlin
     * fox.updateProfile(name = "Ece", profile = mapOf("username" to "ece"))
     * ```
     */
    public suspend fun updateProfile(
        name: String? = null,
        profile: Map<String, Any?>? = null,
        requirementsToken: String? = null,
    ): User {
        val body =
            buildJsonObject {
                if (name != null) put("name", name)
                if (profile != null) put("profile", toJsonElement(profile))
            }.toString()
        if (requirementsToken != null) {
            return restricted("client.profile.update", body, requirementsToken) { json.decodeFromString<User>(it) }
        }
        val token = getToken() ?: throw signedOut()
        val user =
            atAccount("client.profile.update", authHeaders(token), body) {
                json.decodeFromString<User>(it)
            }
        updateStoredUser(user)
        return user
    }

    internal fun invalidPhone(): FoxLoginError =
        FoxLoginError(
            status = 0,
            code = "invalid_field",
            message = "phone: an international number such as +905321234567.",
            details = mapOf("field" to "phone"),
        )

    private fun authHeaders(token: String): Map<String, String> =
        mapOf("X-Fox-Publishable-Key" to key, "Authorization" to "Bearer $token")

    internal fun signedOut(): FoxLoginError =
        FoxLoginError(status = 401, code = "signed_out", message = "Sign in first.", retryable = false)

    internal suspend fun updateStoredUser(user: User) {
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

    internal class ResolvedOperation(val method: String, val path: String)

    /** Method and path (placeholders filled in) of [operation]. */
    internal suspend fun resolve(operation: String, params: Map<String, String> = emptyMap()): ResolvedOperation {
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
    internal suspend fun entryHost(): String = entryHostOf(discovery.current())

    private fun entryHostOf(doc: DiscoveryDocument?): String =
        explicitBaseUrl ?: hostOverrides[entryRegion] ?: doc?.regions?.get(entryRegion)?.host ?: baseUrl

    /** URL of [operation] at the entry host, from the copy held now (for builders that cannot suspend). */
    internal fun urlNow(doc: DiscoveryDocument?, operation: String, params: Map<String, String>): String {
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
    internal suspend fun <T> post(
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

    internal suspend fun postStatus(operation: String, body: String?, host: String?, default: String): StatusResult =
        post(operation, body, host, StatusResult(default)) { json.decodeFromString<StatusResult>(it) }

    internal fun decodeStatus(text: String): StatusResult = json.decodeFromString<StatusResult>(text)

    /** The host of the region a token names (`prt_tr_…`, `fit_eu_…`), or the entry host. */
    internal suspend fun hostOfToken(token: String, prefix: String): String {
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

    /** The `req` claim of a JWT (read, not verified): the open requirements; empty when none. */
    internal fun reqOfToken(token: String): List<String> {
        val part = token.split('.').getOrNull(1) ?: return emptyList()
        return runCatching {
            val claims = json.parseToJsonElement(String(Base64.getUrlDecoder().decode(part.trimEnd('='))))
            ((claims as? JsonObject)?.get("req") as? kotlinx.serialization.json.JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
        }.getOrNull() ?: emptyList()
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
    internal fun wrongRegionHost(e: FoxLoginError): String? {
        val other = e.details["host"] as? String
        if (e.code != "wrong_region" || other.isNullOrEmpty()) return null
        return hostOverrides[e.details["region"]?.toString()?.uppercase()] ?: other.trimEnd('/')
    }

    internal fun missingIdentifier(): FoxLoginError =
        FoxLoginError(
            status = 0,
            code = "missing_identifier",
            message = "Give an email, a phone number or a username.",
        )

    /** Puts the one of [email], [phone] or [identifier] that is given (phone normalised). */
    private fun kotlinx.serialization.json.JsonObjectBuilder.putChannel(email: String?, phone: String?, identifier: String?) {
        val given = listOfNotNull(email, phone, identifier).size
        if (given != 1) {
            throw FoxLoginError(status = 0, code = "invalid_field", message = "Pass exactly one of email, phone or identifier.")
        }
        when {
            email != null -> put("email", email)
            phone != null -> put("phone", normalizePhone(phone) ?: throw invalidPhone())
            else -> put("identifier", identifier)
        }
    }

    internal fun profileOrThrow(profile: Map<String, Any?>?) {
        val phone = profile?.get("phone")
        if (phone is String && phone.isNotBlank() && normalizePhone(phone) == null) throw invalidPhone()
    }


    // ---- Sign-up in steps (contract 0.10) ----

    /**
     * Sign-up in steps, step 1: sends a code to [email] or, by SMS, to [phone] (or to the
     * [identifier] the user typed). Give exactly one. Always resolves to `verification_sent`,
     * also when the value already has an account. The request goes to the region of [country]
     * (an ISO 3166-1 alpha-2 code) and follows one `wrong_region` answer. A malformed [email]
     * throws `invalid_email`, a [phone] that is not international `invalid_field` (status 0)
     * before anything is sent.
     */
    public suspend fun startSignUp(
        email: String? = null,
        country: String,
        phone: String? = null,
        identifier: String? = null,
    ): StatusResult {
        if (email != null && !isValidEmail(email)) {
            throw FoxLoginError(
                status = 0,
                code = "invalid_email",
                message = "Enter a valid email address.",
                details = mapOf("field" to "email"),
            )
        }
        if (phone != null && normalizePhone(phone) == null) throw invalidPhone()
        val body = buildJsonObject { putChannel(email, phone, identifier); put("country", country) }.toString()
        var host = signUpHost(country)
        val result =
            try {
                postStatus("client.sign_up.start", body, host, "verification_sent")
            } catch (e: FoxLoginError) {
                host = wrongRegionHost(e) ?: throw e
                postStatus("client.sign_up.start", body, host, "verification_sent")
            }
        when {
            email != null -> emailHosts[email.trim().lowercase()] = host
            phone != null -> emailHosts["phone:${normalizePhone(phone)}"] = host
        }
        return result
    }

    /**
     * Step 2 (optional): is the [code] right? Resolves to `code_valid`; the code stays usable for
     * [completeSignUp]. A wrong code throws [FoxLoginError].
     */
    public suspend fun checkSignUpCode(
        email: String? = null,
        code: String,
        phone: String? = null,
        identifier: String? = null,
    ): StatusResult {
        val body = buildJsonObject { putChannel(email, phone, identifier); put("code", code) }.toString()
        return postStatus("client.sign_up.code", body, hostForChannel(email, phone, identifier), "code_valid")
    }

    /**
     * Step 3: creates the account with the [code] sent to [email] / [phone] / [identifier], the
     * [password] (when the application uses one), optionally a [username], the [name] and the
     * values of the application's user fields ([profile]), and signs in. A username-only
     * sign-up gives no email, phone or code but [username] and [country]. A `phone` in
     * [profile] that is not an international number throws `invalid_field` (status 0) before
     * anything is sent.
     */
    public suspend fun completeSignUp(
        email: String? = null,
        code: String? = null,
        password: String? = null,
        name: String? = null,
        profile: Map<String, Any?>? = null,
        phone: String? = null,
        identifier: String? = null,
        username: String? = null,
        country: String? = null,
    ): SignInResult {
        profileOrThrow(profile)
        val channel = email != null || phone != null || identifier != null
        if (!channel && username == null) throw missingIdentifier()
        val body =
            buildJsonObject {
                if (channel) putChannel(email, phone, identifier)
                if (code != null) put("code", code)
                if (password != null) put("password", password)
                if (username != null) put("username", username)
                if (name != null) put("name", name)
                if (profile != null) put("profile", toJsonElement(profile))
                if (country != null) put("country", country)
            }.toString()
        val host =
            if (channel) hostForChannel(email, phone, identifier)
            else if (country != null) signUpHost(country)
            else entryHost()
        return completeSignIn("client.sign_up.complete", body, host)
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
}