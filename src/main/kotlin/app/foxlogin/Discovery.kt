package app.foxlogin

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.net.URI
import java.util.Locale
import java.util.concurrent.TimeUnit
import kotlin.coroutines.cancellation.CancellationException

/** The path every Fox Login host serves the discovery document on. */
public const val DISCOVERY_PATH: String = "/.well-known/foxlogin-configuration"

/** One operation of the discovery document: what to send and to which kind of server. */
public data class DiscoveryOperation(
    /** `GET`, `POST`, `PUT`, `PATCH` or `DELETE`. */
    val method: String,
    /** The full path with `{name}` placeholders, e.g. `/v1/client/passkeys/{passkey_id}`. */
    val path: String,
    /** `region`, `hosted`, `management` or `callback`. */
    val server: String,
    /** Other kinds of server that answer the same path. */
    val also: List<String> = emptyList(),
)

/** One region of the discovery document. */
public data class DiscoveryRegion(
    val host: String,
    val jwksUri: String?,
    /** Only `active` exists today; a region with another status gets no new sign-ups. */
    val status: String,
)

/**
 * The deployment's discovery document (`GET /.well-known/foxlogin-configuration`): which servers
 * exist and which server does which job. Unknown fields are ignored.
 */
public data class DiscoveryDocument(
    val version: Int,
    val issuer: String,
    val managementApi: String,
    val callback: String?,
    val defaultRegion: String?,
    /** Region code (upper case) → region. */
    val regions: Map<String, DiscoveryRegion>,
    val jwksUris: List<String>,
    /** `operationId` → operation. */
    val operations: Map<String, DiscoveryOperation>,
)

internal const val BUILT_IN_ISSUER = "https://api.foxlogin.app"
private const val FORMAT_VERSION = 1
private const val DEFAULT_MAX_AGE_SECONDS = 300L
private const val FAILURE_COOLDOWN_MS = 30_000L
private const val FETCH_TIMEOUT_SECONDS = 5L
private val METHODS = setOf("GET", "POST", "PUT", "PATCH", "DELETE")

private fun op(id: String, method: String, path: String, server: String, also: List<String> = emptyList()) =
    id to DiscoveryOperation(method, path, server, also)

/**
 * The operations this SDK wraps, as the discovery document lists them today. Used when no
 * document copy is usable, and for an operation a document does not list.
 */
internal val BUILT_IN_OPERATIONS: Map<String, DiscoveryOperation> =
    mapOf(
        op("client.app", "GET", "/v1/client/app", "region"),
        op("client.check", "POST", "/v1/client/check", "region"),
        op("client.ip", "GET", "/v1/client/ip", "region"),
        op("client.locate", "POST", "/v1/client/locate", "region"),
        op("client.sign_up", "POST", "/v1/client/sign_up", "region"),
        op("client.sign_up.verify", "POST", "/v1/client/sign_up/verify", "region"),
        op("client.sign_in", "POST", "/v1/client/sign_in", "region"),
        op("client.sign_in.email_code", "POST", "/v1/client/sign_in/email_code", "region"),
        op("client.sign_in.email_code.verify", "POST", "/v1/client/sign_in/email_code/verify", "region"),
        op("client.password_reset", "POST", "/v1/client/password_reset", "region"),
        op("client.password_reset.confirm", "POST", "/v1/client/password_reset/confirm", "region"),
        op("client.sign_in.sms", "POST", "/v1/client/sign_in/sms", "region"),
        op("client.sign_in.sms.verify", "POST", "/v1/client/sign_in/sms/verify", "region"),
        op("oauth.start", "GET", "/v1/oauth/{provider}/start", "hosted"),
        op("client.oauth.token", "POST", "/v1/client/oauth/token", "region"),
        op("client.oauth.complete", "POST", "/v1/client/oauth/complete", "region"),
        op("client.oauth.native", "POST", "/v1/client/oauth/native", "region"),
        op("client.oauth.email_code.start", "POST", "/v1/client/oauth/email_code/start", "region"),
        op("client.oauth.email_code", "POST", "/v1/client/oauth/email_code", "region"),
        op("client.social_accounts.list", "GET", "/v1/client/social_accounts", "region"),
        op("client.social_accounts.start", "POST", "/v1/client/social_accounts/{provider}/start", "region"),
        op("client.social_accounts.finish", "POST", "/v1/client/social_accounts/finish", "region"),
        op("client.social_accounts.native", "POST", "/v1/client/social_accounts/native", "region"),
        op("client.social_accounts.delete", "DELETE", "/v1/client/social_accounts/{provider}", "region"),
        op("client.sign_in.mfa", "POST", "/v1/client/sign_in/mfa", "region"),
        op("client.mfa.totp.setup", "POST", "/v1/client/mfa/totp/setup", "region"),
        op("client.mfa.totp.enable", "POST", "/v1/client/mfa/totp/enable", "region"),
        op("client.mfa.totp.disable", "POST", "/v1/client/mfa/totp/disable", "region"),
        op("client.token.refresh", "POST", "/v1/client/token", "region"),
        op("client.profile.get", "GET", "/v1/client/profile", "region"),
        op("client.profile.update", "PATCH", "/v1/client/profile", "region"),
        op("client.sign_out", "POST", "/v1/client/sign_out", "region"),
        op("client.sign_up.start", "POST", "/v1/client/sign_up/start", "region"),
        op("client.sign_up.code", "POST", "/v1/client/sign_up/code", "region"),
        op("client.sign_up.complete", "POST", "/v1/client/sign_up/complete", "region"),
        op("client.password_reset.link.check", "POST", "/v1/client/password_reset/link/check", "region"),
        op("client.password_reset.link.confirm", "POST", "/v1/client/password_reset/link/confirm", "region"),
        op("client.step_up", "POST", "/v1/client/step_up", "region"),
        op("client.step_up.passkey", "POST", "/v1/client/step_up/passkey", "region"),
        op("client.step_up.passkey.verify", "POST", "/v1/client/step_up/passkey/verify", "region"),
        op("client.password.change", "POST", "/v1/client/password", "region"),
        op("client.invitations.lookup", "POST", "/v1/client/invitations/lookup", "region"),
        op("client.invitations.accept", "POST", "/v1/client/invitations/accept", "region"),
        op("client.sign_in.magic_link", "POST", "/v1/client/sign_in/magic_link", "region"),
        op("client.sign_in.magic_link.code", "POST", "/v1/client/sign_in/magic_link/code", "region"),
        op("client.sign_in.magic_link.verify", "POST", "/v1/client/sign_in/magic_link/verify", "region"),
        op("client.sign_in.mfa.sms", "POST", "/v1/client/sign_in/mfa/sms", "region"),
        op("client.mfa.sms.setup", "POST", "/v1/client/mfa/sms/setup", "region"),
        op("client.mfa.sms.enable", "POST", "/v1/client/mfa/sms/enable", "region"),
        op("client.mfa.sms.send", "POST", "/v1/client/mfa/sms/send", "region"),
        op("client.mfa.sms.remove", "POST", "/v1/client/mfa/sms/remove", "region"),
        op("client.passkeys.register.start", "POST", "/v1/client/passkeys/register/start", "region"),
        op("client.passkeys.register.finish", "POST", "/v1/client/passkeys/register/finish", "region"),
        op("client.passkeys.list", "GET", "/v1/client/passkeys", "region"),
        op("client.passkeys.update", "PATCH", "/v1/client/passkeys/{passkey_id}", "region"),
        op("client.passkeys.delete", "DELETE", "/v1/client/passkeys/{passkey_id}", "region"),
        op("client.sign_in.passkey", "POST", "/v1/client/sign_in/passkey", "region"),
        op("client.sign_in.passkey.verify", "POST", "/v1/client/sign_in/passkey/verify", "region"),
        op("client.sign_in.mfa.passkey", "POST", "/v1/client/sign_in/mfa/passkey", "region"),
        op("client.sign_in.mfa.passkey.verify", "POST", "/v1/client/sign_in/mfa/passkey/verify", "region"),
        op("client.hosted.token", "POST", "/v1/client/hosted/token", "region"),
        op("client.sign_in.code", "POST", "/v1/client/sign_in/code", "region"),
        op("client.sign_in.code.verify", "POST", "/v1/client/sign_in/code/verify", "region"),
        op("client.requirements.complete", "POST", "/v1/client/requirements/complete", "region"),
        op("client.identifiers.list", "GET", "/v1/client/identifiers", "region"),
        op("client.identifiers.changes.create", "POST", "/v1/client/identifiers/changes", "region"),
        op("client.identifiers.changes.old_code", "POST", "/v1/client/identifiers/changes/{change_id}/old_code", "region"),
        op("client.identifiers.changes.passkey_options", "POST", "/v1/client/identifiers/changes/{change_id}/passkey/options", "region"),
        op("client.identifiers.changes.factor", "POST", "/v1/client/identifiers/changes/{change_id}/factor", "region"),
        op("client.identifiers.changes.confirm", "POST", "/v1/client/identifiers/changes/{change_id}/confirm", "region"),
        op("client.identifiers.changes.resend", "POST", "/v1/client/identifiers/changes/{change_id}/resend", "region"),
        op("client.identifiers.changes.cancel", "DELETE", "/v1/client/identifiers/changes/{change_id}", "region"),
        op("client.identifiers.primary", "POST", "/v1/client/identifiers/{identifier_id}/primary", "region"),
        op("client.identifiers.dispute", "POST", "/v1/client/identifiers/dispute", "region"),
        op("client.identifiers.disputes.restore", "POST", "/v1/client/identifiers/disputes/{dispute_id}/restore", "region"),
        op("hosted.sign_in", "GET", "/hosted/sign-in", "hosted"),
        op("hosted.sign_up", "GET", "/hosted/sign-up", "hosted"),
        op("hosted.reset_password", "GET", "/hosted/reset-password", "hosted"),
        op("hosted.sign_out", "GET", "/hosted/sign-out", "hosted"),
        op("discovery.get", "GET", "/.well-known/foxlogin-configuration", "management", listOf("region")),
        op("keys.jwks", "GET", "/.well-known/jwks.json", "management", listOf("region")),
    )

/** The environment variable that names the deployment's root (e.g. staging). */
public const val FOXLOGIN_BASE_URL_ENV: String = "FOXLOGIN_BASE_URL"

/**
 * Reads one environment variable. `System.getenv` exists on the JVM and on Android (where it is
 * normally unset); a platform that refuses it reads as unset. Tests replace it.
 */
@Volatile
internal var readEnvironment: (String) -> String? = { name ->
    try {
        System.getenv(name)
    } catch (_: Throwable) {
        null
    }
}

/**
 * `FOXLOGIN_BASE_URL` from the process environment, trimmed and without trailing slashes; `null`
 * when unset or empty. It names the deployment's root, where the discovery document is served
 * (e.g. `https://api-staging.foxlogin.app`). Explicit `baseUrl` / `discoveryUrl` options win over it.
 */
public fun envBaseUrl(): String? =
    readEnvironment(FOXLOGIN_BASE_URL_ENV)?.trim()?.trimEnd('/')?.takeIf { it.isNotEmpty() }

/** The URL of the document: [url] as is when it names the document's path, else [url] + that path. */
internal fun discoveryDocumentUrl(url: String): String {
    val trimmed = url.trim().trimEnd('/')
    return if (trimmed.endsWith(DISCOVERY_PATH)) trimmed else trimmed + DISCOVERY_PATH
}

/**
 * Which hosts a discovery document may name: `https` under `foxlogin.app`, plus the hosts the
 * developer trusted explicitly ([entries]: `allowedHosts` and the origins of every override).
 * `http` is accepted only for `localhost` and `127.0.0.1`, and only through an entry that says
 * `http`.
 */
internal class HostPolicy(entries: Collection<String>) {
    private data class Entry(val scheme: String, val host: String)

    private val trusted: List<Entry> =
        entries.mapNotNull { raw ->
            val e = raw.trim()
            if (e.isEmpty()) return@mapNotNull null
            if (e.contains("://")) {
                val uri = runCatching { URI(e) }.getOrNull() ?: return@mapNotNull null
                val host = uri.host?.lowercase(Locale.ROOT) ?: return@mapNotNull null
                Entry(uri.scheme?.lowercase(Locale.ROOT) ?: "https", host)
            } else {
                Entry("https", e.substringBefore('/').substringBefore(':').lowercase(Locale.ROOT))
            }
        }

    fun allows(url: String): Boolean {
        val uri = runCatching { URI(url) }.getOrNull() ?: return false
        if (uri.rawUserInfo != null) return false
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return false
        val host = uri.host?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() } ?: return false
        fun under(name: String) = host == name || host.endsWith(".$name")
        return when (scheme) {
            "https" -> under("foxlogin.app") || trusted.any { it.scheme == "https" && under(it.host) }
            "http" ->
                (host == "localhost" || host == "127.0.0.1") &&
                    trusted.any { it.scheme == "http" && it.host == host }
            else -> false
        }
    }
}

/**
 * Parses and checks a discovery document: a [FORMAT_VERSION] document with the fields an SDK
 * needs, whose hosts all pass [policy]. `null` when it is not usable.
 */
internal fun parseDiscoveryDocument(element: JsonElement, policy: HostPolicy): DiscoveryDocument? {
    val root = element as? JsonObject ?: return null
    fun str(o: JsonObject, k: String): String? = (o[k] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
    val version = (root["version"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull ?: return null
    if (version != FORMAT_VERSION) return null
    val management = str(root, "management_api")?.trim()?.trimEnd('/')?.takeIf { it.isNotEmpty() } ?: return null
    val regionsObj = root["regions"] as? JsonObject ?: return null
    val regions = LinkedHashMap<String, DiscoveryRegion>()
    for ((code, value) in regionsObj) {
        val r = value as? JsonObject ?: return null
        val host = str(r, "host")?.trim()?.trimEnd('/')?.takeIf { it.isNotEmpty() } ?: return null
        regions[code.trim().uppercase(Locale.ROOT)] =
            DiscoveryRegion(host = host, jwksUri = str(r, "jwks_uri")?.trim(), status = str(r, "status") ?: "active")
    }
    val opsObj = root["operations"] as? JsonObject ?: return null
    val operations = LinkedHashMap<String, DiscoveryOperation>()
    for ((id, value) in opsObj) {
        val o = value as? JsonObject ?: return null
        val method = str(o, "method")?.uppercase(Locale.ROOT)?.takeIf { it in METHODS } ?: return null
        val path = str(o, "path")?.takeIf { it.startsWith("/") } ?: return null
        val server = str(o, "server") ?: return null
        val also = (o["also"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } ?: emptyList()
        operations[id] = DiscoveryOperation(method, path, server, also)
    }
    val jwksUris =
        (root["jwks_uris"] as? JsonArray)?.map { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content ?: return null }
            ?: regions.values.mapNotNull { it.jwksUri }
    val doc =
        DiscoveryDocument(
            version = version,
            issuer = str(root, "issuer") ?: BUILT_IN_ISSUER,
            managementApi = management,
            callback = str(root, "callback")?.trimEnd('/'),
            defaultRegion = str(root, "default_region")?.uppercase(Locale.ROOT),
            regions = regions,
            jwksUris = jwksUris,
            operations = operations,
        )
    val hosts = listOf(doc.managementApi) + regions.values.flatMap { listOfNotNull(it.host, it.jwksUri) } + jwksUris
    return if (hosts.all { policy.allows(it) }) doc else null
}

/** `max-age` of a `Cache-Control` header: 300 s when absent, 0 for `no-store`/`no-cache`. */
internal fun maxAgeSeconds(cacheControl: String?): Long {
    if (cacheControl == null) return DEFAULT_MAX_AGE_SECONDS
    var maxAge: Long? = null
    for (part in cacheControl.split(',')) {
        val d = part.trim().lowercase(Locale.ROOT)
        if (d == "no-store" || d == "no-cache") return 0
        if (d.startsWith("max-age=")) maxAge = d.removePrefix("max-age=").trim('"').toLongOrNull()
    }
    return (maxAge ?: DEFAULT_MAX_AGE_SECONDS).coerceAtLeast(0)
}

/**
 * Fetches, checks and caches the discovery document of one client. Fetched on first use; kept in
 * memory and in [storage]; used for `max-age`, then served while it is revalidated in the
 * background with `If-None-Match`. A failure never reaches the caller: the last good copy is
 * used, and without one the built-ins (`null` from [current]). After a failure no new fetch is
 * made for 30 seconds.
 */
internal class Discovery(
    val url: String,
    httpClient: OkHttpClient,
    private val policy: HostPolicy,
    private val storage: SessionStorage?,
) {
    private class Copy(val doc: DiscoveryDocument, val raw: JsonElement, val etag: String?, val fetchedAtMs: Long, val maxAgeMs: Long)

    private val http = httpClient.newBuilder().callTimeout(FETCH_TIMEOUT_SECONDS, TimeUnit.SECONDS).build()
    private val storageKey = "foxlogin:discovery:$url"
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Mutex()
    private var inFlight: Deferred<DiscoveryDocument?>? = null

    @Volatile private var copy: Copy? = null

    @Volatile private var lastFailureMs: Long? = null

    @Volatile private var loaded = storage == null

    /** The clock (milliseconds); tests replace it. */
    @Volatile internal var now: () -> Long = System::currentTimeMillis

    /** The copy held now, without fetching (for the URL builders that cannot suspend). */
    fun peek(): DiscoveryDocument? = copy?.doc

    /** The document to use now: a fresh copy, a stale one (revalidated in the background), a fetched one, or `null` (built-ins). */
    suspend fun current(): DiscoveryDocument? {
        loadStored()
        val c = copy
        if (c != null) {
            if (now() >= c.fetchedAtMs + c.maxAgeMs && !coolingDown()) startRefresh()
            return c.doc
        }
        if (coolingDown()) return null
        return awaitFetch()
    }

    /** Fetches now (sharing a fetch already running) and returns the copy in use afterwards. */
    suspend fun refresh(): DiscoveryDocument? {
        loadStored()
        return awaitFetch()
    }

    /** Waits for a background revalidation, if one runs. */
    internal suspend fun awaitIdle() {
        lock.withLock { inFlight }?.await()
    }

    fun close() {
        scope.cancel()
    }

    private fun coolingDown(): Boolean = lastFailureMs?.let { now() - it < FAILURE_COOLDOWN_MS } ?: false

    private suspend fun startRefresh() {
        lock.withLock { if (inFlight == null) inFlight = launchFetch() }
    }

    private suspend fun awaitFetch(): DiscoveryDocument? {
        val job = lock.withLock { inFlight ?: launchFetch().also { inFlight = it } }
        return job.await()
    }

    private fun launchFetch(): Deferred<DiscoveryDocument?> =
        scope.async {
            try {
                fetch()
            } finally {
                lock.withLock { inFlight = null }
            }
        }

    private suspend fun fetch(): DiscoveryDocument? {
        val previous = copy
        val outcome =
            try {
                withContext(Dispatchers.IO) {
                    val req = Request.Builder().url(url).get().addHeader("Accept", "application/json")
                    previous?.etag?.let { req.addHeader("If-None-Match", it) }
                    http.newCall(req.build()).execute().use { resp ->
                        val maxAgeMs = maxAgeSeconds(resp.header("Cache-Control")) * 1000
                        when {
                            resp.code == 304 && previous != null -> {
                                val cc = resp.header("Cache-Control")
                                Copy(previous.doc, previous.raw, resp.header("ETag") ?: previous.etag, now(), if (cc != null) maxAgeMs else previous.maxAgeMs)
                            }
                            resp.code == 200 -> {
                                val raw = json.parseToJsonElement(resp.body?.string().orEmpty())
                                parseDiscoveryDocument(raw, policy)?.let { Copy(it, raw, resp.header("ETag"), now(), maxAgeMs) }
                            }
                            else -> null
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: IOException) {
                null
            } catch (_: Exception) {
                null
            }
        if (outcome == null) {
            lastFailureMs = now()
            return previous?.doc
        }
        lastFailureMs = null
        copy = outcome
        persist(outcome)
        return outcome.doc
    }

    private suspend fun loadStored() {
        if (loaded) return
        lock.withLock {
            if (loaded) return
            loaded = true
            val raw = runCatching { storage?.get(storageKey) }.getOrNull() ?: return
            runCatching {
                val o = json.parseToJsonElement(raw) as JsonObject
                val docRaw = o["document"] ?: return
                val doc = parseDiscoveryDocument(docRaw, policy) ?: return
                val etag = (o["etag"] as? JsonPrimitive)?.contentOrNull
                val fetchedAt = (o["fetched_at_ms"] as? JsonPrimitive)?.longOrNull ?: 0L
                val maxAge = ((o["max_age"] as? JsonPrimitive)?.longOrNull ?: 0L) * 1000
                if (copy == null) copy = Copy(doc, docRaw, etag, fetchedAt, maxAge)
            }
        }
    }

    private suspend fun persist(c: Copy) {
        val s = storage ?: return
        val value =
            buildJsonObject {
                if (c.etag != null) put("etag", c.etag)
                put("fetched_at_ms", c.fetchedAtMs)
                put("max_age", c.maxAgeMs / 1000)
                put("document", c.raw)
            }.toString()
        try {
            s.set(storageKey, value)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // A copy that cannot be stored is still used from memory.
        }
    }
}
