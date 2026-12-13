package app.foxlogin

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import okhttp3.OkHttpClient
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/** The issuer of Fox Login session tokens. */
public const val FOXLOGIN_ISSUER: String = "https://api.foxlogin.app"

/** The built-in JSON Web Key Set of the Management API. */
public const val FOXLOGIN_JWKS_URL: String = "$FOXLOGIN_ISSUER/.well-known/jwks.json"

/**
 * A public key that verifies Fox Login session tokens, with the algorithm it was published for:
 * [EDDSA] (Ed25519, 32-byte key, JWK `OKP`/`Ed25519`/`x`) or [ML_DSA_44] (FIPS 204, 1312-byte
 * key, JWK `AKP`/`ML-DSA-44`/`pub`). A token is only checked with a key of its own `alg`.
 */
public class VerificationKey private constructor(
    public val algorithm: String,
    private val bytes: ByteArray,
) {
    /** The raw public key bytes (a copy). */
    public val publicKey: ByteArray get() = bytes.copyOf()

    internal val raw: ByteArray get() = bytes

    override fun equals(other: Any?): Boolean =
        other is VerificationKey && other.algorithm == algorithm && other.bytes.contentEquals(bytes)

    override fun hashCode(): Int = 31 * algorithm.hashCode() + bytes.contentHashCode()

    override fun toString(): String = "VerificationKey($algorithm, ${bytes.size} bytes)"

    public companion object {
        /** The `alg` of Ed25519 tokens. */
        public const val EDDSA: String = "EdDSA"

        /** The `alg` of ML-DSA-44 tokens (RFC 9964). */
        public const val ML_DSA_44: String = "ML-DSA-44"

        internal const val ED25519_KEY_BYTES = 32
        internal const val ML_DSA_44_KEY_BYTES = 1312

        /** An Ed25519 key from its 32 raw bytes (the JWK `x`). */
        public fun ed25519(rawPublicKey: ByteArray): VerificationKey {
            require(rawPublicKey.size == ED25519_KEY_BYTES) { "An Ed25519 public key has 32 bytes." }
            return VerificationKey(EDDSA, rawPublicKey.copyOf())
        }

        /** An ML-DSA-44 key from its 1312-byte encoding (the JWK `pub`). */
        public fun mlDsa44(encodedPublicKey: ByteArray): VerificationKey {
            require(encodedPublicKey.size == ML_DSA_44_KEY_BYTES) { "An ML-DSA-44 public key has 1312 bytes." }
            return VerificationKey(ML_DSA_44, encodedPublicKey.copyOf())
        }
    }
}

/**
 * Options of [TokenVerifier.verify].
 *
 * @property applicationId required by default (fox-operations#3960): every application in a
 *   region signs with the same region key, so a valid signature alone never says which
 *   application issued a token. The token's audience (`aud`, falling back to the legacy `app`
 *   claim) must equal this, or verification fails (`wrong_application`). Leave this `null` and
 *   set [multiApp] instead for a backend that deliberately serves more than one of your own
 *   applications and compares the audience itself. Without either, [TokenVerifier.verify] throws
 *   `missing_application_id`.
 * @property multiApp explicitly opts out of the [applicationId] requirement, for a backend that
 *   serves more than one of its own applications and checks the audience itself. Verification
 *   still runs and returns claims; comparing the audience is the caller's responsibility.
 * @property jwksUrls the key sets to read keys from (each cached for an hour).
 * @property keys keys by `kid` to use instead of fetching a key set (tests, pinned keys).
 * @property issuer the expected `iss`.
 * @property algorithm when set (`EdDSA` or `ML-DSA-44`), tokens of the other algorithm are refused.
 * @property discoveryUrl where to read the discovery document (a deployment root or the document's
 *   URL); default the `FOXLOGIN_BASE_URL` environment variable. When one of them is set (and no
 *   [keys] are pinned), the document's issuer and key sets replace the built-in [issuer] and
 *   [jwksUrls] unless you set those yourself; its host is trusted. When neither is set, or the
 *   document cannot be read, the built-ins are used.
 */
public data class VerifyOptions(
    val applicationId: String? = null,
    val multiApp: Boolean = false,
    val jwksUrls: List<String> = listOf(FOXLOGIN_JWKS_URL),
    val keys: Map<String, VerificationKey>? = null,
    val issuer: String = FOXLOGIN_ISSUER,
    val algorithm: String? = null,
    val discoveryUrl: String? = null,
)

/** The claims of a verified Fox Login session token. [raw] holds every claim as sent. */
public data class SessionClaims(
    val iss: String,
    val sub: String,
    val rgn: String?,
    val app: String?,
    /**
     * The application this token was issued for (fox-operations#3960), `aud` in the raw token.
     * `null` on tokens signed before this claim existed; [audienceOrApp] then falls back to [app].
     */
    val aud: String? = null,
    val sid: String?,
    val labels: Map<String, LabelValue>,
    val iat: Long?,
    val exp: Long,
    val amr: List<String>,
    val authTime: Long?,
    val mfa: Boolean,
    val mfaTime: Long?,
    /** The user's email; `null` when the account has none or the application does not put it in tokens. */
    val email: String?,
    val emailVerified: Boolean?,
    val raw: JsonObject,
    /** `phone_number` (E.164), with the application's identifier claims on; otherwise `null`. */
    val phoneNumber: String? = null,
    val phoneNumberVerified: Boolean? = null,
    /** `preferred_username`, with the application's identifier claims on; otherwise `null`. */
    val preferredUsername: String? = null,
    /**
     * `req`: the open requirements of a restricted session. Always empty in claims [TokenVerifier.verify]
     * returns: a token with requirements is refused with `403 requirements_pending`.
     */
    val req: List<String> = emptyList(),
) {
    /** The audience to compare against [VerifyOptions.applicationId]: [aud], or [app] for a
     * token signed before [aud] existed. */
    public val audienceOrApp: String? get() = aud ?: app
}

/**
 * Server-side verification of Fox Login session tokens (SDK contract 0.10, section 2), for JVM
 * backends (Ktor, Spring, ...). Mirrors `verifyToken` of the TypeScript reference SDK.
 *
 * The key is picked by the token's `kid` from the key sets (cached for an hour; an unknown `kid`
 * fetches them again, at most every 30 seconds), and the token is refused unless its `alg` is the
 * algorithm that key was published with: EdDSA (Ed25519) or ML-DSA-44 (FIPS 204, RFC 9964: pure
 * ML-DSA with an empty context over `base64url(header).base64url(payload)`). Both are checked with
 * BouncyCastle (`bcprov-jdk18on`, the same library the Java SDK uses), so it also works on Android
 * versions whose platform has no Ed25519. A token never chooses its algorithm; `none`, `HS256`,
 * `RS256` and anything else is refused before a signature is examined. Then issuer, expiry and
 * not-before (60 s leeway), subject and optionally the application are checked.
 *
 * Failures throw [FoxLoginError] with status 401 and code `invalid_token` (or `wrong_application`),
 * or `jwks_fetch_failed` when no key set could be read. A valid token of a sign-in that still has
 * requirements to meet (a non-empty `req` claim) throws status 403 `requirements_pending`
 * (`details["requirements"]`): it is never treated as signed in.
 */
public class TokenVerifier(
    private val httpClient: OkHttpClient = OkHttpClient(),
    private val now: () -> Long = { System.currentTimeMillis() },
) {
    private class Cached(val keys: Map<String, VerificationKey>, val fetchedAtMs: Long)

    private val http = HttpSupport(httpClient)
    private val discoveries = ConcurrentHashMap<String, Discovery>()
    private val cache = HashMap<String, Cached>()
    private val lock = Mutex()

    /** Verifies [token] and returns its claims, or throws [FoxLoginError]. */
    public suspend fun verify(token: String, options: VerifyOptions = VerifyOptions()): SessionClaims {
        val pinned = options.algorithm
        if (pinned != null && pinned != VerificationKey.EDDSA && pinned != VerificationKey.ML_DSA_44) {
            throw FoxLoginError(0, "invalid_option", "VerifyOptions.algorithm must be EdDSA or ML-DSA-44.",
                details = mapOf("field" to "algorithm"))
        }
        val parts = token.split('.')
        if (parts.size != 3) throw invalidToken("Malformed token.")

        val header = parseObject(parts[0], "header")
        val alg = header.str("alg")
        if (alg != VerificationKey.EDDSA && alg != VerificationKey.ML_DSA_44) {
            // Refused before any signature is examined, including alg: none.
            throw invalidToken("The token's algorithm is not accepted (EdDSA or ML-DSA-44 only).")
        }
        if (header.containsKey("crit") || header.containsKey("b64")) {
            throw invalidToken("The token uses an extension that is not supported.")
        }
        val kid = header.str("kid")
        if (kid.isNullOrEmpty()) throw invalidToken("The token has no key id.")
        if (pinned != null && pinned != alg) {
            throw invalidToken("The application's tokens are signed with $pinned; this token uses $alg.")
        }

        val opts = withDiscovery(options)
        val key = findKey(kid, opts)
        if (key.algorithm != alg) throw invalidToken("The token's algorithm is not the algorithm of its key.")

        val signature = decodePart(parts[2], "signature")
        val signingInput = "${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)
        val verified =
            if (key.algorithm == VerificationKey.EDDSA) verifyEd25519(key.raw, signingInput, signature)
            else verifyMlDsa44(key.raw, signingInput, signature)
        if (!verified) throw invalidToken("Signature verification failed.")

        val payload = parseObject(parts[1], "payload")
        val claims = checkClaims(payload, opts.issuer)
        if (opts.applicationId != null) {
            if (claims.audienceOrApp != opts.applicationId) {
                throw FoxLoginError(401, "wrong_application", "The token belongs to another application.")
            }
        } else if (!opts.multiApp) {
            throw FoxLoginError(
                401,
                "missing_application_id",
                "Pass VerifyOptions.applicationId (or multiApp = true if this backend deliberately " +
                    "serves more than one of your applications).",
            )
        }
        if (claims.req.isNotEmpty()) {
            // A restricted (requirements) session: never treated as signed in.
            throw FoxLoginError(
                403,
                "requirements_pending",
                "This sign-in still has requirements to meet; the token only works for meeting them.",
                details = mapOf("requirements" to claims.req),
            )
        }
        return claims
    }

    /** Forgets the cached key sets. */
    public suspend fun clearCache() {
        lock.withLock { cache.clear() }
    }

    /**
     * [options] with the discovery document's issuer and key sets, when a document source is set
     * ([VerifyOptions.discoveryUrl], else `FOXLOGIN_BASE_URL`) and the caller left those at their
     * built-in values. Pinned [VerifyOptions.keys] read no document.
     */
    private suspend fun withDiscovery(options: VerifyOptions): VerifyOptions {
        if (options.keys != null) return options
        val source = options.discoveryUrl?.trim()?.trimEnd('/')?.takeIf { it.isNotEmpty() } ?: envBaseUrl() ?: return options
        val discovery =
            discoveries.getOrPut(source) {
                Discovery(url = discoveryDocumentUrl(source), httpClient = httpClient, policy = HostPolicy(listOf(source)), storage = null)
            }
        val doc = discovery.current() ?: return options
        val jwks = (doc.jwksUris + doc.regions.values.mapNotNull { it.jwksUri }).distinct()
        return options.copy(
            issuer = if (options.issuer == FOXLOGIN_ISSUER) doc.issuer else options.issuer,
            jwksUrls = if (options.jwksUrls == listOf(FOXLOGIN_JWKS_URL) && jwks.isNotEmpty()) jwks else options.jwksUrls,
        )
    }

    private suspend fun findKey(kid: String, options: VerifyOptions): VerificationKey {
        options.keys?.let { return it[kid] ?: throw invalidToken("Unknown key id.") }
        lock.withLock {
            val t = now()
            var fetchable = false
            for (url in options.jwksUrls) {
                val c = cache[url]
                if (c != null && t - c.fetchedAtMs < CACHE_TTL_MS) c.keys[kid]?.let { return it }
                // An unknown kid fetches the set again, but not more often than every 30 seconds:
                // made-up key ids must not make us hammer the JWKS endpoint.
                if (c == null || t - c.fetchedAtMs >= UNKNOWN_KID_COOLDOWN_MS) fetchable = true
            }
            if (!fetchable) throw invalidToken("Unknown key id.")
            var failure: FoxLoginError? = null
            var answered = false
            var found: VerificationKey? = null
            for (url in options.jwksUrls) {
                val c = cache[url]
                val keys =
                    if (c != null && now() - c.fetchedAtMs < UNKNOWN_KID_COOLDOWN_MS) {
                        c.keys
                    } else {
                        try {
                            fetchJwks(url).also { cache[url] = Cached(it, now()) }
                        } catch (e: FoxLoginError) {
                            failure = e
                            continue
                        }
                    }
                answered = true
                if (found == null) found = keys[kid]
            }
            found?.let { return it }
            if (!answered && failure != null) throw failure!!
            throw invalidToken("Unknown key id.")
        }
    }

    private suspend fun fetchJwks(url: String): Map<String, VerificationKey> =
        try {
            http.get(url, emptyMap()) { parseJwksKeys(it) }
        } catch (e: FoxLoginError) {
            if (e.code == "jwks_fetch_failed") throw e
            throw FoxLoginError(e.status, "jwks_fetch_failed", "Could not fetch the JSON Web Key Set: ${e.message}",
                retryable = e.status == 0 || e.status >= 500)
        }

    public companion object {
        private const val CACHE_TTL_MS = 60 * 60 * 1000L
        private const val UNKNOWN_KID_COOLDOWN_MS = 30 * 1000L
        private const val LEEWAY_SECONDS = 60L
        private const val ML_DSA_44_SIGNATURE_BYTES = 2420
        private const val ED25519_SIGNATURE_BYTES = 64

        /**
         * Parses a JSON Web Key Set into verification keys by `kid`: Ed25519 (`kty` `OKP`, `crv`
         * `Ed25519`, `x`) and ML-DSA-44 (`kty` `AKP`, `alg` `ML-DSA-44`, `pub`). Keys of other
         * types, keys not for signing and malformed keys are left out.
         */
        public fun parseJwksKeys(jwksJson: String): Map<String, VerificationKey> {
            val root =
                runCatching { json.parseToJsonElement(jwksJson) as? JsonObject }.getOrNull()
                    ?: throw FoxLoginError(0, "jwks_fetch_failed", "The JSON Web Key Set is not valid JSON.")
            val result = LinkedHashMap<String, VerificationKey>()
            val keys = root["keys"] as? JsonArray ?: return result
            for (element in keys) {
                val jwk = element as? JsonObject ?: continue
                val kid = jwk.str("kid")
                if (kid.isNullOrEmpty() || (jwk.containsKey("use") && jwk.str("use") != "sig")) continue
                val kty = jwk.str("kty")
                val alg = jwk.str("alg")
                try {
                    if (kty == "OKP" && jwk.str("crv") == "Ed25519" &&
                        (!jwk.containsKey("alg") || alg == VerificationKey.EDDSA || alg == "Ed25519")
                    ) {
                        jwk.str("x")?.let { x -> base64Url(x)?.let { result[kid] = VerificationKey.ed25519(it) } }
                    } else if (kty == "AKP" && alg == VerificationKey.ML_DSA_44) {
                        jwk.str("pub")?.let { p -> base64Url(p)?.let { result[kid] = VerificationKey.mlDsa44(it) } }
                    }
                } catch (_: IllegalArgumentException) {
                    // A malformed key is left out; a token naming it is refused as an unknown key.
                }
            }
            return result
        }

        /**
         * Before a sensitive action: throws [FoxLoginError] `step_up_required` (403,
         * `details.factor` `password` or `mfa`) unless [claims] show a recent and strong enough
         * sign-in. [maxAgeSeconds] limits `auth_time`; [mfa] needs a second factor; [mfaMaxAgeSeconds]
         * limits `mfa_time`. A token without `auth_time` is not fresh.
         */
        public fun requireFreshAuth(
            claims: SessionClaims,
            maxAgeSeconds: Long? = null,
            mfa: Boolean = false,
            mfaMaxAgeSeconds: Long? = null,
            nowSeconds: Long = System.currentTimeMillis() / 1000,
        ) {
            fun recent(at: Long?, limit: Long) = at != null && at > 0 && nowSeconds - at <= limit
            if (maxAgeSeconds != null && !recent(claims.authTime, maxAgeSeconds)) {
                throw stepUp("password", "Confirm it is you to continue.")
            }
            if (mfa || mfaMaxAgeSeconds != null) {
                if (!claims.mfa) throw stepUp("mfa", "This action needs two-factor authentication.")
                if (mfaMaxAgeSeconds != null && !recent(claims.mfaTime, mfaMaxAgeSeconds)) {
                    throw stepUp("mfa", "Confirm your two-factor code to continue.")
                }
            }
        }

        private fun stepUp(factor: String, message: String) =
            FoxLoginError(403, "step_up_required", message, details = mapOf("factor" to factor))

        internal fun verifyEd25519(key: ByteArray, signingInput: ByteArray, signature: ByteArray): Boolean {
            if (signature.size != ED25519_SIGNATURE_BYTES) return false
            return try {
                val signer = Ed25519Signer()
                signer.init(false, Ed25519PublicKeyParameters(key, 0))
                signer.update(signingInput, 0, signingInput.size)
                signer.verifySignature(signature)
            } catch (_: RuntimeException) {
                false
            }
        }

        /** RFC 9964: pure ML-DSA-44 with an empty context over `base64url(header).base64url(payload)`. */
        internal fun verifyMlDsa44(key: ByteArray, signingInput: ByteArray, signature: ByteArray): Boolean {
            if (key.size != VerificationKey.ML_DSA_44_KEY_BYTES) throw invalidToken("The ML-DSA-44 key has the wrong length.")
            if (signature.size != ML_DSA_44_SIGNATURE_BYTES) throw invalidToken("The signature has the wrong length.")
            val publicKey =
                try {
                    MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_44, key)
                } catch (_: RuntimeException) {
                    throw invalidToken("The ML-DSA-44 key is malformed.")
                }
            return try {
                val verifier = MLDSASigner()
                verifier.init(false, publicKey)
                verifier.update(signingInput, 0, signingInput.size)
                verifier.verifySignature(signature)
            } catch (_: RuntimeException) {
                false
            }
        }

        private fun checkClaims(payload: JsonObject, issuer: String): SessionClaims {
            val nowSeconds = System.currentTimeMillis() / 1000
            val iss = payload.str("iss")
            if (iss != issuer) throw invalidToken("Unexpected issuer.")
            val exp = payload.long("exp") ?: throw invalidToken("The token has no expiry.")
            if (nowSeconds - LEEWAY_SECONDS >= exp) throw invalidToken("Token has expired.")
            if (payload.containsKey("nbf")) {
                val nbf = payload.long("nbf")
                if (nbf == null || nbf - LEEWAY_SECONDS > nowSeconds) throw invalidToken("The token is not valid yet.")
            }
            val sub = payload.str("sub")
            if (sub.isNullOrEmpty()) throw invalidToken("The token has no subject.")
            val labels =
                try {
                    (payload["labels"] as? JsonObject)?.let {
                        json.decodeFromJsonElement(MapSerializer(String.serializer(), LabelValueSerializer), it)
                    } ?: emptyMap()
                } catch (_: RuntimeException) {
                    throw invalidToken("Malformed claims.")
                }
            return SessionClaims(
                iss = iss,
                sub = sub,
                rgn = payload.str("rgn"),
                app = payload.str("app"),
                aud = payload.str("aud"),
                sid = payload.str("sid"),
                labels = labels,
                iat = payload.long("iat"),
                exp = exp,
                amr = (payload["amr"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                    ?: emptyList(),
                authTime = payload.long("auth_time"),
                mfa = (payload["mfa"] as? JsonPrimitive)?.booleanOrNull ?: false,
                mfaTime = payload.long("mfa_time"),
                email = payload.str("email"),
                emailVerified = (payload["email_verified"] as? JsonPrimitive)?.booleanOrNull,
                raw = payload,
                phoneNumber = payload.str("phone_number"),
                phoneNumberVerified = (payload["phone_number_verified"] as? JsonPrimitive)?.booleanOrNull,
                preferredUsername = payload.str("preferred_username"),
                req = (payload["req"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                    ?: emptyList(),
            )
        }

        private fun parseObject(part: String, what: String): JsonObject {
            val bytes = decodePart(part, what)
            return runCatching { json.parseToJsonElement(String(bytes, Charsets.UTF_8)) as? JsonObject }.getOrNull()
                ?: throw invalidToken("Malformed token $what.")
        }

        private fun decodePart(part: String, what: String): ByteArray =
            (if (part.isEmpty()) null else base64Url(part)) ?: throw invalidToken("Malformed token $what.")

        private fun base64Url(s: String): ByteArray? {
            if (!s.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) return null
            return try {
                Base64.getUrlDecoder().decode(s)
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        private fun JsonObject.str(k: String): String? = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

        private fun JsonObject.long(k: String): Long? =
            (this[k] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull

        internal fun invalidToken(message: String) = FoxLoginError(401, "invalid_token", message)
    }
}
