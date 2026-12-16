/**
 * Fox Login for Ktor servers: an [Authentication] provider that verifies the Fox Login access
 * token, plus route checks for labels and a fresh sign-in.
 *
 * ```kotlin
 * install(Authentication) {
 *     foxLogin { applicationId = "app_…" }
 * }
 * routing {
 *     authenticate(FOXLOGIN_AUTH) {
 *         get("/api/me") { call.respond(mapOf("id" to call.foxUser!!.sub)) }
 *         requireFoxLabel("role", "admin") {
 *             delete("/api/stores/{id}") { … }
 *         }
 *     }
 * }
 * ```
 *
 * The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie. Without
 * a valid token the answer is 401 `{"error": {"code", "message"}}` (403 `requirements_pending` for
 * a restricted token), the same as the TypeScript SDK's server adapters.
 */
package app.foxlogin.ktor

import app.foxlogin.FoxLoginError
import app.foxlogin.SessionClaims
import app.foxlogin.TokenVerifier
import app.foxlogin.VerifyOptions
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.auth.AuthenticationConfig
import io.ktor.server.auth.AuthenticationContext
import io.ktor.server.auth.AuthenticationFailedCause
import io.ktor.server.auth.AuthenticationProvider
import io.ktor.server.auth.principal
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.util.AttributeKey
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

/** The name of the provider [foxLogin] registers by default: `authenticate(FOXLOGIN_AUTH) { … }`. */
public const val FOXLOGIN_AUTH: String = "foxlogin"

/** The cookie the access token is read from by default. */
public const val DEFAULT_COOKIE: String = "foxlogin_token"

private val ErrorKey = AttributeKey<FoxLoginError>("FoxLoginError")
private val BEARER = Regex("^Bearer[ \\t]+([A-Za-z0-9._~+/-]+=*)[ \\t]*$", RegexOption.IGNORE_CASE)

/** The verified claims of the call (inside `authenticate(FOXLOGIN_AUTH)`), or `null`. */
public val ApplicationCall.foxUser: SessionClaims?
    get() = principal<SessionClaims>()

/** Why the call has no Fox Login user (`signed_out`, `invalid_token`, …), or `null`. */
public val ApplicationCall.foxLoginError: FoxLoginError?
    get() = attributes.getOrNull(ErrorKey)

/** The token of `Authorization: Bearer <token>`, or `null`. */
public fun bearerOf(header: String?): String? = header?.let { BEARER.matchEntire(it)?.groupValues?.get(1) }

/** Verifies the Fox Login access token of a call; see the package documentation. */
public class FoxLoginAuthenticationProvider internal constructor(config: Config) : AuthenticationProvider(config) {
    private val verifier = config.verifier
    private val options = config.effectiveOptions()
    private val cookieName = config.cookieName?.takeIf { it.isNotEmpty() }

    /** Options of [foxLogin]. */
    public class Config internal constructor(name: String?) : AuthenticationProvider.Config(name) {
        /** The application whose tokens are accepted. Required unless [multiApp] is set. */
        public var applicationId: String? = null

        /** Accept tokens of any application and check [SessionClaims.audienceOrApp] yourself. */
        public var multiApp: Boolean = false

        /** The cookie read when there is no `Authorization: Bearer` header; `null` reads the header only. */
        public var cookieName: String? = DEFAULT_COOKIE

        /** The rest of the verification options (discovery URL, issuer, pinned keys or algorithm). */
        public var verifyOptions: VerifyOptions = VerifyOptions()

        /** The verifier; it caches the key sets, so share one. */
        public var verifier: TokenVerifier = TokenVerifier()

        internal fun effectiveOptions(): VerifyOptions {
            val o = verifyOptions.copy(
                applicationId = applicationId ?: verifyOptions.applicationId,
                multiApp = multiApp || verifyOptions.multiApp,
            )
            require(o.applicationId != null || o.multiApp) {
                "Fox Login: set applicationId (or multiApp = true and check SessionClaims.app yourself): " +
                    "every application of a region shares the signing key."
            }
            return o
        }
    }

    override suspend fun onAuthenticate(context: AuthenticationContext) {
        val call = context.call
        val token = bearerOf(call.request.headers[HttpHeaders.Authorization])
            ?: cookieName?.let { call.request.cookies[it] }?.takeIf { it.isNotEmpty() }
        val error = if (token == null) {
            signedOut()
        } else {
            try {
                context.principal(name, verifier.verify(token, options))
                return
            } catch (e: FoxLoginError) {
                if (e.status == 401 || e.status == 403) e else FoxLoginError(401, "invalid_token", "Invalid token.")
            }
        }
        call.attributes.put(ErrorKey, error)
        val cause = if (token == null) AuthenticationFailedCause.NoCredentials else AuthenticationFailedCause.InvalidCredentials
        context.challenge(name ?: FOXLOGIN_AUTH, cause) { challenge, c ->
            c.respondFoxLoginError(error)
            challenge.complete()
        }
    }
}

/**
 * Registers the Fox Login provider, named [FOXLOGIN_AUTH] unless [name] is given.
 * `authenticate(FOXLOGIN_AUTH, optional = true)` lets calls without a token through
 * (`call.foxUser` null), like `optionalAuth` of the TypeScript SDK.
 */
public fun AuthenticationConfig.foxLogin(
    name: String? = FOXLOGIN_AUTH,
    configure: FoxLoginAuthenticationProvider.Config.() -> Unit,
) {
    val config = FoxLoginAuthenticationProvider.Config(name).apply(configure)
    register(FoxLoginAuthenticationProvider(config))
}

/** Answers with [error]'s status and `{"error": {"code", "message"}}`. */
public suspend fun ApplicationCall.respondFoxLoginError(error: FoxLoginError) {
    val status = if (error.status > 0) error.status else 401
    if (status == 401) response.header(HttpHeaders.WWWAuthenticate, "Bearer")
    val body = buildJsonObject {
        putJsonObject("error") {
            put("code", error.code)
            put("message", error.message)
        }
    }
    respondText(body.toString(), ContentType.Application.Json, HttpStatusCode.fromValue(status))
}

internal fun signedOut() = FoxLoginError(401, "signed_out", "Sign in first.")

internal fun forbidden(message: String) = FoxLoginError(403, "forbidden", message)
