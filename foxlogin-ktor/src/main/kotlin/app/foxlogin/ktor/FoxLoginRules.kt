package app.foxlogin.ktor

import app.foxlogin.FoxLoginError
import app.foxlogin.SessionClaims
import app.foxlogin.TokenVerifier
import io.ktor.server.application.createRouteScopedPlugin
import io.ktor.server.auth.AuthenticationChecked
import io.ktor.server.routing.Route
import io.ktor.server.routing.RouteSelector
import io.ktor.server.routing.RouteSelectorEvaluation
import io.ktor.server.routing.RoutingResolveContext

/** What [FoxLoginRules] checks on the signed-in user. */
public class FoxLoginRulesConfig {
    /** A label the user must have (e.g. `role`); `null` checks no label. */
    public var label: String? = null

    /** With [label]: the label must be (or its list must contain) one of these; empty only needs the label. */
    public var anyOf: List<String> = emptyList()

    /** The sign-in (or last step-up) must be at most this many seconds old. */
    public var maxAgeSeconds: Long? = null

    /** A second factor must have been passed in this session. */
    public var mfa: Boolean = false

    /** The second factor must be at most this many seconds old (implies [mfa]). */
    public var mfaMaxAgeSeconds: Long? = null

    /** Your own check; `false` answers 403 `forbidden`. */
    public var check: ((SessionClaims) -> Boolean)? = null
}

/**
 * A route-scoped plugin for routes inside `authenticate(FOXLOGIN_AUTH)`: answers 401 without a
 * user and 403 (`forbidden` or `step_up_required`) when the user does not meet the rules. Prefer
 * [requireFoxLabel] and [requireFreshFoxAuth], which add a child route for it.
 */
public val FoxLoginRules = createRouteScopedPlugin("FoxLoginRules", ::FoxLoginRulesConfig) {
    val rules = pluginConfig
    on(AuthenticationChecked) { call ->
        if (call.response.isCommitted) return@on
        val user = call.foxUser
        val error = if (user == null) call.foxLoginError ?: signedOut() else denial(rules, user)
        if (error != null) call.respondFoxLoginError(error)
    }
}

internal fun denial(rules: FoxLoginRulesConfig, user: SessionClaims): FoxLoginError? {
    rules.label?.let { label ->
        val value = user.labels[label]
        if (value == null || (rules.anyOf.isNotEmpty() && rules.anyOf.none { it in value })) {
            return forbidden("You do not have access to this.")
        }
    }
    if (rules.maxAgeSeconds != null || rules.mfa || rules.mfaMaxAgeSeconds != null) {
        try {
            TokenVerifier.requireFreshAuth(user, rules.maxAgeSeconds, rules.mfa, rules.mfaMaxAgeSeconds)
        } catch (e: FoxLoginError) {
            return e
        }
    }
    if (rules.check?.invoke(user) == false) return forbidden("You do not have access to this.")
    return null
}

private class FoxLoginRulesSelector(val description: String) : RouteSelector() {
    override suspend fun evaluate(context: RoutingResolveContext, segmentIndex: Int): RouteSelectorEvaluation =
        RouteSelectorEvaluation.Transparent

    override fun toString(): String = "(foxlogin $description)"
}

/** Routes in [build] need the [FoxLoginRules] of [configure]. Use inside `authenticate(FOXLOGIN_AUTH)`. */
public fun Route.requireFox(configure: FoxLoginRulesConfig.() -> Unit, build: Route.() -> Unit): Route {
    val config = FoxLoginRulesConfig().apply(configure)
    val child = createChild(FoxLoginRulesSelector("rules ${config.label ?: ""}"))
    child.install(FoxLoginRules) {
        label = config.label
        anyOf = config.anyOf
        maxAgeSeconds = config.maxAgeSeconds
        mfa = config.mfa
        mfaMaxAgeSeconds = config.mfaMaxAgeSeconds
        check = config.check
    }
    child.build()
    return child
}

/** Routes in [build] need the label [label], with one of [anyOf] when given; else 403 `forbidden`. */
public fun Route.requireFoxLabel(label: String, vararg anyOf: String, build: Route.() -> Unit): Route =
    requireFox({
        this.label = label
        this.anyOf = anyOf.toList()
    }, build)

/** Routes in [build] need a recent sign-in or second factor; else 403 `step_up_required`. */
public fun Route.requireFreshFoxAuth(
    maxAgeSeconds: Long? = null,
    mfa: Boolean = false,
    mfaMaxAgeSeconds: Long? = null,
    build: Route.() -> Unit,
): Route = requireFox({
    this.maxAgeSeconds = maxAgeSeconds
    this.mfa = mfa
    this.mfaMaxAgeSeconds = mfaMaxAgeSeconds
}, build)
