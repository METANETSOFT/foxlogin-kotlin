package app.foxlogin

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/** An end user of your application. */
@Serializable
public data class User(
    val id: String,
    val region: String,
    val email: String,
    @SerialName("email_verified") val emailVerified: Boolean,
    val name: String? = null,
    val country: String,
    val status: String,
    val labels: Map<String, String> = emptyMap(),
    @SerialName("created_at") val createdAt: String,
    @SerialName("last_sign_in_at") val lastSignInAt: String? = null,
)

/** An access/refresh token pair returned by sign-in, sign-up verification and refresh. */
@Serializable
public data class TokenPair(
    @SerialName("session_id") val sessionId: String,
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("token_type") val tokenType: String = "Bearer",
    @SerialName("expires_in") val expiresIn: Long,
)

/** A [TokenPair] plus the signed-in [User]; returned by sign-in and sign-up verification. */
@Serializable
public data class Session(
    val user: User,
    @SerialName("session_id") val sessionId: String,
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("token_type") val tokenType: String = "Bearer",
    @SerialName("expires_in") val expiresIn: Long,
) {
    public fun toTokenPair(): TokenPair = TokenPair(sessionId, accessToken, refreshToken, tokenType, expiresIn)
}

/** Response of [FoxLoginClient.signUp]. Always `verification_sent`, also when the address already has an account. */
@Serializable
public data class SignUpResult(val status: String = "verification_sent")

/**
 * Response of [FoxLoginClient.sendSignInCode] / [FoxLoginClient.startPasswordReset]. Always
 * `code_sent`.
 */
@Serializable
public data class CodeSentResult(val status: String = "code_sent")

/** Current authentication state, as broadcast by [FoxLoginClient.onChange]. */
public sealed interface AuthState {
    public data class SignedIn(val user: User) : AuthState
    public data object SignedOut : AuthState
}

/**
 * Result of a sign-in step ([FoxLoginClient.signIn], [FoxLoginClient.verifySignUp],
 * [FoxLoginClient.signInWithCode], [FoxLoginClient.confirmPasswordReset]): either the user signed
 * in directly, or a second factor ([FoxLoginClient.verifyMfa]) is required to finish. Nothing is
 * stored for [MfaRequired].
 */
public sealed class SignInResult {
    public data class SignedIn(val user: User) : SignInResult()
    public data class MfaRequired(val mfaToken: String) : SignInResult()
}

/** Raw shape of a sign-in-step response: either a full [Session], or `{"status":"mfa_required","mfa_token"}`. */
@Serializable
internal data class SignInResponse(
    val status: String? = null,
    val user: User? = null,
    @SerialName("mfa_token") val mfaToken: String? = null,
    @SerialName("session_id") val sessionId: String? = null,
    @SerialName("access_token") val accessToken: String? = null,
    @SerialName("refresh_token") val refreshToken: String? = null,
    @SerialName("token_type") val tokenType: String? = null,
    @SerialName("expires_in") val expiresIn: Long? = null,
)
