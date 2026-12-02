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

/** Current authentication state, as broadcast by [FoxLoginClient.onChange]. */
public sealed interface AuthState {
    public data class SignedIn(val user: User) : AuthState
    public data object SignedOut : AuthState
}
