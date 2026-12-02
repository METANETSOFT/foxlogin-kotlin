package app.foxlogin

/**
 * Thrown by every failed Fox Login call. [code] is stable and meant for programs; [message] is
 * for people.
 */
public class FoxLoginError(
    public val status: Int,
    public val code: String,
    message: String,
    public val retryable: Boolean = false,
    public val retryAfter: Long? = null,
    public val region: String? = null,
    public val details: Map<String, Any?> = emptyMap(),
) : Exception(message)
