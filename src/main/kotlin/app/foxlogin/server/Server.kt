/**
 * The server side of Fox Login: verify session tokens on your JVM backend.
 *
 * ```kotlin
 * import app.foxlogin.server.TokenVerifier
 *
 * val claims = TokenVerifier().verify(bearerToken)
 * ```
 *
 * Uses only public keys. Never put a secret key (`sk_live_…`) or an organization API key
 * (`fk_live_…`) in an app. This SDK has no Management API client; use a server SDK for that
 * (`FoxLoginServer` in their naming). The names here are the same classes as in `app.foxlogin`
 * (which keeps them for existing code); import them one by one, not together with
 * `app.foxlogin.*` as a star import.
 */
package app.foxlogin.server

/** Verifies Fox Login session tokens (EdDSA and ML-DSA-44) with the deployment's key sets. */
public typealias TokenVerifier = app.foxlogin.TokenVerifier

/** A public key that verifies session tokens, with its algorithm. */
public typealias VerificationKey = app.foxlogin.VerificationKey

/** Options of [TokenVerifier.verify]: application, key sets or keys, issuer, pinned algorithm, discovery URL. */
public typealias VerifyOptions = app.foxlogin.VerifyOptions

/** The verified claims of a session token. */
public typealias SessionClaims = app.foxlogin.SessionClaims
