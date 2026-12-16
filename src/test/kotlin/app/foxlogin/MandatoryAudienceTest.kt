package app.foxlogin

import kotlinx.coroutines.test.runTest
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.SecureRandom
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * fox-operations#3960 regression test: every application in a region signs session tokens with
 * the same region key, so a valid signature alone never says which application issued a token.
 * An attacker who signs up for their own free application, sets labels like `role: admin` or a
 * victim's email, and sends their own validly-signed token to a customer backend that forgot to
 * check the application must be rejected by default, not silently accepted because the signature
 * checks out.
 */
class MandatoryAudienceTest {
    private val random = SecureRandom()
    private val edPrivate = Ed25519PrivateKeyParameters(random)
    private val edPublic = edPrivate.generatePublicKey().encoded
    private val keys = mapOf(KID to VerificationKey.ed25519(edPublic))

    private fun b64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun b64(text: String) = b64(text.toByteArray())

    private fun now() = System.currentTimeMillis() / 1000

    /** Signs an attacker-controlled token: [aud] (null to omit, simulating a pre-fix token), [legacyApp] (`app`
     * claim), and arbitrary [labels] such as a spoofed admin role. */
    private fun sign(aud: String?, legacyApp: String, labels: String = """{"role":"admin"}"""): String {
        val audPart = if (aud != null) ""","aud":"$aud"""" else ""
        val payload =
            """{"iss":"$FOXLOGIN_ISSUER","sub":"usr_attacker","rgn":"EU","app":"$legacyApp"$audPart,""" +
                """"sid":"ses_attacker","labels":$labels,"iat":${now()},"exp":${now() + 600}}"""
        val header = """{"alg":"EdDSA","kid":"$KID","typ":"JWT"}"""
        val input = "${b64(header)}.${b64(payload)}"
        val bytes = input.toByteArray()
        val sig = Ed25519Signer().run { init(true, edPrivate); update(bytes, 0, bytes.size); generateSignature() }
        return "$input.${b64(sig)}"
    }

    @Test
    fun verifyRequiresApplicationIdByDefaultAndRejectsCrossTenantTokens() = runTest {
        val verifier = TokenVerifier()

        // Attacker signs their own app's token for their own free app ("app_attacker"), with
        // spoofed admin labels. It is validly signed by the shared region key.
        val attackerToken = sign(aud = "app_attacker", legacyApp = "app_attacker")

        // 1. A customer backend that forgot to pass applicationId (the pre-fix default behavior
        // that caused #3960) must now be rejected outright, not silently accepted.
        val missing = assertFailsWith<FoxLoginError> { verifier.verify(attackerToken, VerifyOptions(keys = keys)) }
        assertEquals("missing_application_id", missing.code)
        assertEquals(401, missing.status)

        // 2. A victim backend that does pass its own applicationId ("app_victim") must reject
        // the attacker's token for a different application: the actual cross-tenant takeover.
        val wrong =
            assertFailsWith<FoxLoginError> {
                verifier.verify(attackerToken, VerifyOptions(keys = keys, applicationId = "app_victim"))
            }
        assertEquals("wrong_application", wrong.code)

        // 3. The same attacker, verifying against their own application id, succeeds: the check
        // is about cross-tenant separation, not about rejecting every token.
        val ok = verifier.verify(attackerToken, VerifyOptions(keys = keys, applicationId = "app_attacker"))
        assertEquals("usr_attacker", ok.sub)

        // 4. A backend that deliberately serves more than one of its own applications may opt
        // out explicitly with multiApp = true and check the audience itself.
        val multi = verifier.verify(attackerToken, VerifyOptions(keys = keys, multiApp = true))
        assertEquals("usr_attacker", multi.sub)

        // 5. Backward compatibility: a token signed before the aud claim existed (legacy "app"
        // only, no "aud") still falls back to applicationId/app for the comparison.
        val legacyToken = sign(aud = null, legacyApp = "app_legacy", labels = "{}")
        val legacyOk = verifier.verify(legacyToken, VerifyOptions(keys = keys, applicationId = "app_legacy"))
        assertEquals("usr_attacker", legacyOk.sub)
        val legacyWrong =
            assertFailsWith<FoxLoginError> {
                verifier.verify(legacyToken, VerifyOptions(keys = keys, applicationId = "app_victim"))
            }
        assertEquals("wrong_application", legacyWrong.code)
    }

    private companion object {
        const val KID = "eu-v1"
    }
}
