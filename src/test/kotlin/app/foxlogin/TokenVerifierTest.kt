package app.foxlogin

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.SecureRandom
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Server-side token verification (contract 0.10): EdDSA and ML-DSA-44, picked by the key. */
class TokenVerifierTest {
    private val random = SecureRandom()
    private val edPrivate = Ed25519PrivateKeyParameters(random)
    private val edPublic = edPrivate.generatePublicKey().encoded
    private val mlPair =
        MLDSAKeyPairGenerator().apply { init(MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_44)) }.generateKeyPair()
    private val mlPrivate = mlPair.private as MLDSAPrivateKeyParameters
    private val mlPublic = (mlPair.public as MLDSAPublicKeyParameters).encoded

    private val keys = mapOf(ED_KID to VerificationKey.ed25519(edPublic), ML_KID to VerificationKey.mlDsa44(mlPublic))

    private fun b64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun b64(text: String) = b64(text.toByteArray())

    private fun now() = System.currentTimeMillis() / 1000

    private fun claims(extra: String = "", iss: String = FOXLOGIN_ISSUER, exp: Long = now() + 600, sub: String = "usr_eu_1") =
        """{"iss":"$iss","sub":"$sub","rgn":"EU","app":"app_1","sid":"ses_1","labels":{"plan":"pro","roles":["owner"]},""" +
            """"iat":${now()},"exp":$exp$extra}"""

    /** A token whose header says [alg]; signed with ML-DSA-44 when [signWith] is ML-DSA-44, else Ed25519. */
    private fun token(alg: String, kid: String?, payload: String = claims(), signWith: String = alg): String {
        val header = if (kid == null) """{"alg":"$alg","typ":"JWT"}""" else """{"alg":"$alg","kid":"$kid","typ":"JWT"}"""
        val input = "${b64(header)}.${b64(payload)}"
        val bytes = input.toByteArray()
        val sig =
            if (signWith == VerificationKey.ML_DSA_44) {
                MLDSASigner().run {
                    init(true, mlPrivate)
                    update(bytes, 0, bytes.size)
                    generateSignature()
                }
            } else {
                Ed25519Signer().run {
                    init(true, edPrivate)
                    update(bytes, 0, bytes.size)
                    generateSignature()
                }
            }
        return "$input.${b64(sig)}"
    }

    private suspend fun refused(token: String, options: VerifyOptions = VerifyOptions(keys = keys, multiApp = true)): FoxLoginError =
        assertFailsWith<FoxLoginError> { TokenVerifier().verify(token, options) }

    @Test
    fun acceptsBothAlgorithmsWithTheKeyNamedByKid() = runTest {
        val verifier = TokenVerifier()
        val opts = VerifyOptions(keys = keys, applicationId = "app_1")
        val ed = verifier.verify(token("EdDSA", ED_KID), opts)
        assertEquals("usr_eu_1", ed.sub)
        assertEquals(LabelValue.of("pro"), ed.labels["plan"])
        assertTrue("owner" in ed.labels["roles"]!!)
        val ml = verifier.verify(token("ML-DSA-44", ML_KID, claims(""","amr":["pwd","totp"],"auth_time":${now()},"mfa":true""")), opts)
        assertEquals("EU", ml.rgn)
        assertEquals(listOf("pwd", "totp"), ml.amr)
        assertTrue(ml.mfa)
    }

    @Test
    fun aTokenCannotChooseItsAlgorithm() = runTest {
        // An ML-DSA-44 header naming the Ed25519 key, and the other way round.
        assertTrue("algorithm of its key" in refused(token("ML-DSA-44", ED_KID)).message!!)
        assertTrue("algorithm of its key" in refused(token("EdDSA", ML_KID)).message!!)
        for (alg in listOf("none", "HS256", "RS256", "ES256", "ML-DSA-65")) {
            val e = refused(token(alg, ED_KID, signWith = "EdDSA"))
            assertEquals("invalid_token", e.code)
            assertEquals(401, e.status)
            assertTrue("not accepted" in e.message!!)
        }
        val unsigned = "${b64("""{"alg":"none","kid":"$ED_KID"}""")}.${b64(claims())}."
        assertEquals("invalid_token", refused(unsigned).code)
        assertTrue("key id" in refused(token("EdDSA", null)).message!!)
        assertTrue("Unknown key id" in refused(token("EdDSA", "other")).message!!)
    }

    @Test
    fun theApplicationsAlgorithmCanBePinned() = runTest {
        val e = refused(token("EdDSA", ED_KID), VerifyOptions(keys = keys, algorithm = "ML-DSA-44", multiApp = true))
        assertTrue("signed with ML-DSA-44" in e.message!!)
        TokenVerifier().verify(token("ML-DSA-44", ML_KID), VerifyOptions(keys = keys, algorithm = "ML-DSA-44", multiApp = true))
        assertEquals("invalid_option", refused(token("EdDSA", ED_KID), VerifyOptions(keys = keys, algorithm = "RS256", multiApp = true)).code)
    }

    @Test
    fun signaturesAndClaimsAreCheckedForBothAlgorithms() = runTest {
        for ((alg, kid) in listOf("EdDSA" to ED_KID, "ML-DSA-44" to ML_KID)) {
            val good = token(alg, kid)
            val parts = good.split('.')
            val sig = Base64.getUrlDecoder().decode(parts[2]).also { it[10] = (it[10].toInt() xor 1).toByte() }
            assertTrue("Signature" in refused("${parts[0]}.${parts[1]}.${b64(sig)}").message!!)
            val otherPayload = "${parts[0]}.${b64(claims(sub = "usr_eu_2"))}.${parts[2]}"
            assertTrue("Signature" in refused(otherPayload).message!!)
            if (alg == "ML-DSA-44") {
                assertTrue("wrong length" in refused("${parts[0]}.${parts[1]}.${b64(ByteArray(64))}").message!!)
            }
            assertTrue("expired" in refused(token(alg, kid, claims(exp = now() - 61))).message!!)
            TokenVerifier().verify(token(alg, kid, claims(exp = now() - 30)), VerifyOptions(keys = keys, multiApp = true)) // leeway
            assertTrue("not valid yet" in refused(token(alg, kid, claims(""","nbf":${now() + 120}"""))).message!!)
            TokenVerifier().verify(token(alg, kid, claims(""","nbf":${now() + 30}""")), VerifyOptions(keys = keys, multiApp = true))
            assertTrue("issuer" in refused(token(alg, kid, claims(iss = "https://evil.example"))).message!!)
            assertTrue("subject" in refused(token(alg, kid, claims(sub = ""))).message!!)
            assertEquals("wrong_application",
                refused(token(alg, kid), VerifyOptions(keys = keys, applicationId = "app_2")).code)
            assertEquals("invalid_token", refused("abc.def").code)
        }
    }

    @Test
    fun theRfc9964ExampleVerifies() {
        val text = javaClass.getResourceAsStream("/fixtures/rfc9964-ml-dsa-44.json")!!.readBytes().decodeToString()
        val fixture = json.parseToJsonElement(text).jsonObject
        val jwk = fixture["jwk"]!!.jsonObject
        val jwks = """{"keys":[$jwk]}"""
        val key = TokenVerifier.parseJwksKeys(jwks)[jwk["kid"]!!.jsonPrimitive.content]!!
        assertEquals(VerificationKey.ML_DSA_44, key.algorithm)
        val parts = fixture["jws"]!!.jsonPrimitive.content.split('.')
        val input = "${parts[0]}.${parts[1]}".toByteArray()
        val signature = Base64.getUrlDecoder().decode(parts[2])
        assertTrue(TokenVerifier.verifyMlDsa44(key.publicKey, input, signature))
        signature[0] = (signature[0].toInt() xor 1).toByte()
        assertFalse(TokenVerifier.verifyMlDsa44(key.publicKey, input, signature))
    }

    @Test
    fun theJwksIsFetchedWithBothKeyTypesAndAnUnknownKidRefetchesAtMostEvery30Seconds() = runTest {
        var fetches = 0
        val jwks =
            """{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"$ED_KID","x":"${b64(edPublic)}"},""" +
                """{"kty":"AKP","alg":"ML-DSA-44","use":"sig","kid":"$ML_KID","pub":"${b64(mlPublic)}"},""" +
                """{"kty":"RSA","kid":"rsa","n":"x","e":"AQAB"}]}"""
        val http =
            OkHttpClient.Builder().addInterceptor { chain ->
                val req = chain.request()
                assertEquals("/.well-known/jwks.json", req.url.encodedPath)
                fetches++
                Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                    .body(jwks.toResponseBody("application/json".toMediaType())).build()
            }.build()
        var clock = 1_000_000L
        val verifier = TokenVerifier(http) { clock }
        verifier.verify(token("ML-DSA-44", ML_KID), VerifyOptions(multiApp = true))
        verifier.verify(token("EdDSA", ED_KID), VerifyOptions(multiApp = true))
        assertEquals(1, fetches)
        assertFailsWith<FoxLoginError> { verifier.verify(token("EdDSA", "new"), VerifyOptions(multiApp = true)) }
        assertEquals(1, fetches) // within 30 s of the last fetch
        clock += 31_000
        assertFailsWith<FoxLoginError> { verifier.verify(token("EdDSA", "new"), VerifyOptions(multiApp = true)) }
        assertEquals(2, fetches)
        clock += 60 * 60 * 1000L
        verifier.verify(token("EdDSA", ED_KID), VerifyOptions(multiApp = true))
        assertEquals(3, fetches) // expired after an hour
    }

    @Test
    fun aFailingJwksEndpointIsReported() = runTest {
        val http =
            OkHttpClient.Builder().addInterceptor { chain ->
                Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(503).message("down")
                    .body("{}".toResponseBody("application/json".toMediaType())).build()
            }.build()
        val e = assertFailsWith<FoxLoginError> { TokenVerifier(http).verify(token("EdDSA", ED_KID)) }
        assertEquals("jwks_fetch_failed", e.code)
        assertTrue(e.retryable)
    }

    @Test
    fun requireFreshAuthChecksAuthTimeAndTheSecondFactor() = runTest {
        val n = now()
        val fresh = TokenVerifier().verify(token("EdDSA", ED_KID, claims(""","auth_time":${n - 60}""")), VerifyOptions(keys = keys, multiApp = true))
        TokenVerifier.requireFreshAuth(fresh, maxAgeSeconds = 300)
        val e = assertFailsWith<FoxLoginError> { TokenVerifier.requireFreshAuth(fresh, maxAgeSeconds = 30) }
        assertEquals("step_up_required", e.code)
        assertEquals(403, e.status)
        assertEquals("password", e.details["factor"])
        assertEquals("mfa", assertFailsWith<FoxLoginError> { TokenVerifier.requireFreshAuth(fresh, mfa = true) }.details["factor"])
        val mfa = TokenVerifier().verify(token("ML-DSA-44", ML_KID, claims(""","auth_time":$n,"mfa":true,"mfa_time":${n - 600}""")),
            VerifyOptions(keys = keys, multiApp = true))
        TokenVerifier.requireFreshAuth(mfa, mfa = true)
        assertFailsWith<FoxLoginError> { TokenVerifier.requireFreshAuth(mfa, mfaMaxAgeSeconds = 300) }
    }

    private companion object {
        const val ED_KID = "eu-v1"
        const val ML_KID = "eu-pq-v1"
    }
}
