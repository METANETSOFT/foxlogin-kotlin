package app.foxlogin

import app.foxlogin.frontend.identifiers.confirmIdentifierChange
import app.foxlogin.frontend.identifiers.listIdentifiers
import app.foxlogin.frontend.identifiers.startIdentifierChange
import app.foxlogin.frontend.identifiers.submitIdentifierChangeFactor
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.SecureRandom
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Flexible sign-in identifiers: nullable email, phone and username on the user, the
 * `requirements` sign-in outcome (never stored as signed in), sign-up by phone / username /
 * guest, identifier codes, identifier changes, the `req` claim and the new error codes.
 */
class FlexibleIdentifiersTest {
    private data class Call(val method: String, val path: String, val body: String, val auth: String?) {
        fun json(): JsonObject = Json.parseToJsonElement(body).jsonObject
    }

    private val calls = mutableListOf<Call>()

    private fun b64(text: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())

    /** An unsigned JWT-shaped token with [payload] (the client only reads claims). */
    private fun jwt(payload: String) = "${b64("""{"alg":"EdDSA"}""")}.${b64(payload)}.sig"

    private val phoneUser =
        """{"id":"usr_eu_2","region":"EU","email":null,"email_verified":false,"phone":"+905321234567",""" +
            """"phone_verified":true,"username":"ece","country":"TR","status":"active","created_at":"2026-12-13T00:00:00Z",""" +
            """"identifiers":[{"id":"idn_1","kind":"phone","value":"+905321234567","verified":true,""" +
            """"verified_at":"2026-12-13T00:00:00Z","primary":true,"source":"user","state":"active"},""" +
            """{"id":"idn_2","kind":"username","value":"ece","verified":true,"primary":true,"source":"guest","state":"active"}]}"""

    private fun session(user: String = phoneUser, access: String = "at1") =
        """{"user":$user,"session_id":"ses_1","access_token":"$access","refresh_token":"rt1","token_type":"Bearer","expires_in":600}"""

    private val requirementsToken = jwt("""{"sub":"usr_eu_2","req":["data_required","verification_required"]}""")

    private val requirementsAnswer =
        """{"user":$phoneUser,"session_id":"ses_1","access_token":"$requirementsToken","refresh_token":"rt1",""" +
            """"token_type":"Bearer","expires_in":600,"status":"requirements","requirements":["data_required",""" +
            """"verification_required"],"details":{"fields":["name"],"identifiers":["email"],"verify":[{"id":"idn_9",""" +
            """"kind":"email","value":"a@b.com"}]},"requirements_token":"$requirementsToken"}"""

    private val appConfig =
        """{"id":"app_1","sign_in":{"password":true,"username":true},"user_fields":{"fields":{"email":{"mode":"on"},""" +
            """"phone":{"mode":"optional"},"username":{"mode":"required"}},"custom":[{"key":"team","mode":"off",""" +
            """"off_since":"2026-12-01T00:00:00Z"}]},"identifiers":{"email":"optional","phone":"optional",""" +
            """"username":"required","guest":true,"default_calling_code":"90"}}"""

    private fun client(route: (Call) -> Pair<Int, String>?): FoxLoginClient {
        val http =
            OkHttpClient.Builder()
                .addInterceptor { chain ->
                    val req = chain.request()
                    val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }.orEmpty()
                    val call = Call(req.method, req.url.encodedPath, body, req.header("Authorization"))
                    val answer =
                        when (call.path) {
                            "/v1/client/app" -> 200 to appConfig
                            DISCOVERY_PATH -> 404 to """{"error":{"code":"not_found","message":"no document"}}"""
                            "/v1/client/locate" -> 200 to """{"region":"EU","host":"https://eu.auth.foxlogin.app"}"""
                            else -> {
                                calls.add(call)
                                route(call) ?: (404 to """{"error":{"code":"not_found","message":"no route ${call.path}"}}""")
                            }
                        }
                    Response.Builder()
                        .request(req)
                        .protocol(Protocol.HTTP_1_1)
                        .code(answer.first)
                        .message("fake")
                        .body(answer.second.toResponseBody("application/json".toMediaType()))
                        .build()
                }
                .build()
        return FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http)
    }

    @Test
    fun `a user without an email parses with phone, username and identifiers`() {
        val user = json.decodeFromString(User.serializer(), phoneUser)
        assertNull(user.email)
        assertFalse(user.emailVerified)
        assertEquals("+905321234567", user.phone)
        assertTrue(user.phoneVerified)
        assertEquals("ece", user.username)
        val ids = user.identifiers!!
        assertEquals(listOf("phone", "username"), ids.map { it.kind })
        assertTrue(ids[0].primary && ids[0].verified)
        assertEquals("guest", ids[1].source)
        // An old-style user (email, no identifier fields) still parses.
        val old =
            json.decodeFromString(
                User.serializer(),
                """{"id":"usr_eu_1","region":"EU","email":"a@b.com","email_verified":true,"country":"DE","status":"active","created_at":"x"}""",
            )
        assertEquals("a@b.com", old.email)
        assertNull(old.identifiers)
    }

    @Test
    fun `app info reads identifiers, the on alias and off_since`() =
        runTest {
            val cfg = client { null }.getAppConfig()
            val ids = cfg.identifiers!!
            assertTrue(ids.guest)
            assertEquals("90", ids.defaultCallingCode)
            assertEquals("required", ids.username)
            assertEquals("optional", cfg.fieldMode("email"))
            assertEquals("optional", cfg.userFields.fields.getValue("email").normalizedMode)
            assertEquals("2026-12-01T00:00:00Z", cfg.userFields.custom.single().offSince)
        }

    @Test
    fun `a requirements outcome is not stored and completeRequirements finishes the sign-in`() =
        runTest {
            val fox =
                client { c ->
                    when (c.path) {
                        "/v1/client/sign_in" -> 200 to requirementsAnswer
                        "/v1/client/profile" -> 200 to phoneUser
                        "/v1/client/requirements/complete" -> 200 to session()
                        else -> null
                    }
                }
            val r = fox.signInWithIdentifier("ece", "pw")
            assertIs<SignInResult.Requirements>(r)
            assertEquals(listOf("data_required", "verification_required"), r.requirements)
            assertEquals(listOf("name"), r.details.fields)
            assertEquals(listOf("email"), r.details.identifiers)
            assertEquals("idn_9", r.details.verify.single().id)
            assertEquals(requirementsToken, r.requirementsToken)
            assertNull(fox.currentUser(), "a restricted session is never stored")
            assertNull(fox.getToken())

            fox.updateProfile(name = "Ece", requirementsToken = r.requirementsToken)
            assertEquals("Bearer $requirementsToken", calls.last().auth)
            assertEquals("PATCH", calls.last().method)
            assertNull(fox.currentUser())

            val done = fox.completeRequirements(r.requirementsToken)
            assertIs<SignInResult.SignedIn>(done)
            assertEquals("Bearer $requirementsToken", calls.last().auth)
            assertEquals("/v1/client/requirements/complete", calls.last().path)
            assertEquals("usr_eu_2", fox.currentUser()?.id)
        }

    @Test
    fun `completeRequirements still owed returns Requirements with the same token`() =
        runTest {
            val fox =
                client { c ->
                    if (c.path == "/v1/client/requirements/complete") {
                        403 to """{"error":{"code":"requirements_pending","message":"m","details":{"requirements":["data_required"],""" +
                            """"details":{"fields":["name"],"identifiers":[],"verify":[]}}}}"""
                    } else {
                        null
                    }
                }
            val r = fox.completeRequirements(requirementsToken)
            assertIs<SignInResult.Requirements>(r)
            assertEquals(listOf("data_required"), r.requirements)
            assertEquals(listOf("name"), r.details.fields)
            assertEquals(requirementsToken, r.requirementsToken)
        }

    @Test
    fun `a session answer carrying a req token is refused, not stored`() =
        runTest {
            val fox =
                client { c -> if (c.path == "/v1/client/sign_in/mfa") 200 to session(access = requirementsToken) else null }
            val e = assertFailsWith<FoxLoginError> { fox.verifyMfa("mfa_1", "123456") }
            assertEquals(FoxLoginErrorCodes.REQUIREMENTS_PENDING, e.code)
            assertEquals(403, e.status)
            assertEquals(requirementsToken, e.details["requirements_token"])
            assertNull(fox.currentUser())
        }

    @Test
    fun `sign-up by phone answers verification_sent with the channel and sends no labels`() =
        runTest {
            val fox =
                client { c ->
                    when (c.path) {
                        "/v1/client/sign_up" -> 202 to """{"status":"verification_sent","channel":"phone"}"""
                        "/v1/client/sign_up/verify" -> 200 to session()
                        else -> null
                    }
                }
            val r = fox.signUp(phone = "+90 532 123 45 67", password = "pw-123456789", country = "TR")
            assertEquals("verification_sent", r.status)
            assertEquals("phone", r.channel)
            assertNull(r.result)
            val body = calls.single { it.path == "/v1/client/sign_up" }.json()
            assertEquals("+905321234567", body["phone"]!!.jsonPrimitive.content)
            assertFalse(body.containsKey("email"))
            assertFalse(body.containsKey("labels"))

            val v = fox.verifySignUp(phone = "+905321234567", code = "123456")
            assertIs<SignInResult.SignedIn>(v)
            assertEquals("+905321234567", calls.last().json()["phone"]!!.jsonPrimitive.content)
        }

    @Test
    fun `username-only sign-up signs in at once`() =
        runTest {
            val fox = client { c -> if (c.path == "/v1/client/sign_up") 200 to session() else null }
            val r = fox.signUp(username = "ece", password = "pw-123456789", country = "TR")
            assertEquals("signed_in", r.status)
            assertIs<SignInResult.SignedIn>(r.result)
            assertEquals("usr_eu_2", fox.currentUser()?.id)
            val e = assertFailsWith<FoxLoginError> { fox.signUp(password = "pw", country = "TR") }
            assertEquals(FoxLoginErrorCodes.MISSING_IDENTIFIER, e.code)
        }

    @Test
    fun `guest sign-up and guest_disabled`() =
        runTest {
            var enabled = true
            val fox =
                client { c ->
                    if (c.path != "/v1/client/sign_up/guest") {
                        null
                    } else if (enabled) {
                        200 to session()
                    } else {
                        403 to """{"error":{"code":"guest_disabled","message":"no guests"}}"""
                    }
                }
            assertIs<SignInResult.SignedIn>(fox.signUpAsGuest("TR"))
            assertEquals("TR", calls.last().json()["country"]!!.jsonPrimitive.content)
            enabled = false
            val e = assertFailsWith<FoxLoginError> { fox.signUpAsGuest("TR") }
            assertEquals(FoxLoginErrorCodes.GUEST_DISABLED, e.code)
            assertEquals(403, e.status)
        }

    @Test
    fun `identifier sign-in codes and password reset take the sign-in box string`() =
        runTest {
            val fox =
                client { c ->
                    when (c.path) {
                        "/v1/client/sign_in/code", "/v1/client/password_reset" -> 202 to """{"status":"code_sent"}"""
                        "/v1/client/sign_in/code/verify", "/v1/client/password_reset/confirm" -> 200 to session()
                        else -> null
                    }
                }
            assertEquals("code_sent", fox.sendIdentifierSignInCode("0532 123 45 67").status)
            assertEquals("0532 123 45 67", calls.last().json()["identifier"]!!.jsonPrimitive.content)
            assertIs<SignInResult.SignedIn>(fox.signInWithIdentifierCode("0532 123 45 67", "123456"))
            assertEquals("/v1/client/sign_in/code/verify", calls.last().path)
            fox.startPasswordResetWithIdentifier("+905321234567")
            assertEquals("+905321234567", calls.last().json()["identifier"]!!.jsonPrimitive.content)
            fox.confirmPasswordResetWithIdentifier("+905321234567", "123456", "new-password-1")
            assertEquals("123456", calls.last().json()["code"]!!.jsonPrimitive.content)
        }

    @Test
    fun `identifierKind follows the server's sign-in box rule`() {
        assertEquals("email" to "a@b.com", identifierKind(" a@b.com "))
        assertEquals("phone" to "+905321234567", identifierKind("+90 (532) 123-45-67"))
        assertEquals("phone" to "+905321234567", identifierKind("0532 123 45 67", "90"))
        assertEquals("phone" to "+491701234567", identifierKind("00491701234567", "90"))
        assertEquals("username" to "05321234567", identifierKind("05321234567"))
        assertEquals("username" to "ece", identifierKind("ece", "90"))
    }

    @Test
    fun `identifier change flow and its error codes`() =
        runTest {
            val change =
                """{"change":{"id":"chg_1","action":"change","kind":"email","steps":[{"step":"factor","done":false},""" +
                    """{"step":"new_code","done":false}],"factors":["totp","passkey"],""" +
                    """"expires_at":"2026-12-14T00:00:00Z"}}"""
            var factorEnrolled = true
            val fox =
                client { c ->
                    when (c.path) {
                        "/v1/client/sign_in" -> 200 to session()
                        "/v1/client/identifiers" ->
                            200 to """{"identifiers":[],"factors":{"totp":true,"passkey":false,"recovery_codes":true},"frozen":false}"""
                        "/v1/client/identifiers/changes" ->
                            if (factorEnrolled) {
                                201 to change
                            } else {
                                403 to """{"error":{"code":"strong_factor_required","message":"enable an authenticator app or a passkey first",""" +
                                    """"details":{"factors":["totp","passkey"]}}}"""
                            }
                        "/v1/client/identifiers/changes/chg_1/factor" -> 200 to change
                        "/v1/client/identifiers/changes/chg_1/confirm" -> 200 to """{"user":$phoneUser,"identifiers":[]}"""
                        else -> null
                    }
                }
            fox.signIn("a@b.com", "pw")
            val list = fox.listIdentifiers()
            assertTrue(list.factors.totp && list.factors.recoveryCodes)
            val started = fox.startIdentifierChange("change", "email", identifierId = "idn_1", value = "new@b.com")
            assertEquals("chg_1", started.id)
            assertEquals(listOf("factor", "new_code"), started.steps.map { it.step })
            val body = calls.last().json()
            assertEquals("idn_1", body["identifier_id"]!!.jsonPrimitive.content)
            assertEquals("Bearer at1", calls.last().auth)

            fox.submitIdentifierChangeFactor("chg_1", StrongFactor(totp = "123456"))
            assertEquals("123456", calls.last().json()["totp"]!!.jsonPrimitive.content)
            assertFailsWith<FoxLoginError> { fox.submitIdentifierChangeFactor("chg_1", StrongFactor()) }

            val done = fox.confirmIdentifierChange("chg_1", "654321")
            assertEquals("usr_eu_2", done.user?.id)
            assertEquals("usr_eu_2", fox.currentUser()?.id, "the stored user follows the change")

            factorEnrolled = false
            val e = assertFailsWith<FoxLoginError> { fox.startIdentifierChange("add", "phone", value = "+905321234567") }
            assertEquals(FoxLoginErrorCodes.STRONG_FACTOR_REQUIRED, e.code)
            assertEquals(listOf("totp", "passkey"), e.details["factors"])
        }

    @Test
    fun `updateProfile changing an identifier answers 409 identifier_change_2fa_required`() =
        runTest {
            val fox =
                client { c ->
                    when (c.path) {
                        "/v1/client/sign_in" -> 200 to session()
                        "/v1/client/profile" ->
                            409 to """{"error":{"code":"identifier_change_2fa_required","message":"change the phone with a strong factor",""" +
                                """"details":{"field":"phone","factors":["totp"],"steps":["factor","new_code"]}}}"""
                        else -> null
                    }
                }
            fox.signIn("a@b.com", "pw")
            val e = assertFailsWith<FoxLoginError> { fox.updateProfile(profile = mapOf("phone" to "+905321234567")) }
            assertEquals(409, e.status)
            assertEquals(FoxLoginErrorCodes.IDENTIFIER_CHANGE_2FA_REQUIRED, e.code)
            assertEquals("identifier_change_2fa_required", FoxLoginErrorCodes.IDENTIFIER_CHANGE_2FA_REQUIRED)
            assertEquals("identifier_change_required", FoxLoginErrorCodes.IDENTIFIER_CHANGE_REQUIRED)
            assertEquals("phone", e.details["field"])
            assertEquals(listOf("totp"), e.details["factors"])
            assertEquals(listOf("factor", "new_code"), e.details["steps"])
        }

    @Test
    fun `the token verifier refuses a token with a req claim and reads identifier claims`() =
        runTest {
            val priv = Ed25519PrivateKeyParameters(SecureRandom())
            val keys = mapOf("k1" to VerificationKey.ed25519(priv.generatePublicKey().encoded))
            val now = System.currentTimeMillis() / 1000

            fun signed(extra: String): String {
                val payload = """{"iss":"$FOXLOGIN_ISSUER","sub":"usr_eu_1","app":"app_1","iat":$now,"exp":${now + 600}$extra}"""
                val input = "${b64("""{"alg":"EdDSA","kid":"k1","typ":"JWT"}""")}.${b64(payload)}"
                val sig =
                    Ed25519Signer().run {
                        init(true, priv)
                        val bytes = input.toByteArray()
                        update(bytes, 0, bytes.size)
                        generateSignature()
                    }
                return "$input.${Base64.getUrlEncoder().withoutPadding().encodeToString(sig)}"
            }

            val claims =
                TokenVerifier().verify(
                    signed(""","phone_number":"+905321234567","phone_number_verified":true,"preferred_username":"ece""""),
                    VerifyOptions(keys = keys, multiApp = true),
                )
            assertNull(claims.email)
            assertEquals("+905321234567", claims.phoneNumber)
            assertEquals(true, claims.phoneNumberVerified)
            assertEquals("ece", claims.preferredUsername)
            assertTrue(claims.req.isEmpty())

            val e =
                assertFailsWith<FoxLoginError> {
                    TokenVerifier().verify(signed(""","req":["data_required"]"""), VerifyOptions(keys = keys, multiApp = true))
                }
            assertEquals(403, e.status)
            assertEquals(FoxLoginErrorCodes.REQUIREMENTS_PENDING, e.code)
            assertEquals(listOf("data_required"), e.details["requirements"])
            // An empty req list is a full session.
            TokenVerifier().verify(signed(""","req":[]"""), VerifyOptions(keys = keys, multiApp = true))
        }
}
