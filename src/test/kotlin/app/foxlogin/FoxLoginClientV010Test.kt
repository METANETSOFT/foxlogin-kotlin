package app.foxlogin

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import java.security.MessageDigest
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * SDK contract 0.10 client additions: sign-up in steps, password reset by link, step-up,
 * invitations, other providers and magic links, SMS two-factor, passkeys and the hosted pages.
 * A fake transport answers like the EU and TR region servers and records every call.
 */
class FoxLoginClientV010Test {
    private data class Call(
        val method: String,
        val host: String,
        val path: String,
        val query: String?,
        val body: String,
        val authorization: String?,
        val publishableKey: String?,
    ) {
        val at: String get() = "$host$path"

        fun json(): JsonObject = kotlinx.serialization.json.Json.parseToJsonElement(body).jsonObject
    }

    private val calls = mutableListOf<Call>()

    private fun userJson(id: String = "usr_tr_1", region: String = "TR"): String =
        """{"id":"$id","region":"$region","email":"a@b.com","email_verified":true,"country":"$region",""" +
            """"status":"active","created_at":"2026-12-10T00:00:00Z"}"""

    private fun sessionJson(at: String = "at1", rt: String = "rt1", sid: String = "ses_1", region: String = "TR"): String =
        """{"user":${userJson(region = region, id = "usr_${region.lowercase()}_1")},"session_id":"$sid","access_token":"$at",""" +
            """"refresh_token":"$rt","token_type":"Bearer","expires_in":600}"""

    private val appConfig =
        """{"id":"app_1","regions":{"hosts":{"EU":"https://eu.auth.foxlogin.app","TR":"https://tr.auth.foxlogin.app"},""" +
            """"countries":{"TR":"TR"},"default":"EU"}}"""

    /** A client whose transport answers with [route] (`null` = 404) and records every call. */
    private fun client(route: (Call) -> Pair<Int, String>?): FoxLoginClient {
        val http =
            OkHttpClient.Builder()
                .addInterceptor { chain ->
                    val req = chain.request()
                    val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }.orEmpty()
                    val call =
                        Call(
                            method = req.method,
                            host = req.url.host,
                            path = req.url.encodedPath,
                            query = req.url.encodedQuery,
                            body = body,
                            authorization = req.header("Authorization"),
                            publishableKey = req.header("X-Fox-Publishable-Key"),
                        )
                    val answer =
                        if (call.path == "/v1/client/app") {
                            200 to appConfig
                        } else if (call.path == DISCOVERY_PATH) {
                            // Not recorded: no document, so the built-in hosts and paths are used.
                            404 to """{"error":{"code":"not_found","message":"no document"}}"""
                        } else {
                            calls.add(call)
                            route(call) ?: (404 to """{"error":{"code":"not_found","message":"no route ${call.at}"}}""")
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

    private fun wrongRegion(): Pair<Int, String> =
        409 to """{"error":{"code":"wrong_region","message":"other region","details":{"region":"TR","host":"https://tr.auth.foxlogin.app/"}}}"""

    @Test
    fun `sign-up in steps - start follows wrong_region, code and complete go to the same region`() =
        runTest {
            val fox =
                client { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/sign_up/start" -> wrongRegion()
                        "tr.auth.foxlogin.app/v1/client/sign_up/start" -> 202 to """{"status":"verification_sent"}"""
                        "tr.auth.foxlogin.app/v1/client/sign_up/code" -> 200 to """{"status":"code_valid"}"""
                        "tr.auth.foxlogin.app/v1/client/sign_up/complete" -> 200 to sessionJson()
                        else -> null
                    }
                }

            val bad = assertFailsWith<FoxLoginError> { fox.startSignUp(email = "not-an-email", country = "DE") }
            assertEquals("invalid_email", bad.code)
            assertEquals(0, bad.status)
            assertTrue(calls.isEmpty(), "nothing is sent for a malformed email")

            // DE maps to EU, which answers wrong_region: the SDK follows it once.
            assertEquals("verification_sent", fox.startSignUp(email = "a@b.com", country = "DE").status)
            assertEquals("code_valid", fox.checkSignUpCode(email = "a@b.com", code = "123456").status)
            val done = fox.completeSignUp(email = "a@b.com", code = "123456", password = "pw", name = "Ayşe", profile = mapOf("username" to "ayse"))
            assertTrue(done is SignInResult.SignedIn)
            assertEquals("at1", fox.getToken())

            assertEquals(
                listOf(
                    "eu.auth.foxlogin.app/v1/client/sign_up/start",
                    "tr.auth.foxlogin.app/v1/client/sign_up/start",
                    "tr.auth.foxlogin.app/v1/client/sign_up/code",
                    "tr.auth.foxlogin.app/v1/client/sign_up/complete",
                ),
                calls.map { it.at },
            )
            assertEquals("""{"email":"a@b.com","country":"DE"}""", calls[0].body)
            assertEquals("pk_live_eu_x", calls[1].publishableKey)
            assertEquals(
                """{"email":"a@b.com","code":"123456","password":"pw","name":"Ayşe","profile":{"username":"ayse"}}""",
                calls[3].body,
            )
        }

    @Test
    fun `password reset by link - redirect_url, then check and confirm at the token's region`() =
        runTest {
            val fox =
                client { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/locate" -> 200 to """{"region":"TR","host":"https://tr.auth.foxlogin.app"}"""
                        "tr.auth.foxlogin.app/v1/client/password_reset" -> 202 to """{"status":"link_sent"}"""
                        "tr.auth.foxlogin.app/v1/client/password_reset/link/check" -> 200 to """{"status":"valid"}"""
                        "tr.auth.foxlogin.app/v1/client/password_reset/link/confirm" -> 200 to sessionJson(at = "at5")
                        else -> null
                    }
                }

            assertEquals("link_sent", fox.startPasswordReset(email = "a@b.com", redirectUrl = "myapp://reset").status)
            assertEquals("""{"email":"a@b.com","redirect_url":"myapp://reset"}""", calls[1].body)

            assertEquals("valid", fox.checkPasswordResetLink(token = "prt_tr_abc").status)
            assertTrue(fox.confirmPasswordResetLink(token = "prt_tr_abc", password = "new-password") is SignInResult.SignedIn)
            assertEquals("at5", fox.getToken())
            assertEquals("""{"token":"prt_tr_abc","password":"new-password"}""", calls.last().body)
            assertEquals("tr.auth.foxlogin.app", calls[2].host)
            assertEquals("tr.auth.foxlogin.app", calls[3].host)
        }

    @Test
    fun `step-up replaces the access token and keeps the refresh token`() =
        runTest {
            val fox =
                client { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/sign_in/magic_link/verify" ->
                            200 to sessionJson(region = "EU")
                        "eu.auth.foxlogin.app/v1/client/step_up" ->
                            200 to """{"access_token":"at_fresh","expires_in":600,"auth_time":1797000000,"amr":["pwd"],"mfa":false}"""
                        "eu.auth.foxlogin.app/v1/client/sign_out" -> 200 to """{"status":"signed_out"}"""
                        else -> null
                    }
                }

            val notSignedIn = assertFailsWith<FoxLoginError> { fox.stepUp(password = "pw") }
            assertEquals("signed_out", notSignedIn.code)

            fox.signInWithMagicLink(token = "fml_1")
            val both = assertFailsWith<FoxLoginError> { fox.stepUp(password = "pw", code = "123456") }
            assertEquals("invalid_field", both.code)
            assertEquals(0, both.status)
            assertFailsWith<FoxLoginError> { fox.stepUp() }

            val r = fox.stepUp(password = "pw")
            assertEquals(StepUpResult(authTime = 1797000000, amr = listOf("pwd"), mfa = false), r)
            assertEquals("at_fresh", fox.getToken())
            val stepUp = calls.single { it.path == "/v1/client/step_up" }
            assertEquals("Bearer at1", stepUp.authorization)
            assertEquals("""{"password":"pw"}""", stepUp.body)

            fox.signOut()
            assertEquals("""{"refresh_token":"rt1"}""", calls.last().body)
        }

    @Test
    fun `password change - a factor or a passkey step-up, then the change with the fresh token`() =
        runTest {
            var changes = 0
            val fox =
                client { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/sign_in/magic_link/verify" -> 200 to sessionJson(region = "EU")
                        "eu.auth.foxlogin.app/v1/client/password" ->
                            if (++changes == 1) {
                                403 to """{"error":{"code":"reauthentication_required","message":"x",""" +
                                    """"details":{"second_factor":true,"factors":["totp","passkey"]}}}"""
                            } else {
                                200 to """{"sessions_revoked":2}"""
                            }
                        "eu.auth.foxlogin.app/v1/client/step_up" ->
                            200 to """{"access_token":"at_code","expires_in":600,"auth_time":1797000000,"amr":["pwd","recovery","mfa"],"mfa":true}"""
                        "eu.auth.foxlogin.app/v1/client/step_up/passkey" ->
                            200 to """{"passkey_token":"pkt_s","options":{"publicKey":{"challenge":"abc"}},"expires_in":300}"""
                        "eu.auth.foxlogin.app/v1/client/step_up/passkey/verify" ->
                            200 to """{"access_token":"at_passkey","expires_in":600,"auth_time":1797000100,"amr":["pwd","passkey","mfa"],"mfa":true}"""
                        else -> null
                    }
                }
            fox.signInWithMagicLink(token = "fml_1")

            val refused = assertFailsWith<FoxLoginError> { fox.changePassword("pw", "new-pw-123") }
            assertEquals("reauthentication_required", refused.code)
            assertEquals(403, refused.status)

            val r = fox.stepUp(code = "abcd-efgh", factor = "recovery_code")
            assertEquals(listOf("pwd", "recovery", "mfa"), r.amr)
            assertEquals("at_code", fox.getToken())
            assertEquals("""{"code":"abcd-efgh","factor":"recovery_code"}""", calls.last().body)

            assertEquals("pkt_s", fox.startPasskeyStepUp().passkeyToken)
            val p = fox.stepUpWithPasskey("pkt_s", """{"id":"cred","type":"public-key"}""")
            assertEquals(StepUpResult(authTime = 1797000100, amr = listOf("pwd", "passkey", "mfa"), mfa = true), p)
            val verify = calls.last()
            assertEquals("/v1/client/step_up/passkey/verify", verify.path)
            assertEquals("Bearer at_code", verify.authorization)
            assertEquals("pkt_s", verify.json()["passkey_token"]?.jsonPrimitive?.content)
            assertNull(verify.json()["mfa_token"])

            assertEquals(2, fox.changePassword("pw", "new-pw-123"))
            val change = calls.last()
            assertEquals("Bearer at_passkey", change.authorization)
            assertEquals("""{"current_password":"pw","new_password":"new-pw-123"}""", change.body)

            fox.stepUp(password = "pw", factor = "sms")
            assertEquals("""{"password":"pw"}""", calls.last().body)
        }

    @Test
    fun `invitations - lookup and accept at the token's region, following wrong_region`() =
        runTest {
            val fox =
                client { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/invitations/lookup" -> wrongRegion()
                        "tr.auth.foxlogin.app/v1/client/invitations/lookup" ->
                            200 to """{"status":"pending","application":{"id":"app_1","name":"Shop"},"email":"a@b.com","country":"TR",""" +
                                """"inviter_name":"Ece","labels":{"team":"red"},"password":{"allowed":true,"required":true},""" +
                                """"user_fields":{"fields":{"username":{"mode":"required","editable":true}}}}"""
                        "tr.auth.foxlogin.app/v1/client/invitations/accept" -> 200 to sessionJson(at = "at_inv")
                        else -> null
                    }
                }

            // The token names EU, but the invitation lives in TR.
            val info = fox.lookupInvitation(token = "fit_eu_abc")
            assertEquals("Shop", info.application?.name)
            assertEquals("a@b.com", info.email)
            assertTrue(info.password.required)
            assertEquals("Ece", info.inviterName)
            assertEquals("required", info.userFields?.fields?.get("username")?.mode)

            val bad = assertFailsWith<FoxLoginError> { fox.acceptInvitation(token = "fit_tr_abc", profile = mapOf("phone" to "123")) }
            assertEquals("invalid_field", bad.code)

            assertTrue(fox.acceptInvitation(token = "fit_tr_abc", password = "pw", profile = mapOf("username" to "ayse")) is SignInResult.SignedIn)
            assertEquals("at_inv", fox.getToken())
            assertEquals(
                listOf(
                    "eu.auth.foxlogin.app/v1/client/invitations/lookup",
                    "tr.auth.foxlogin.app/v1/client/invitations/lookup",
                    "tr.auth.foxlogin.app/v1/client/invitations/accept",
                ),
                calls.map { it.at },
            )
            assertEquals("""{"token":"fit_tr_abc","password":"pw","profile":{"username":"ayse"}}""", calls[2].body)
        }

    @Test
    fun `providers, magic links and handleRedirect`() =
        runTest {
            val fox =
                client { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/locate" -> 200 to """{"region":"EU","host":"https://eu.auth.foxlogin.app"}"""
                        "eu.auth.foxlogin.app/v1/client/sign_in/magic_link" -> 202 to ""
                        "tr.auth.foxlogin.app/v1/client/sign_in/magic_link/verify" -> 200 to sessionJson(at = "at_magic")
                        "tr.auth.foxlogin.app/v1/client/oauth/token" -> 200 to sessionJson(at = "at_gh")
                        else -> null
                    }
                }

            assertEquals(
                "https://eu.auth.foxlogin.app/v1/oauth/github/start?publishable_key=pk_live_eu_x" +
                    "&redirect_uri=myapp%3A%2F%2Fauth&state=s1&code_challenge=c1&code_challenge_method=S256",
                fox.oauthSignInUrl(provider = "github", redirectUri = "myapp://auth", state = "s1", codeChallenge = "c1"),
            )
            assertTrue(fox.oauthSignInUrl("apple", "myapp://auth").contains("/v1/oauth/apple/start?"))
            val badProvider = assertFailsWith<FoxLoginError> { fox.oauthSignInUrl("facebook", "myapp://auth") }
            assertEquals("invalid_provider", badProvider.code)
            assertEquals(0, badProvider.status)
            assertEquals("provider", badProvider.details["field"])

            // An empty 202 still resolves to link_sent.
            assertEquals("link_sent", fox.sendMagicLink(email = "a@b.com", redirectUri = "myapp://auth").status)
            assertEquals(setOf("email", "redirect_uri", "code_challenge"), calls[1].json().keys)

            assertNull(fox.handleRedirect("myapp://auth?x=1"))

            // The state of a magic link is not compared: its PKCE verifier binds it to this client.
            val parsed = parseGoogleRedirect("myapp://auth?fox_magic=fml_1&fox_region=tr", expectedState = "s1")!!
            assertTrue(parsed.isMagicLink)
            assertEquals("tr", parsed.region)
            val magic = fox.handleRedirect("myapp://auth?fox_magic=fml_1&fox_region=tr", expectedState = "s1")
            assertTrue((magic as RedirectResult.Completed).result is SignInResult.SignedIn)
            assertEquals("at_magic", fox.getToken())
            assertEquals(setOf("token", "code_verifier"), calls.last().json().keys)

            val denied = assertFailsWith<FoxLoginError> { fox.handleRedirect("myapp://auth?fox_error=access_denied&state=s1", "s1") }
            assertEquals("access_denied", denied.code)
            assertEquals("The sign-in did not finish (access_denied).", denied.message)
            assertFalse(denied.retryable)
            assertFalse(assertFailsWith<FoxLoginError> { fox.handleRedirect("myapp://auth?fox_error=email_not_verified&state=s1", "s1") }.retryable)
            assertTrue(assertFailsWith<FoxLoginError> { fox.handleRedirect("myapp://auth?fox_error=server_error&state=s1", "s1") }.retryable)

            val wrongState = assertFailsWith<FoxLoginError> { fox.handleRedirect("myapp://auth?fox_code=fx1&state=other", "s1") }
            assertEquals("invalid_state", wrongState.code)

            assertEquals(
                RedirectResult.CountryRequired("fxc_1"),
                fox.handleRedirect("myapp://auth?fox_status=country_required&fox_ticket=fxc_1&state=s1", "s1"),
            )
            assertEquals(
                RedirectResult.ProfileRequired("fxc_2", listOf("username", "phone"), "TR"),
                fox.handleRedirect("myapp://auth?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=TR&state=s1", "s1"),
            )

            val gh = fox.handleRedirect("myapp://auth?fox_code=fx9&state=s1&fox_region=tr", "s1") as RedirectResult.Completed
            assertTrue(gh.result is SignInResult.SignedIn)
            assertEquals("at_gh", fox.getToken())
            assertEquals("tr.auth.foxlogin.app/v1/client/oauth/token", calls.last().at)
        }

    @Test
    fun `two-factor - factors, SMS code at sign-in, SMS setup with the mfaToken, send and remove`() =
        runTest {
            val fox =
                client { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/locate" -> 200 to """{"region":"EU","host":"https://eu.auth.foxlogin.app"}"""
                        "eu.auth.foxlogin.app/v1/client/sign_in" ->
                            if (c.json()["email"]?.jsonPrimitive?.content == "a@b.com") {
                                200 to """{"status":"mfa_required","mfa_token":"mfa_1","factors":["totp","sms","passkey"]}"""
                            } else {
                                200 to """{"status":"mfa_setup_required","mfa_token":"mfa_2","factors":["totp","sms"]}"""
                            }
                        "eu.auth.foxlogin.app/v1/client/sign_in/mfa/sms" -> 202 to """{"status":"code_sent"}"""
                        "eu.auth.foxlogin.app/v1/client/sign_in/mfa" -> 200 to sessionJson(at = "at_sms", region = "EU")
                        "eu.auth.foxlogin.app/v1/client/mfa/sms/setup" -> 202 to """{"status":"code_sent"}"""
                        "eu.auth.foxlogin.app/v1/client/mfa/sms/enable" ->
                            if (c.authorization == null) {
                                200 to """{"phone":"+90*******67",${sessionJson(at = "at_setup", region = "EU").removePrefix("{")}"""
                            } else {
                                200 to """{"phone":"+90*******67"}"""
                            }
                        "eu.auth.foxlogin.app/v1/client/mfa/sms/send" -> 202 to ""
                        "eu.auth.foxlogin.app/v1/client/mfa/sms/remove" -> 204 to ""
                        else -> null
                    }
                }

            val r = fox.signIn(email = "a@b.com", password = "pw") as SignInResult.MfaRequired
            assertEquals(listOf("totp", "sms", "passkey"), r.factors)
            assertEquals("code_sent", fox.sendMfaSmsCode(r.mfaToken).status)
            fox.verifyMfa(mfaToken = r.mfaToken, code = "123456", factor = "sms")
            assertEquals("at_sms", fox.getToken())
            assertEquals("""{"mfa_token":"mfa_1"}""", calls[2].body)
            assertEquals("""{"mfa_token":"mfa_1","code":"123456","factor":"sms"}""", calls[3].body)

            fox.signOut()
            val setup = fox.signIn(email = "c@b.com", password = "pw") as SignInResult.MfaSetupRequired
            assertEquals(listOf("totp", "sms"), setup.factors)
            val badPhone = assertFailsWith<FoxLoginError> { fox.setupSmsMfa(phone = "0532", mfaToken = setup.mfaToken) }
            assertEquals("invalid_field", badPhone.code)
            assertEquals("code_sent", fox.setupSmsMfa(phone = "+90 532 123 45 67", mfaToken = setup.mfaToken).status)
            val setupCall = calls.last()
            assertNull(setupCall.authorization)
            assertEquals("""{"phone":"+905321234567","mfa_token":"mfa_2"}""", setupCall.body)

            val enabled = fox.enableSmsMfa(code = "111111", mfaToken = setup.mfaToken)
            assertEquals("+90*******67", enabled.phone)
            assertEquals("usr_eu_1", enabled.user?.id)
            assertEquals("at_setup", fox.getToken())

            assertEquals("code_sent", fox.sendSmsMfaCode().status)
            assertEquals("Bearer at_setup", calls.last().authorization)
            fox.removeSmsMfa(code = "222222")
            assertEquals("""{"code":"222222"}""", calls.last().body)
            assertEquals("Bearer at_setup", calls.last().authorization)
        }

    @Test
    fun `passkeys - register, list, rename, delete, sign in and second factor`() =
        runTest {
            val options = """{"challenge":"Y2g","rp":{"id":"example.com"}}"""
            val fox =
                client { c ->
                    when ("${c.method} ${c.at}") {
                        "POST eu.auth.foxlogin.app/v1/client/sign_in/passkey" ->
                            200 to """{"passkey_token":"pkt_1","options":$options,"expires_in":300}"""
                        "POST eu.auth.foxlogin.app/v1/client/sign_in/passkey/verify" -> 200 to sessionJson(at = "at_pk", region = "EU")
                        "POST eu.auth.foxlogin.app/v1/client/passkeys/register/start" ->
                            200 to """{"passkey_token":"pkt_2","options":$options,"expires_in":300}"""
                        "POST eu.auth.foxlogin.app/v1/client/passkeys/register/finish" ->
                            200 to """{"id":"pk_1","name":"Pixel","backed_up":true,"created_at":"2026-12-10T00:00:00Z"}"""
                        "GET eu.auth.foxlogin.app/v1/client/passkeys" ->
                            200 to """{"data":[{"id":"pk_1","name":"Pixel","backed_up":true,"created_at":"2026-12-10T00:00:00Z"}]}"""
                        "PATCH eu.auth.foxlogin.app/v1/client/passkeys/pk%201" -> 200 to """{"id":"pk 1","name":"Phone"}"""
                        "DELETE eu.auth.foxlogin.app/v1/client/passkeys/pk_1" -> 204 to ""
                        "POST eu.auth.foxlogin.app/v1/client/locate" -> 200 to """{"region":"EU","host":"https://eu.auth.foxlogin.app"}"""
                        "POST eu.auth.foxlogin.app/v1/client/sign_in" ->
                            200 to """{"status":"mfa_required","mfa_token":"mfa_9","factors":["passkey"]}"""
                        "POST eu.auth.foxlogin.app/v1/client/sign_in/mfa/passkey" ->
                            200 to """{"passkey_token":"pkt_3","options":$options,"expires_in":300}"""
                        "POST eu.auth.foxlogin.app/v1/client/sign_in/mfa/passkey/verify" -> 200 to sessionJson(at = "at_pkmfa", region = "EU")
                        else -> null
                    }
                }

            val signedOut = assertFailsWith<FoxLoginError> { fox.startPasskeyRegistration() }
            assertEquals("signed_out", signedOut.code)

            val challenge = fox.startPasskeySignIn()
            assertEquals("pkt_1", challenge.passkeyToken)
            assertEquals(options, challenge.optionsJson)
            assertNull(calls.last().authorization)
            val credential = """{"id":"cred","type":"public-key","response":{"clientDataJSON":"e30"}}"""
            assertTrue(fox.finishPasskeySignIn(challenge.passkeyToken, credential) is SignInResult.SignedIn)
            assertEquals("""{"passkey_token":"pkt_1","credential":$credential}""", calls.last().body)
            assertEquals("at_pk", fox.getToken())

            val bad = assertFailsWith<FoxLoginError> { fox.finishPasskeyRegistration("pkt_2", "not json") }
            assertEquals("invalid_field", bad.code)
            assertEquals("credential", bad.details["field"])

            val reg = fox.startPasskeyRegistration()
            assertEquals("Bearer at_pk", calls.last().authorization)
            val pk = fox.finishPasskeyRegistration(reg.passkeyToken, credential, name = "Pixel")
            assertEquals(Passkey(id = "pk_1", name = "Pixel", backedUp = true, createdAt = "2026-12-10T00:00:00Z"), pk)
            assertEquals("""{"passkey_token":"pkt_2","credential":$credential,"name":"Pixel"}""", calls.last().body)
            assertEquals(listOf("pk_1"), fox.listPasskeys().map { it.id })
            assertEquals("Phone", fox.renamePasskey(id = "pk 1", name = "Phone").name)
            assertEquals("""{"name":"Phone"}""", calls.last().body)
            fox.deletePasskey(id = "pk_1")
            assertEquals("DELETE", calls.last().method)
            assertEquals("Bearer at_pk", calls.last().authorization)

            fox.signOut()
            val mfa = fox.signIn(email = "a@b.com", password = "pw") as SignInResult.MfaRequired
            assertEquals(listOf("passkey"), mfa.factors)
            val mfaChallenge = fox.startPasskeyMfa(mfa.mfaToken)
            assertEquals("""{"mfa_token":"mfa_9"}""", calls.last().body)
            val user = fox.finishPasskeyMfa(mfa.mfaToken, mfaChallenge.passkeyToken, kotlinx.serialization.json.Json.parseToJsonElement(credential))
            assertEquals("usr_eu_1", user.id)
            assertEquals("""{"mfa_token":"mfa_9","passkey_token":"pkt_3","credential":$credential}""", calls.last().body)
            assertEquals("at_pkmfa", fox.getToken())
        }

    @Test
    fun `hosted pages - PKCE, sign-in URL, state check, code exchange at fox_region, sign-out URL`() =
        runTest {
            val fox =
                client { c ->
                    when (c.at) {
                        "tr.auth.foxlogin.app/v1/client/hosted/token" -> 200 to sessionJson(at = "at_hosted", sid = "ses_hosted")
                        else -> null
                    }
                }

            val pkce = FoxLoginClient.createPkce()
            assertEquals(43, pkce.verifier.length)
            assertTrue(pkce.verifier.all { it.isLetterOrDigit() || it == '-' || it == '_' })
            val expected = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(pkce.verifier.toByteArray(Charsets.US_ASCII)),
            )
            assertEquals(expected, pkce.challenge)
            assertFalse(pkce.toString().contains(pkce.verifier))
            assertTrue(FoxLoginClient.createPkce().verifier != pkce.verifier)

            assertEquals(
                "https://eu.auth.foxlogin.app/hosted/sign-up?publishable_key=pk_live_eu_x&redirect_uri=myapp%3A%2F%2Fdone" +
                    "&state=st1&code_challenge=${pkce.challenge}&code_challenge_method=S256&locale=tr",
                fox.hostedSignInUrl(redirectUri = "myapp://done", state = "st1", codeChallenge = pkce.challenge, page = "sign-up", locale = "tr"),
            )
            assertTrue(fox.hostedSignInUrl("myapp://done", "st1", pkce.challenge).startsWith("https://eu.auth.foxlogin.app/hosted/sign-in?"))
            assertEquals("invalid_field", assertFailsWith<FoxLoginError> { fox.hostedSignInUrl("myapp://done", "st1", "c", page = "admin") }.code)
            assertEquals("invalid_state", assertFailsWith<FoxLoginError> { fox.hostedSignInUrl("myapp://done", "", "c") }.code)

            assertNull(fox.hostedSignOutUrl(redirectUri = "myapp://bye"))
            assertNull(fox.handleHostedRedirect("myapp://done?state=st1", "st1", pkce.verifier, "myapp://done"))
            val wrong = assertFailsWith<FoxLoginError> {
                fox.handleHostedRedirect("myapp://done?code=hc_1&state=other&fox_region=tr", "st1", pkce.verifier, "myapp://done")
            }
            assertEquals("invalid_state", wrong.code)
            assertEquals(400, wrong.status)
            assertTrue(calls.isEmpty(), "nothing is exchanged when the state differs")

            val result = fox.handleHostedRedirect("myapp://done?code=hc_1&state=st1&fox_region=tr", "st1", pkce.verifier, "myapp://done")
            assertTrue(result is SignInResult.SignedIn)
            assertEquals("at_hosted", fox.getToken())
            val exchange = calls.single()
            assertEquals("tr.auth.foxlogin.app/v1/client/hosted/token", exchange.at)
            assertEquals("""{"code":"hc_1","code_verifier":"${pkce.verifier}","redirect_uri":"myapp://done"}""", exchange.body)

            assertEquals(
                "https://tr.auth.foxlogin.app/hosted/sign-out?publishable_key=pk_live_eu_x&redirect_uri=myapp%3A%2F%2Fbye" +
                    "&session_id=ses_hosted&state=s2",
                fox.hostedSignOutUrl(redirectUri = "myapp://bye", state = "s2"),
            )
        }

    @Test
    fun `app config carries the 0_10 settings and older answers still parse`() {
        val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
        val app =
            json.decodeFromString(
                AppConfig.serializer(),
                """{"id":"app_1","sign_in":{"password":true,"email_code":true,"magic_link":true},""" +
                    """"providers":{"google":{"enabled":true},"github":{"enabled":true}},""" +
                    """"sign_up":{"mode":"invitation_only"},"password_reset":{"method":"link"},""" +
                    """"passkeys":{"enabled":true,"rp_id":"example.com"}}""",
            )
        assertTrue(app.signIn.magicLink)
        assertTrue(app.providers.github.enabled)
        assertFalse(app.providers.microsoft.enabled)
        assertEquals("invitation_only", app.signUp?.mode)
        assertEquals("link", app.passwordReset?.method)
        assertEquals(PasskeySettings(enabled = true, rpId = "example.com"), app.passkeys)

        val old = json.decodeFromString(AppConfig.serializer(), """{"id":"app_1"}""")
        assertNull(old.signUp)
        assertNull(old.passkeys)
        assertFalse(old.signIn.magicLink)
    }
}
