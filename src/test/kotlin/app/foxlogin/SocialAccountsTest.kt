package app.foxlogin

import app.foxlogin.frontend.social.NativeSignInResult
import app.foxlogin.frontend.social.parseGoogleRedirect
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.QueueDispatcher
import okhttp3.mockwebserver.RecordedRequest
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Unverified provider email (`email_code_required`) and linking social accounts while signed in. */
class SocialAccountsTest {
    private val testJson = Json { ignoreUnknownKeys = true }
    private val user =
        User(
            id = "usr_eu1_8f2c91a7",
            region = "EU",
            email = "elif@example.com",
            emailVerified = true,
            name = "Elif",
            country = "NL",
            status = "active",
            labels = emptyMap(),
            createdAt = "2026-12-02T00:00:00Z",
            lastSignInAt = null,
        )
    private lateinit var server: MockWebServer
    private val queue = QueueDispatcher()

    @BeforeTest
    fun start() {
        server = MockWebServer()
        server.dispatcher =
            object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse =
                    if (request.requestUrl?.encodedPath == DISCOVERY_PATH) MockResponse().setResponseCode(404) else queue.dispatch(request)
            }
        server.start()
    }

    @AfterTest
    fun stop() = server.shutdown()

    private fun baseUrl(): String = server.url("/").toString().trimEnd('/')

    private fun client(): FoxLoginClient =
        FoxLoginClient(publishableKey = "pk_live_eu_x", baseUrl = baseUrl(), httpClient = OkHttpClient(), regionHosts = mapOf("EU" to baseUrl()))

    private fun take(): RecordedRequest {
        while (true) {
            val r = server.takeRequest()
            if (r.requestUrl?.encodedPath != DISCOVERY_PATH) return r
        }
    }

    private fun json(code: Int, body: String) = MockResponse().setResponseCode(code).setHeader("Content-Type", "application/json").setBody(body)

    private fun session(token: String = "at1") =
        testJson.encodeToString(Session(user = user, sessionId = "ses_1", accessToken = token, refreshToken = "rt1", expiresIn = 600))

    @Test
    fun `reads email_code_required and social_link_ready returns`() =
        runTest {
            val r = parseGoogleRedirect("myapp://auth?fox_status=email_code_required&fox_ticket=fxc_1&fox_region=eu&state=s1", "s1")!!
            assertTrue(r.emailCodeRequired)
            assertTrue(!r.countryRequired && !r.profileRequired && !r.socialLinkReady)
            assertEquals("fxc_1", r.ticket)
            assertEquals("eu", r.region)
            val l = parseGoogleRedirect("myapp://auth?fox_status=social_link_ready&fox_ticket=fxc_2&fox_region=tr")!!
            assertTrue(l.socialLinkReady && !l.countryRequired)
            assertTrue(parseGoogleRedirect("myapp://auth?fox_status=country_required&fox_ticket=fxc_3")!!.countryRequired)

            val fox = client()
            assertEquals(
                RedirectResult.EmailCodeRequired("fxc_1", "eu"),
                fox.handleRedirect("myapp://auth?fox_status=email_code_required&fox_ticket=fxc_1&fox_region=eu&state=s1", "s1"),
            )
            assertEquals(
                RedirectResult.SocialLinkReady("fxc_2", "tr"),
                fox.handleRedirect("myapp://auth?fox_status=social_link_ready&fox_ticket=fxc_2&fox_region=tr"),
            )
            val inUse = assertFailsWith<FoxLoginError> { fox.handleRedirect("myapp://auth?fox_error=social_account_in_use") }
            assertEquals("social_account_in_use", inUse.code)
            assertTrue(!inUse.retryable)
        }

    @Test
    fun `native sign-in can ask for an email code`() =
        runTest {
            queue.enqueueResponse(json(200, """{"status":"email_code_required","ticket":"fxc_1","region":"eu"}"""))
            val fox = client()
            assertEquals(
                NativeSignInResult.EmailCodeRequired("fxc_1", "eu"),
                fox.signInWithIdToken("apple", "eyJ.a.b", "raw-nonce-0123456789"),
            )
            assertEquals("/v1/client/oauth/native", take().requestUrl?.encodedPath)
        }

    @Test
    fun `email code start and finish`() =
        runTest {
            queue.enqueueResponse(json(202, """{"status":"code_sent","email":"e•••@anka.io"}"""))
            queue.enqueueResponse(json(400, """{"error":{"code":"invalid_code","message":"No"}}"""))
            queue.enqueueResponse(json(200, session()))
            queue.enqueueResponse(json(200, """{"status":"country_required","ticket":"fxc_9"}"""))
            queue.enqueueResponse(json(200, """{"status":"link_required","ticket":"fxc_8","region":"tr"}"""))
            queue.enqueueResponse(json(200, """{"status":"mfa_required","mfa_token":"mfa_1","factors":["totp"]}"""))
            val fox = client()

            assertEquals(SocialEmailCodeSent("code_sent", "e•••@anka.io"), fox.startSocialEmailCode("fxc_1", region = "eu"))
            val s = take()
            assertEquals("POST", s.method)
            assertEquals("/v1/client/oauth/email_code/start", s.requestUrl?.encodedPath)
            assertEquals("pk_live_eu_x", s.getHeader("X-Fox-Publishable-Key"))
            assertNull(s.getHeader("Authorization"))
            assertEquals("""{"ticket":"fxc_1"}""", s.body.readUtf8())

            assertEquals("invalid_code", assertFailsWith<FoxLoginError> { fox.finishSocialEmailCode("fxc_1", "000000", region = "eu") }.code)
            assertEquals("""{"ticket":"fxc_1","code":"000000"}""", take().body.readUtf8())

            val done = fox.finishSocialEmailCode("fxc_1", "123456", country = "NL", region = "eu") as NativeSignInResult.Completed
            assertEquals("usr_eu1_8f2c91a7", (done.result as SignInResult.SignedIn).user.id)
            val f = take()
            assertEquals("/v1/client/oauth/email_code", f.requestUrl?.encodedPath)
            assertEquals("""{"ticket":"fxc_1","code":"123456","country":"NL"}""", f.body.readUtf8())
            assertEquals("usr_eu1_8f2c91a7", fox.currentUser()?.id)

            assertEquals(NativeSignInResult.CountryRequired("fxc_9"), fox.finishSocialEmailCode("fxc_2", "123456"))
            take()
            assertEquals(NativeSignInResult.LinkRequired("fxc_8", "tr"), fox.finishSocialEmailCode("fxc_3", "123456"))
            take()
            val mfa = fox.finishSocialEmailCode("fxc_4", "123456") as NativeSignInResult.Completed
            assertEquals(SignInResult.MfaRequired("mfa_1", listOf("totp")), mfa.result)
            take()
        }

    @Test
    fun `lists, links and unlinks social accounts with the session`() =
        runTest {
            queue.enqueueResponse(json(200, session("at_s")))
            queue.enqueueResponse(
                json(200, """{"data":[{"provider":"google","email":"a@b.co","linked_at":"2026-12-01T00:00:00Z","last_used_at":null}]}"""),
            )
            queue.enqueueResponse(json(200, """{"url":"https://eu.example/v1/oauth/github/start?link_token=x","expires_in":300}"""))
            queue.enqueueResponse(json(200, """{"provider":"github","email":null,"linked_at":"2026-12-16T00:00:00Z","last_used_at":null}"""))
            queue.enqueueResponse(json(200, """{"provider":"apple","email":"x@y.co","linked_at":"2026-12-16T00:00:00Z","last_used_at":null}"""))
            queue.enqueueResponse(MockResponse().setResponseCode(204))
            queue.enqueueResponse(json(409, """{"error":{"code":"last_sign_in_method","message":"No"}}"""))
            queue.enqueueResponse(
                json(403, """{"error":{"code":"reauthentication_required","message":"No","details":{"factors":["password"]}}}"""),
            )
            val fox = client()
            fox.signInWithIdToken("google", "eyJ.a.b", "raw-nonce-0123456789")
            take()

            assertEquals(listOf(SocialAccount("google", "a@b.co", "2026-12-01T00:00:00Z", null)), fox.listSocialAccounts())
            val l = take()
            assertEquals("GET", l.method)
            assertEquals("/v1/client/social_accounts", l.requestUrl?.encodedPath)
            assertEquals("Bearer at_s", l.getHeader("Authorization"))

            assertEquals(
                SocialLinkStart("https://eu.example/v1/oauth/github/start?link_token=x", 300),
                fox.startSocialLink("github", "myapp://auth", state = "s1"),
            )
            val st = take()
            assertEquals("POST", st.method)
            assertEquals("/v1/client/social_accounts/github/start", st.requestUrl?.encodedPath)
            assertEquals("Bearer at_s", st.getHeader("Authorization"))
            assertEquals("""{"redirect_uri":"myapp://auth","state":"s1"}""", st.body.readUtf8())

            assertEquals("github", fox.finishSocialLink("fxc_5").provider)
            val fin = take()
            assertEquals("/v1/client/social_accounts/finish", fin.requestUrl?.encodedPath)
            assertEquals("""{"ticket":"fxc_5"}""", fin.body.readUtf8())

            assertEquals("apple", fox.linkSocialNative("apple", "eyJ.c.d", "raw-nonce-0123456789").provider)
            val n = take()
            assertEquals("/v1/client/social_accounts/native", n.requestUrl?.encodedPath)
            assertEquals("Bearer at_s", n.getHeader("Authorization"))
            assertEquals("""{"provider":"apple","id_token":"eyJ.c.d","nonce":"raw-nonce-0123456789"}""", n.body.readUtf8())

            fox.unlinkSocialAccount("google")
            val d = take()
            assertEquals("DELETE", d.method)
            assertEquals("/v1/client/social_accounts/google", d.requestUrl?.encodedPath)
            assertEquals("Bearer at_s", d.getHeader("Authorization"))

            assertEquals("last_sign_in_method", assertFailsWith<FoxLoginError> { fox.unlinkSocialAccount("github") }.code)
            take()
            val reauth = assertFailsWith<FoxLoginError> { fox.startSocialLink("microsoft", "myapp://auth") }
            assertEquals("reauthentication_required", reauth.code)
            assertEquals(403, reauth.status)
            take()
            assertEquals("invalid_provider", assertFailsWith<FoxLoginError> { fox.linkSocialNative("github", "x", "y") }.code)
        }

    @Test
    fun `social account calls need a session`() =
        runTest {
            assertEquals("signed_out", assertFailsWith<FoxLoginError> { client().listSocialAccounts() }.code)
        }

    @Test
    fun `reads apple native_only from the app config`() {
        val p = testJson.decodeFromString<Providers>("""{"apple":{"enabled":true,"native_only":true},"google":{"enabled":true}}""")
        assertTrue(p.apple.enabled && p.apple.nativeOnly)
        assertTrue(!p.google.nativeOnly)
    }
}
