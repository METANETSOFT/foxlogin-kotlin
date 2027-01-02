package app.foxlogin

import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.QueueDispatcher
import okhttp3.mockwebserver.RecordedRequest
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Mirrors the client-relevant cases in the TypeScript reference SDK's `test/sdk.test.js`:
 * region-from-key, sign-in stores a session and sends the publishable-key header, concurrent
 * [FoxLoginClient.getToken] calls share exactly one refresh HTTP call, a 401 on refresh signs
 * out, and a 429 with `Retry-After` surfaces on [FoxLoginError].
 */
class FoxLoginClientTest {
    private val testJson = Json { ignoreUnknownKeys = true }

    private val user =
        User(
            id = "usr_eu_1",
            region = "EU",
            email = "a@b.com",
            emailVerified = true,
            name = null,
            country = "DE",
            status = "active",
            labels = emptyMap(),
            createdAt = "2026-12-02T00:00:00Z",
            lastSignInAt = null,
        )

    private lateinit var server: MockWebServer
    private val queue = QueueDispatcher()

    /** Requests for the discovery document: answered 404 here (built-in hosts and paths), not from the queue. */
    private val discoveryRequests = AtomicInteger()

    @BeforeTest
    fun start() {
        server = MockWebServer()
        server.dispatcher =
            object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse =
                    if (request.requestUrl?.encodedPath == DISCOVERY_PATH) {
                        discoveryRequests.incrementAndGet()
                        MockResponse().setResponseCode(404)
                    } else {
                        queue.dispatch(request)
                    }
            }
        server.start()
    }

    private fun enqueue(response: MockResponse) = queue.enqueueResponse(response)

    /** The next request that is not for the discovery document. */
    private fun takeApiRequest(): RecordedRequest {
        while (true) {
            val r = server.takeRequest()
            if (r.requestUrl?.encodedPath != DISCOVERY_PATH) return r
        }
    }

    /** Requests other than for the discovery document. */
    private fun apiRequestCount(): Int = server.requestCount - discoveryRequests.get()

    @AfterTest
    fun stop() {
        server.shutdown()
    }

    private fun baseUrl(): String = server.url("/").toString().trimEnd('/')

    private fun newClient(publishableKey: String = "pk_live_eu_x"): FoxLoginClient =
        FoxLoginClient(
            publishableKey = publishableKey,
            baseUrl = baseUrl(),
            httpClient = OkHttpClient(),
            regionHosts = mapOf("EU" to baseUrl(), "tr" to "${baseUrl()}/"),
        )

    /** `/v1/client/locate` answer: the address signs in at the (mock) EU host. */
    private fun locateResponse(): MockResponse =
        jsonResponse(200, """{"region":"EU","host":"https://eu.auth.foxlogin.app"}""")

    private fun sessionJson(
        accessToken: String = "at1",
        refreshToken: String = "rt1",
        expiresIn: Long = 600,
    ): String =
        testJson.encodeToString(
            Session(
                user = user,
                sessionId = "ses_1",
                accessToken = accessToken,
                refreshToken = refreshToken,
                tokenType = "Bearer",
                expiresIn = expiresIn,
            ),
        )

    private fun tokenPairJson(accessToken: String, refreshToken: String): String =
        testJson.encodeToString(
            TokenPair(
                sessionId = "ses_1",
                accessToken = accessToken,
                refreshToken = refreshToken,
                tokenType = "Bearer",
                expiresIn = 600,
            ),
        )

    private fun jsonResponse(code: Int, body: String): MockResponse =
        MockResponse()
            .setResponseCode(code)
            .setHeader("Content-Type", "application/json")
            .setBody(body)

    @Test
    fun `region is parsed from the publishable key`() {
        assertEquals("tr", regionFromPublishableKey("pk_live_tr_abc"))
        assertEquals("eu", regionFromPublishableKey("pk_test_eu_abc"))

        val eu = FoxLoginClient(publishableKey = "pk_live_eu_x")
        assertEquals("https://eu.auth.foxlogin.app", eu.baseUrl)

        val error = assertFailsWith<FoxLoginError> { regionFromPublishableKey("pk_live_abc") }
        assertEquals("invalid_publishable_key", error.code)
    }

    @Test
    fun `sign-in stores the session and sends the publishable key header`() =
        runTest {
            enqueue(locateResponse())
            enqueue(jsonResponse(200, sessionJson()))

            val fox = newClient()
            val result = fox.signIn(email = "a@b.com", password = "pw")
            assertTrue(result is SignInResult.SignedIn)
            val signedInUser = (result as SignInResult.SignedIn).user
            assertEquals("usr_eu_1", signedInUser.id)

            assertEquals("/v1/client/locate", takeApiRequest().requestUrl?.encodedPath)
            val recorded = takeApiRequest()
            assertEquals("/v1/client/sign_in", recorded.requestUrl?.encodedPath)
            assertEquals("pk_live_eu_x", recorded.getHeader("X-Fox-Publishable-Key"))

            assertEquals("at1", fox.getToken())

            val state = fox.authState.value
            assertTrue(state is AuthState.SignedIn)
            assertEquals("usr_eu_1", (state as AuthState.SignedIn).user.id)
        }

    @Test
    fun `concurrent getToken calls share exactly one refresh HTTP call`() =
        runTest {
            enqueue(locateResponse())
            enqueue(jsonResponse(200, sessionJson(accessToken = "at1", refreshToken = "rt1", expiresIn = 30)))
            enqueue(jsonResponse(200, tokenPairJson(accessToken = "at2", refreshToken = "rt2")))

            val fox = newClient()
            fox.signIn(email = "a@b.com", password = "pw")

            val tokens =
                listOf(
                    async { fox.getToken() },
                    async { fox.getToken() },
                    async { fox.getToken() },
                ).map { it.await() }

            assertEquals(listOf("at2", "at2", "at2"), tokens)

            takeApiRequest() // locate
            takeApiRequest() // sign_in
            val refreshRequest = takeApiRequest()
            assertEquals("/v1/client/token", refreshRequest.requestUrl?.encodedPath)
            assertEquals(3, apiRequestCount(), "expected exactly one request to /v1/client/token")

            fox.close()
        }

    @Test
    fun `a 401 on refresh signs out`() =
        runTest {
            enqueue(locateResponse())
            enqueue(jsonResponse(200, sessionJson(accessToken = "at1", refreshToken = "rt1", expiresIn = 1)))
            enqueue(
                jsonResponse(401, """{"error":{"code":"invalid_refresh_token","message":"expired"}}"""),
            )

            val fox = newClient()
            fox.signIn(email = "a@b.com", password = "pw")

            assertNull(fox.getToken())
            assertEquals(AuthState.SignedOut, fox.authState.value)

            fox.close()
        }

    @Test
    fun `a 429 with Retry-After surfaces on FoxLoginError`() =
        runTest {
            enqueue(
                jsonResponse(429, """{"error":{"code":"rate_limited","message":"slow","retryable":true}}""")
                    .setHeader("Retry-After", "60"),
            )

            val fox = newClient(publishableKey = "pk_live_tr_x")

            val error =
                assertFailsWith<FoxLoginError> {
                    fox.signIn(email = "a@b.com", password = "pw")
                }
            assertEquals("rate_limited", error.code)
            assertEquals(60L, error.retryAfter)
            assertEquals(429, error.status)
            assertTrue(error.retryable)
        }

    @Test
    fun `passwordless and reset calls hit the right paths and store the session`() =
        runTest {
            enqueue(locateResponse()) // asked once, then cached for the address
            enqueue(jsonResponse(202, """{"status":"code_sent"}"""))
            enqueue(jsonResponse(200, sessionJson(accessToken = "at7", refreshToken = "rt7")))
            enqueue(jsonResponse(202, """{"status":"code_sent"}"""))
            enqueue(jsonResponse(200, sessionJson(accessToken = "at8", refreshToken = "rt8")))

            val fox = newClient(publishableKey = "pk_live_tr_x")

            assertEquals("code_sent", fox.sendSignInCode(email = "a@b.com").status)
            fox.signInWithCode(email = "a@b.com", code = "123456")
            assertEquals("at7", fox.getToken())

            assertEquals("code_sent", fox.startPasswordReset(email = "a@b.com").status)
            fox.confirmPasswordReset(email = "a@b.com", code = "654321", password = "new-password")
            assertEquals("at8", fox.getToken())

            assertEquals(5, apiRequestCount())
        }

    @Test
    fun `mfa_required is returned, nothing is stored, and verifyMfa finishes the sign-in`() =
        runTest {
            enqueue(locateResponse())
            enqueue(jsonResponse(200, """{"status":"mfa_required","mfa_token":"mfa_abc"}"""))
            enqueue(jsonResponse(200, sessionJson(accessToken = "at9", refreshToken = "rt9")))

            val fox = newClient()

            val result = fox.signIn(email = "a@b.com", password = "pw")
            assertTrue(result is SignInResult.MfaRequired)
            val mfaToken = (result as SignInResult.MfaRequired).mfaToken
            assertEquals("mfa_abc", mfaToken)
            assertEquals(AuthState.SignedOut, fox.authState.value)

            val user = fox.verifyMfa(mfaToken = mfaToken, code = "123456")
            assertEquals("usr_eu_1", user.id)
            assertEquals("at9", fox.getToken())

            takeApiRequest() // locate
            takeApiRequest() // sign_in
            val mfaRequest = takeApiRequest() // sign_in/mfa
            assertEquals("/v1/client/sign_in/mfa", mfaRequest.requestUrl?.encodedPath)
        }

    @Test
    fun `google - start URL, redirect parsing, code exchange, country step`() =
        runTest {
            enqueue(jsonResponse(200, sessionJson(accessToken = "at7", refreshToken = "rt7")))
            enqueue(
                jsonResponse(
                    200,
                    testJson.encodeToString(
                        Session(
                            user = user.copy(country = "TR", profile = mapOf("username" to kotlinx.serialization.json.JsonPrimitive("ayse"))),
                            sessionId = "ses_1",
                            accessToken = "at8",
                            refreshToken = "rt8",
                            expiresIn = 600,
                        ),
                    ),
                ),
            )

            val eu = FoxLoginClient(publishableKey = "pk_live_eu_x")
            assertEquals(
                "https://eu.auth.foxlogin.app/v1/oauth/google/start?publishable_key=pk_live_eu_x" +
                    "&redirect_uri=myapp%3A%2F%2Fauth&state=s1&code_challenge=c1&code_challenge_method=S256&country=TR",
                eu.googleSignInUrl(redirectUri = "myapp://auth", state = "s1", country = "TR", codeChallenge = "c1"),
            )
            assertTrue("code_challenge_method=S256" in eu.googleSignInUrl(redirectUri = "myapp://auth"))

            assertNull(parseGoogleRedirect("myapp://auth"))
            val bad = assertFailsWith<FoxLoginError> { parseGoogleRedirect("myapp://auth?fox_code=fx1&state=other", expectedState = "s1") }
            assertEquals("invalid_state", bad.code)

            val fox = newClient()
            val ok = parseGoogleRedirect("myapp://auth?fox_code=fx1&state=s1", expectedState = "s1")!!
            assertTrue(fox.exchangeGoogleCode(ok.code!!) is SignInResult.SignedIn)
            assertEquals("at7", fox.getToken())
            val tokenRequest = takeApiRequest()
            assertEquals("/v1/client/oauth/token", tokenRequest.requestUrl?.encodedPath)
            assertEquals("""{"code":"fx1"}""", tokenRequest.body.readUtf8())
            assertEquals("pk_live_eu_x", tokenRequest.getHeader("X-Fox-Publishable-Key"))

            val country = parseGoogleRedirect("myapp://auth?fox_status=country_required&fox_ticket=fxc_1")!!
            assertTrue(country.countryRequired)
            val done = fox.completeGoogleSignUp(ticket = country.ticket!!, country = "TR") as SignInResult.SignedIn
            assertEquals("TR", done.user.country)
            assertEquals("ayse", done.user.profile?.get("username")?.toString()?.trim('"'))
            assertEquals("""{"ticket":"fxc_1","country":"TR"}""", takeApiRequest().body.readUtf8())

            assertEquals("access_denied", parseGoogleRedirect("myapp://auth?fox_error=access_denied")!!.error)
        }

    @Test
    fun `app config, sign-up profile and field errors`() =
        runTest {
            enqueue(
                jsonResponse(
                    200,
                    """{"id":"app_1","name":"A","region":"EU","sign_in":{"password":true,"email_code":false},""" +
                        """"providers":{"google":{"enabled":true}},"user_fields":{"fields":{"username":{"mode":"required","editable":true}},""" +
                        """"custom":[{"key":"plan","label":"Plan","type":"select","mode":"optional","editable":true,"options":["free","pro"]}]},""" +
                        """"country_restriction":{"mode":"all","countries":[]}}""",
                ),
            )
            enqueue(jsonResponse(202, """{"status":"verification_sent"}"""))
            enqueue(
                jsonResponse(409, """{"error":{"code":"field_taken","message":"Taken","details":{"field":"username"}}}"""),
            )

            val fox = newClient()
            val app = fox.getAppConfig()
            val appRequest = takeApiRequest()
            assertEquals("GET", appRequest.method)
            assertEquals("/v1/client/app", appRequest.requestUrl?.encodedPath)
            assertEquals("pk_live_eu_x", appRequest.getHeader("X-Fox-Publishable-Key"))
            assertTrue(!app.signIn.emailCode)
            assertTrue(app.providers.google.enabled)
            assertEquals("required", app.fieldMode("username"))
            assertEquals("optional", app.fieldMode("plan"))
            assertEquals("off", app.fieldMode("phone"))
            assertEquals(listOf("free", "pro"), app.userFields.custom.single().options)

            fox.signUp(email = "a@b.com", password = "pw", country = "TR", profile = mapOf("username" to "ayse", "age" to 30))
            val sent = testJson.parseToJsonElement(takeApiRequest().body.readUtf8()) as kotlinx.serialization.json.JsonObject
            assertEquals("""{"username":"ayse","age":30}""", sent["profile"].toString())

            val error =
                assertFailsWith<FoxLoginError> {
                    fox.signUp(email = "b@b.com", password = "pw", country = "TR", profile = mapOf("username" to "taken"))
                }
            assertEquals(409, error.status)
            assertEquals("field_taken", error.code)
            assertEquals("username", error.details["field"])
        }

    @Test
    fun `profile - read and update with the access token`() =
        runTest {
            enqueue(locateResponse())
            enqueue(jsonResponse(200, sessionJson()))
            enqueue(jsonResponse(200, testJson.encodeToString(user.copy(profile = mapOf("username" to JsonPrimitive("a"))))))
            enqueue(
                jsonResponse(200, testJson.encodeToString(user.copy(name = "Ece", profile = mapOf("username" to JsonPrimitive("ece"))))),
            )

            val fox = newClient()
            val signedOut = assertFailsWith<FoxLoginError> { fox.getProfile() }
            assertEquals("signed_out", signedOut.code)
            assertEquals(401, signedOut.status)
            assertEquals(0, apiRequestCount())

            fox.signIn(email = "a@b.com", password = "pw")
            assertEquals(JsonPrimitive("a"), fox.getProfile().profile?.get("username"))
            val u = fox.updateProfile(name = "Ece", profile = mapOf("username" to "ece"))
            assertEquals("Ece", u.name)
            assertEquals(JsonPrimitive("ece"), fox.currentUser()?.profile?.get("username"))
            assertEquals("Ece", (fox.authState.value as AuthState.SignedIn).user.name)

            takeApiRequest() // locate
            takeApiRequest() // sign_in
            val get = takeApiRequest()
            assertEquals("GET", get.method)
            assertEquals("/v1/client/profile", get.requestUrl?.encodedPath)
            assertEquals("Bearer at1", get.getHeader("Authorization"))
            val patch = takeApiRequest()
            assertEquals("PATCH", patch.method)
            assertEquals("/v1/client/profile", patch.requestUrl?.encodedPath)
            assertEquals("Bearer at1", patch.getHeader("Authorization"))
            assertEquals("""{"name":"Ece","profile":{"username":"ece"}}""", patch.body.readUtf8())
        }

    /**
     * A fake transport like the JS test's `fetch`: records `host + path` of every call and answers
     * like two region servers (EU and TR) would. With [countries] = `{}` the app config does not
     * map TR, so a TR sign-up first lands at EU and is answered `wrong_region`.
     */
    private fun regionServers(hosts: MutableList<String>, countries: String = """{"TR":"TR"}"""): OkHttpClient {
        val tr = user.copy(id = "usr_tr_1", region = "TR", country = "TR")
        return OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val host = req.url.host
                val path = req.url.encodedPath
                if (path != DISCOVERY_PATH) hosts.add("$host$path") // the discovery request (404) is not counted
                val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }.orEmpty()
                val atTr = host.startsWith("tr.")
                val (code, text) =
                    when (path) {
                        "/v1/client/app" ->
                            200 to """{"id":"app_1","regions":{"hosts":{"EU":"https://eu.auth.foxlogin.app","TR":"https://tr.auth.foxlogin.app"},""" +
                                """"countries":$countries,"default":"EU"}}"""
                        "/v1/client/sign_up" ->
                            if (atTr) {
                                202 to """{"status":"verification_sent"}"""
                            } else {
                                409 to """{"error":{"code":"wrong_region","message":"x","details":{"region":"TR","host":"https://tr.auth.foxlogin.app"}}}"""
                            }
                        "/v1/client/sign_up/verify", "/v1/client/sign_in" ->
                            if (atTr) {
                                200 to testJson.encodeToString(Session(tr, "ses_3", "at3", "rt3", "Bearer", 600))
                            } else {
                                401 to """{"error":{"code":"invalid_credentials","message":"x"}}"""
                            }
                        "/v1/client/locate" -> {
                            val r = if (body.contains(".tr\"")) "TR" else "EU"
                            200 to """{"region":"$r","host":"https://${r.lowercase()}.auth.foxlogin.app"}"""
                        }
                        "/v1/client/token" -> 200 to tokenPairJson(accessToken = "at4", refreshToken = "rt4")
                        "/v1/client/sign_out" -> 204 to ""
                        else -> 404 to """{"error":{"code":"not_found","message":"x"}}"""
                    }
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(code)
                    .message("x")
                    .body(text.toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()
    }

    @Test
    fun `multi-region - sign-up goes to the country's region, sign-in to the address's region`() =
        runTest {
            val hosts = mutableListOf<String>()
            val http = regionServers(hosts)
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http)
            assertEquals("TR", fox.regionForCountry("tr"))
            assertEquals("EU", fox.regionForCountry("DE"))

            fox.signUp(email = "ayse@anka.com.tr", password = "correct horse battery", country = "tr")
            assertTrue("tr.auth.foxlogin.app/v1/client/sign_up" in hosts)
            assertFalse("eu.auth.foxlogin.app/v1/client/sign_up" in hosts, "never sent to the wrong region")
            fox.verifySignUp(email = "ayse@anka.com.tr", code = "123456")
            assertTrue("tr.auth.foxlogin.app/v1/client/sign_up/verify" in hosts)
            assertFalse(hosts.any { it.endsWith("/v1/client/locate") }, "the sign-up host is remembered")
            assertEquals("TR", fox.currentUser()?.region)
            fox.refresh()
            assertTrue("tr.auth.foxlogin.app/v1/client/token" in hosts, "refresh at the session's region")
            fox.signOut()
            assertTrue("tr.auth.foxlogin.app/v1/client/sign_out" in hosts)
            assertEquals(1, hosts.count { it.endsWith("/v1/client/app") }, "app config is cached")

            val fresh = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http)
            fresh.signIn(email = "ayse@anka.com.tr", password = "correct horse battery")
            assertTrue("eu.auth.foxlogin.app/v1/client/locate" in hosts)
            assertTrue("tr.auth.foxlogin.app/v1/client/sign_in" in hosts)
            assertFalse("eu.auth.foxlogin.app/v1/client/sign_in" in hosts)
            assertEquals("usr_tr_1", fresh.currentUser()?.id)

            val before = hosts.size
            val badEmail =
                assertFailsWith<FoxLoginError> {
                    fresh.signUp(email = "not-an-email", password = "x".repeat(10), country = "DE")
                }
            assertEquals("invalid_email", badEmail.code)
            assertEquals(0, badEmail.status)
            assertEquals("email", badEmail.details["field"])
            val badPhone =
                assertFailsWith<FoxLoginError> {
                    fresh.signUp(email = "a@b.co", password = "x".repeat(10), country = "DE", profile = mapOf("phone" to "0532 123"))
                }
            assertEquals("invalid_field", badPhone.code)
            assertEquals(0, badPhone.status)
            assertEquals("phone", badPhone.details["field"])
            assertEquals(before, hosts.size, "nothing is sent for invalid input")
            fox.close()
            fresh.close()
        }

    @Test
    fun `multi-region - wrong_region sign-up is retried once at the region's host`() =
        runTest {
            val hosts = mutableListOf<String>()
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = regionServers(hosts, countries = "{}"))
            fox.signUp(email = "ayse@anka.com.tr", password = "correct horse battery", country = "TR")
            assertEquals(
                listOf("eu.auth.foxlogin.app/v1/client/sign_up", "tr.auth.foxlogin.app/v1/client/sign_up"),
                hosts.filter { it.endsWith("/v1/client/sign_up") },
            )
            fox.verifySignUp(email = "ayse@anka.com.tr", code = "123456")
            assertEquals("tr.auth.foxlogin.app/v1/client/sign_up/verify", hosts.last())
        }

    @Test
    fun `google - the code is exchanged at fox_region`() =
        runTest {
            val r = parseGoogleRedirect("myapp://auth?fox_code=fx1&fox_region=tr")!!
            assertEquals("tr", r.region)
            enqueue(jsonResponse(200, sessionJson()))
            val fox = newClient()
            fox.exchangeGoogleCode(r.code!!, region = r.region)
            assertEquals("/v1/client/oauth/token", takeApiRequest().requestUrl?.encodedPath)
        }

    @Test
    fun validators() {
        assertTrue(isValidEmail("ayse@anka.com.tr"))
        assertFalse(isValidEmail("ayse@anka"))
        assertFalse(isValidEmail("a b@c.de"))
        assertFalse(isValidEmail("a@b..co"))
        assertEquals("+905321234567", normalizePhone("+90 (532) 123-45-67"))
        assertFalse(isValidPhone("05321234567"), "needs + and the country code")
        assertTrue(isValidPhone("+1 415 555 2671"))
        assertTrue(isValidUsername("ece_k"))
        assertFalse(isValidUsername("ec"))
        assertFalse(isValidUsername("a@b"))
    }

    @Test
    fun `2FA required by the application - setup and enable with the mfaToken finish the sign-in`() =
        runTest {
            enqueue(locateResponse())
            enqueue(jsonResponse(200, """{"status":"mfa_setup_required","mfa_token":"mfa_s1"}"""))
            enqueue(jsonResponse(200, """{"secret":"ABC","otpauth_url":"otpauth://totp/x"}"""))
            val session = sessionJson(accessToken = "at9", refreshToken = "rt9")
            enqueue(jsonResponse(200, """{"recovery_codes":[],""" + session.removePrefix("{")))
            enqueue(MockResponse().setResponseCode(204))

            val fox = newClient()
            val r = fox.signIn(email = "a@b.com", password = "pw")
            assertEquals(SignInResult.MfaSetupRequired("mfa_s1"), r)
            assertEquals(AuthState.SignedOut, fox.authState.value)

            assertEquals(TotpSetup(secret = "ABC", otpauthUrl = "otpauth://totp/x"), fox.setupTotp(mfaToken = "mfa_s1"))
            val done = fox.enableTotp(code = "123456", mfaToken = "mfa_s1")
            assertEquals(emptyList(), done.recoveryCodes)
            assertEquals("usr_eu_1", done.user?.id)
            assertEquals("at9", fox.getToken())

            // Signed in: the same calls use the access token.
            fox.disableTotp(code = "654321")

            takeApiRequest() // locate
            takeApiRequest() // sign_in
            val setup = takeApiRequest()
            assertEquals("/v1/client/mfa/totp/setup", setup.requestUrl?.encodedPath)
            assertEquals("""{"mfa_token":"mfa_s1"}""", setup.body.readUtf8())
            assertNull(setup.getHeader("Authorization"))
            val enable = takeApiRequest()
            assertEquals("/v1/client/mfa/totp/enable", enable.requestUrl?.encodedPath)
            assertEquals("""{"code":"123456","mfa_token":"mfa_s1"}""", enable.body.readUtf8())
            val disable = takeApiRequest()
            assertEquals("/v1/client/mfa/totp/disable", disable.requestUrl?.encodedPath)
            assertEquals("Bearer at9", disable.getHeader("Authorization"))
            assertEquals("pk_live_eu_x", disable.getHeader("X-Fox-Publishable-Key"))
            assertEquals("""{"code":"654321"}""", disable.body.readUtf8())
        }

    @Test
    fun `2FA calls without a session throw signed_out`() =
        runTest {
            val fox = newClient()
            assertEquals("signed_out", assertFailsWith<FoxLoginError> { fox.setupTotp() }.code)
            assertEquals("signed_out", assertFailsWith<FoxLoginError> { fox.disableTotp(code = "1") }.code)
            assertEquals(0, apiRequestCount())
        }

    @Test
    fun `google - profile_required carries the fields and completeGoogleSignUp sends them`() =
        runTest {
            val r = parseGoogleRedirect("myapp://auth?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=DE")!!
            assertTrue(r.profileRequired)
            assertFalse(r.countryRequired)
            assertEquals("fxc_2", r.ticket)
            assertEquals(listOf("username", "phone"), r.fields)
            assertEquals("DE", r.country)
            val noCountry = parseGoogleRedirect("myapp://auth?fox_status=profile_required&fox_ticket=fxc_3&fox_fields=username")!!
            assertNull(noCountry.country)
            assertEquals(listOf("username"), noCountry.fields)

            val fox = newClient()
            val bad =
                assertFailsWith<FoxLoginError> {
                    fox.completeGoogleSignUp(ticket = "fxc_2", profile = mapOf("username" to "ada", "phone" to "0532"))
                }
            assertEquals("invalid_field", bad.code)
            assertEquals(0, apiRequestCount(), "nothing is sent for an invalid phone")

            enqueue(
                jsonResponse(
                    200,
                    testJson.encodeToString(
                        Session(
                            user = user.copy(profile = mapOf("username" to JsonPrimitive("ada"))),
                            sessionId = "ses_1",
                            accessToken = "at5",
                            refreshToken = "rt5",
                            expiresIn = 600,
                        ),
                    ),
                ),
            )
            val s = fox.completeGoogleSignUp(ticket = "fxc_2", profile = mapOf("username" to "ada", "phone" to "+905321112233"))
            assertEquals("ada", ((s as SignInResult.SignedIn).user.profile?.get("username") as JsonPrimitive).content)
            assertEquals(
                """{"ticket":"fxc_2","profile":{"username":"ada","phone":"+905321112233"}}""",
                takeApiRequest().body.readUtf8(),
            )
            assertEquals("at5", fox.getToken())
        }

    @Test
    fun `checkIp reads the IP country decision`() =
        runTest {
            enqueue(jsonResponse(200, """{"country":"US","sign_up_allowed":false,"sign_in_allowed":true,"ip_check":true}"""))
            val fox = newClient()
            assertEquals(IpCheck(country = "US", signUpAllowed = false, signInAllowed = true, ipCheck = true), fox.checkIp())
            val req = takeApiRequest()
            assertEquals("GET", req.method)
            assertEquals("/v1/client/ip", req.requestUrl?.encodedPath)
            assertEquals("pk_live_eu_x", req.getHeader("X-Fox-Publishable-Key"))
        }

    @Test
    fun `SMS sign-in - locate by phone, send, verify`() =
        runTest {
            val calls = mutableListOf<Pair<String, String>>()
            val tr = user.copy(id = "usr_tr_1", region = "TR", country = "TR")
            val http =
                OkHttpClient.Builder()
                    .addInterceptor { chain ->
                        val req = chain.request()
                        val path = req.url.encodedPath
                        val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }.orEmpty()
                        if (path != DISCOVERY_PATH) calls.add("${req.url.host}$path" to body) // discovery (404) not counted
                        val (code, text) =
                            when (path) {
                                "/v1/client/app" -> 200 to """{"id":"app_1"}"""
                                "/v1/client/locate" ->
                                    if (body.contains("+905321234567")) {
                                        200 to """{"region":"TR","host":"https://tr.auth.foxlogin.app"}"""
                                    } else {
                                        200 to """{"region":"EU","host":"https://eu.auth.foxlogin.app"}"""
                                    }
                                "/v1/client/sign_in/sms" -> 202 to """{"status":"code_sent"}"""
                                "/v1/client/sign_in/sms/verify" ->
                                    if (body.contains("\"123456\"")) {
                                        200 to testJson.encodeToString(Session(tr, "ses_3", "at3", "rt3", "Bearer", 600))
                                    } else {
                                        401 to """{"error":{"code":"invalid_code","message":"x"}}"""
                                    }
                                else -> 404 to """{"error":{"code":"not_found","message":"x"}}"""
                            }
                        Response.Builder()
                            .request(req)
                            .protocol(Protocol.HTTP_1_1)
                            .code(code)
                            .message("x")
                            .body(text.toResponseBody("application/json".toMediaType()))
                            .build()
                    }
                    .build()
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http)

            val bad = assertFailsWith<FoxLoginError> { fox.sendSmsCode(phone = "0532") }
            assertEquals("invalid_field", bad.code)
            assertEquals("phone", bad.details["field"])
            assertTrue(calls.isEmpty(), "nothing is sent for an invalid phone")

            assertEquals(CodeSentResult("code_sent"), fox.sendSmsCode(phone = "+90 532 123 45 67"))
            assertEquals("eu.auth.foxlogin.app/v1/client/locate" to """{"phone":"+905321234567"}""", calls[0])
            assertEquals("tr.auth.foxlogin.app/v1/client/sign_in/sms" to """{"phone":"+905321234567"}""", calls[1])

            val r = fox.signInWithSms(phone = "+905321234567", code = "123456")
            assertTrue(r is SignInResult.SignedIn)
            assertEquals("at3", fox.getToken())
            assertEquals(1, calls.count { it.first.endsWith("/v1/client/locate") }, "the phone's host is cached")
            assertTrue(calls.any { it.first == "tr.auth.foxlogin.app/v1/client/sign_in/sms/verify" })
            assertEquals("TR", fox.currentUser()?.region)
            fox.close()
        }
}
