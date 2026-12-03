package app.foxlogin

import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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

    @BeforeTest
    fun start() {
        server = MockWebServer()
        server.start()
    }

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
        )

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
            server.enqueue(jsonResponse(200, sessionJson()))

            val fox = newClient()
            val result = fox.signIn(email = "a@b.com", password = "pw")
            assertTrue(result is SignInResult.SignedIn)
            val signedInUser = (result as SignInResult.SignedIn).user
            assertEquals("usr_eu_1", signedInUser.id)

            val recorded = server.takeRequest()
            assertEquals("pk_live_eu_x", recorded.getHeader("X-Fox-Publishable-Key"))

            assertEquals("at1", fox.getToken())

            val state = fox.authState.value
            assertTrue(state is AuthState.SignedIn)
            assertEquals("usr_eu_1", (state as AuthState.SignedIn).user.id)
        }

    @Test
    fun `concurrent getToken calls share exactly one refresh HTTP call`() =
        runTest {
            server.enqueue(jsonResponse(200, sessionJson(accessToken = "at1", refreshToken = "rt1", expiresIn = 30)))
            server.enqueue(jsonResponse(200, tokenPairJson(accessToken = "at2", refreshToken = "rt2")))

            val fox = newClient()
            fox.signIn(email = "a@b.com", password = "pw")

            val tokens =
                listOf(
                    async { fox.getToken() },
                    async { fox.getToken() },
                    async { fox.getToken() },
                ).map { it.await() }

            assertEquals(listOf("at2", "at2", "at2"), tokens)

            server.takeRequest() // sign_in
            val refreshRequest = server.takeRequest()
            assertEquals("/v1/client/token", refreshRequest.requestUrl?.encodedPath)
            assertEquals(2, server.requestCount, "expected exactly one request to /v1/client/token")

            fox.close()
        }

    @Test
    fun `a 401 on refresh signs out`() =
        runTest {
            server.enqueue(jsonResponse(200, sessionJson(accessToken = "at1", refreshToken = "rt1", expiresIn = 1)))
            server.enqueue(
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
            server.enqueue(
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
            server.enqueue(jsonResponse(202, """{"status":"code_sent"}"""))
            server.enqueue(jsonResponse(200, sessionJson(accessToken = "at7", refreshToken = "rt7")))
            server.enqueue(jsonResponse(202, """{"status":"code_sent"}"""))
            server.enqueue(jsonResponse(200, sessionJson(accessToken = "at8", refreshToken = "rt8")))

            val fox = newClient(publishableKey = "pk_live_tr_x")

            assertEquals("code_sent", fox.sendSignInCode(email = "a@b.com").status)
            fox.signInWithCode(email = "a@b.com", code = "123456")
            assertEquals("at7", fox.getToken())

            assertEquals("code_sent", fox.startPasswordReset(email = "a@b.com").status)
            fox.confirmPasswordReset(email = "a@b.com", code = "654321", password = "new-password")
            assertEquals("at8", fox.getToken())

            assertEquals(4, server.requestCount)
        }

    @Test
    fun `mfa_required is returned, nothing is stored, and verifyMfa finishes the sign-in`() =
        runTest {
            server.enqueue(jsonResponse(200, """{"status":"mfa_required","mfa_token":"mfa_abc"}"""))
            server.enqueue(jsonResponse(200, sessionJson(accessToken = "at9", refreshToken = "rt9")))

            val fox = newClient()

            val result = fox.signIn(email = "a@b.com", password = "pw")
            assertTrue(result is SignInResult.MfaRequired)
            val mfaToken = (result as SignInResult.MfaRequired).mfaToken
            assertEquals("mfa_abc", mfaToken)
            assertEquals(AuthState.SignedOut, fox.authState.value)

            val user = fox.verifyMfa(mfaToken = mfaToken, code = "123456")
            assertEquals("usr_eu_1", user.id)
            assertEquals("at9", fox.getToken())

            server.takeRequest() // sign_in
            val mfaRequest = server.takeRequest() // sign_in/mfa
            assertEquals("/v1/client/sign_in/mfa", mfaRequest.requestUrl?.encodedPath)
        }

    @Test
    fun `google - start URL, redirect parsing, code exchange, country step`() =
        runTest {
            server.enqueue(jsonResponse(200, sessionJson(accessToken = "at7", refreshToken = "rt7")))
            server.enqueue(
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
                    "&redirect_uri=myapp%3A%2F%2Fauth&state=s1&country=TR",
                eu.googleSignInUrl(redirectUri = "myapp://auth", state = "s1", country = "TR"),
            )
            assertTrue("state=" !in eu.googleSignInUrl(redirectUri = "myapp://auth"))

            assertNull(parseGoogleRedirect("myapp://auth"))
            val bad = assertFailsWith<FoxLoginError> { parseGoogleRedirect("myapp://auth?fox_code=fx1&state=other", expectedState = "s1") }
            assertEquals("invalid_state", bad.code)

            val fox = newClient()
            val ok = parseGoogleRedirect("myapp://auth?fox_code=fx1&state=s1", expectedState = "s1")!!
            assertTrue(fox.exchangeGoogleCode(ok.code!!) is SignInResult.SignedIn)
            assertEquals("at7", fox.getToken())
            val tokenRequest = server.takeRequest()
            assertEquals("/v1/client/oauth/token", tokenRequest.requestUrl?.encodedPath)
            assertEquals("""{"code":"fx1"}""", tokenRequest.body.readUtf8())
            assertEquals("pk_live_eu_x", tokenRequest.getHeader("X-Fox-Publishable-Key"))

            val country = parseGoogleRedirect("myapp://auth?fox_status=country_required&fox_ticket=fxc_1")!!
            assertTrue(country.countryRequired)
            val done = fox.completeGoogleSignUp(ticket = country.ticket!!, country = "TR") as SignInResult.SignedIn
            assertEquals("TR", done.user.country)
            assertEquals("ayse", done.user.profile?.get("username")?.toString()?.trim('"'))
            assertEquals("""{"ticket":"fxc_1","country":"TR"}""", server.takeRequest().body.readUtf8())

            assertEquals("access_denied", parseGoogleRedirect("myapp://auth?fox_error=access_denied")!!.error)
        }

    @Test
    fun `app config, sign-up profile and field errors`() =
        runTest {
            server.enqueue(
                jsonResponse(
                    200,
                    """{"id":"app_1","name":"A","region":"EU","sign_in":{"password":true,"email_code":false},""" +
                        """"providers":{"google":{"enabled":true}},"user_fields":{"fields":{"username":{"mode":"required","editable":true}},""" +
                        """"custom":[{"key":"plan","label":"Plan","type":"select","mode":"optional","editable":true,"options":["free","pro"]}]},""" +
                        """"country_restriction":{"mode":"all","countries":[]}}""",
                ),
            )
            server.enqueue(jsonResponse(202, """{"status":"verification_sent"}"""))
            server.enqueue(
                jsonResponse(409, """{"error":{"code":"field_taken","message":"Taken","details":{"field":"username"}}}"""),
            )

            val fox = newClient()
            val app = fox.getAppConfig()
            val appRequest = server.takeRequest()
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
            val sent = testJson.parseToJsonElement(server.takeRequest().body.readUtf8()) as kotlinx.serialization.json.JsonObject
            assertEquals("""{"username":"ayse","age":30}""", sent["profile"].toString())

            val error =
                assertFailsWith<FoxLoginError> {
                    fox.signUp(email = "b@b.com", password = "pw", country = "TR", profile = mapOf("username" to "taken"))
                }
            assertEquals(409, error.status)
            assertEquals("field_taken", error.code)
            assertEquals("username", error.details["field"])
        }
}
