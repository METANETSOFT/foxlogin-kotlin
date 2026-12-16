package app.foxlogin

import app.foxlogin.frontend.social.NativeNonce
import app.foxlogin.frontend.social.NativeSignInResult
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
import kotlin.test.assertTrue

/** Native sign-in (`POST /v1/client/oauth/native`) and its nonce helper. */
class NativeSignInTest {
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

    @Test
    fun `the nonce's hash is the SHA-256 of the value in hex`() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", NativeNonce.sha256Hex("abc"))
        val n = NativeNonce.create()
        assertEquals(43, n.raw.length)
        assertEquals(NativeNonce.sha256Hex(n.raw), n.hashed)
        assertTrue(n.raw != NativeNonce.create().raw)
    }

    @Test
    fun `signs in, asks for the country, or asks to link`() =
        runTest {
            val session = testJson.encodeToString(Session(user = user, sessionId = "ses_1", accessToken = "at1", refreshToken = "rt1", expiresIn = 600))
            queue.enqueueResponse(json(200, session))
            queue.enqueueResponse(json(200, """{"status":"country_required","ticket":"fxc_1"}"""))
            queue.enqueueResponse(json(200, """{"status":"link_required","ticket":"fxc_2","region":"eu"}"""))
            queue.enqueueResponse(json(401, """{"error":{"code":"invalid_id_token","message":"No"}}"""))
            val fox = client()

            val done = fox.signInWithIdToken("google", "eyJ.a.b", "raw-nonce-0123456789", country = "NL") as NativeSignInResult.Completed
            assertEquals("usr_eu1_8f2c91a7", (done.result as SignInResult.SignedIn).user.id)
            val r = take()
            assertEquals("/v1/client/oauth/native", r.requestUrl?.encodedPath)
            assertEquals("pk_live_eu_x", r.getHeader("X-Fox-Publishable-Key"))
            assertEquals("""{"provider":"google","id_token":"eyJ.a.b","nonce":"raw-nonce-0123456789","country":"NL"}""", r.body.readUtf8())

            assertEquals(NativeSignInResult.CountryRequired("fxc_1"), fox.signInWithIdToken("apple", "eyJ.c.d", "raw-nonce-0123456789", name = "Elif Kaya"))
            assertEquals("""{"provider":"apple","id_token":"eyJ.c.d","nonce":"raw-nonce-0123456789","name":"Elif Kaya"}""", take().body.readUtf8())
            assertEquals(NativeSignInResult.LinkRequired("fxc_2", "eu"), fox.signInWithIdToken("google", "eyJ.e.f", "raw-nonce-0123456789"))
            take()
            assertEquals("invalid_id_token", assertFailsWith<FoxLoginError> { fox.signInWithIdToken("google", "x", "raw-nonce-0123456789") }.code)
            take()
            assertEquals("invalid_provider", assertFailsWith<FoxLoginError> { fox.signInWithIdToken("github", "x", "y") }.code)
        }
}
