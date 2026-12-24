package app.foxlogin

import app.foxlogin.frontend.FoxLoginFrontend
import app.foxlogin.frontend.hosted.createPkce
import app.foxlogin.frontend.magiclink.handleMagicLinkRedirect
import app.foxlogin.frontend.magiclink.sendMagicLink
import app.foxlogin.frontend.magiclink.signInWithMagicLink
import app.foxlogin.frontend.magiclink.signInWithMagicLinkCode
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Magic links with PKCE: the verifier, where it is kept, the sign-in calls and the six-digit code. */
class MagicLinkTest {
    private companion object {
        const val PK = "pk_live_eu_x"
        const val STORED = "foxlogin:pk_live_eu_x:magic"
        const val EMAIL = "a@b.com"
        const val CALLBACK = "myapp://auth"
        const val RETURN = "myapp://auth?fox_magic=fml_1&fox_region=eu"
        const val EU = "eu.auth.foxlogin.app"
        const val SEND = "/v1/client/sign_in/magic_link"
        const val VERIFY = "/v1/client/sign_in/magic_link/verify"
        const val CODE = "/v1/client/sign_in/magic_link/code"

        /** RFC 7636, Appendix B. */
        const val RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        const val RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

        const val SESSION =
            """{"user":{"id":"usr_eu_1","region":"EU","email":"a@b.com","email_verified":true,"country":"DE",""" +
                """"status":"active","created_at":"2026-12-10T00:00:00Z"},"session_id":"ses_1","access_token":"at1",""" +
                """"refresh_token":"rt1","token_type":"Bearer","expires_in":600}"""
        const val MFA = """{"status":"mfa_required","mfa_token":"mfa_1","factors":["totp"]}"""
    }

    private data class Call(val method: String, val host: String, val path: String, val body: String)

    private val calls = mutableListOf<Call>()
    private val storage = MemorySessionStorage()
    private var emailRegion = "EU"
    private var onSend: () -> Unit = {}
    private var verifyAnswer = 200 to SESSION
    private var codeAnswer = 200 to SESSION

    private val http =
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }.orEmpty()
                val path = req.url.encodedPath
                calls.add(Call(req.method, req.url.host, path, body))
                val answer =
                    when (path) {
                        "/v1/client/locate" ->
                            200 to """{"region":"$emailRegion","host":"https://${emailRegion.lowercase()}.auth.foxlogin.app"}"""
                        SEND -> onSend().let { 202 to """{"status":"link_sent"}""" }
                        VERIFY -> verifyAnswer
                        CODE -> codeAnswer
                        else -> error(404, "not_found")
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

    private fun error(status: Int, code: String): Pair<Int, String> = status to """{"error":{"code":"$code","message":"$code"}}"""

    private fun frontend(storage: SessionStorage = this.storage) = FoxLoginFrontend(publishableKey = PK, storage = storage, httpClient = http)

    private fun client() = FoxLoginClient(publishableKey = PK, storage = storage, httpClient = http)

    private fun tree(text: String): JsonObject = Json.parseToJsonElement(text).jsonObject

    /** The JSON bodies sent to [path], in order. */
    private fun sent(path: String): List<JsonObject> = calls.filter { it.path == path }.map { tree(it.body) }

    private fun JsonObject.text(name: String): String = getValue(name).jsonPrimitive.content

    private suspend fun storedVerifier(): String = tree(storage.get(STORED)!!).text("v")

    private suspend fun keep(verifier: String, ageMillis: Long) =
        storage.set(STORED, """{"v":"$verifier","at":${System.currentTimeMillis() - ageMillis}}""")

    @Test
    fun `the challenge is the S256 of the verifier`() =
        runTest {
            assertEquals(RFC_CHALLENGE, s256(RFC_VERIFIER))
            val pkce = createPkce()
            assertTrue(Regex("[A-Za-z0-9_-]{43}").matches(pkce.verifier))
            assertEquals(s256(pkce.verifier), pkce.challenge)

            keep(RFC_VERIFIER, 60_000)
            frontend().sendMagicLink(EMAIL, CALLBACK)
            assertEquals(RFC_CHALLENGE, sent(SEND).single().text("code_challenge"))
        }

    @Test
    fun `send stores a verifier before the request and sends its challenge`() =
        runTest {
            var atRequest: String? = null
            onSend = { atRequest = kotlinx.coroutines.runBlocking { storage.get(STORED) } }
            val before = System.currentTimeMillis()
            assertEquals("link_sent", frontend().sendMagicLink(EMAIL, CALLBACK).status)

            val raw = storage.get(STORED)!!
            val kept = tree(raw)
            assertEquals(setOf("v", "at"), kept.keys)
            assertTrue(Regex("[A-Za-z0-9_-]{43}").matches(kept.text("v")))
            assertTrue(kept.getValue("at").jsonPrimitive.long in before..System.currentTimeMillis())
            assertEquals(raw, atRequest)
            assertEquals(
                tree("""{"email":"$EMAIL","redirect_uri":"$CALLBACK","code_challenge":"${s256(kept.text("v"))}"}"""),
                sent(SEND).single(),
            )
        }

    @Test
    fun `asking again keeps the verifier and its time starts again`() =
        runTest {
            keep(RFC_VERIFIER, 14 * 60_000)
            val before = System.currentTimeMillis()
            val fox = frontend()
            repeat(2) {
                fox.sendMagicLink(EMAIL, CALLBACK)
                assertEquals(RFC_VERIFIER, storedVerifier())
                assertTrue(tree(storage.get(STORED)!!).getValue("at").jsonPrimitive.long >= before)
            }
            assertEquals(listOf(RFC_CHALLENGE, RFC_CHALLENGE), sent(SEND).map { it.text("code_challenge") })
        }

    @Test
    fun `an expired or malformed verifier is replaced`() =
        runTest {
            val fox = frontend()
            val now = System.currentTimeMillis()
            val unusable =
                listOf(
                    """{"v":"$RFC_VERIFIER","at":${now - 15 * 60_000}}""", "not json", "null", "[]", "",
                    """{"v":"$RFC_VERIFIER"}""", """{"v":1,"at":$now}""", """{"v":"","at":$now}""",
                    """{"v":"$RFC_VERIFIER","at":"soon"}""", """{"v":{},"at":$now}""",
                )
            for (bad in unusable) {
                storage.set(STORED, bad)
                assertEquals("magic_link_not_started", assertFailsWith<FoxLoginError> { fox.signInWithMagicLinkCode(EMAIL, "123456") }.code, bad)
                fox.sendMagicLink(EMAIL, CALLBACK)
                assertNotEquals(RFC_VERIFIER, storedVerifier(), bad)
                assertEquals(s256(storedVerifier()), sent(SEND).last().text("code_challenge"), bad)
            }
        }

    @Test
    fun `the link sends the verifier and removes it on success`() =
        runTest {
            val fox = frontend()
            fox.sendMagicLink(EMAIL, CALLBACK)
            val verifier = storedVerifier()
            assertIs<SignInResult.SignedIn>(assertIs<RedirectResult.Completed>(fox.handleMagicLinkRedirect(RETURN)).result)
            assertEquals(tree("""{"token":"fml_1","code_verifier":"$verifier"}"""), sent(VERIFY).single())
            assertNull(storage.get(STORED))
            assertEquals("at1", fox.getToken())
        }

    @Test
    fun `a second factor answer is a success too`() =
        runTest {
            verifyAnswer = 200 to MFA
            codeAnswer = 200 to MFA
            val fox = frontend()
            keep(RFC_VERIFIER, 0)
            assertIs<SignInResult.MfaRequired>(fox.signInWithMagicLink("fml_1", "eu"))
            assertNull(storage.get(STORED))
            keep(RFC_VERIFIER, 0)
            assertIs<SignInResult.MfaRequired>(fox.signInWithMagicLinkCode(EMAIL, "123456"))
            assertNull(storage.get(STORED))
        }

    @Test
    fun `an error keeps the verifier`() =
        runTest {
            verifyAnswer = error(400, "invalid_link")
            codeAnswer = error(400, "invalid_code")
            val fox = frontend()
            keep(RFC_VERIFIER, 60_000)
            val kept = storage.get(STORED)
            assertEquals("invalid_link", assertFailsWith<FoxLoginError> { fox.signInWithMagicLink("fml_1", "eu") }.code)
            assertEquals("invalid_code", assertFailsWith<FoxLoginError> { fox.signInWithMagicLinkCode(EMAIL, "000000") }.code)
            assertEquals(kept, storage.get(STORED))
        }

    @Test
    fun `the code goes to the region of the email with the verifier`() =
        runTest {
            emailRegion = "TR"
            val fox = frontend()
            fox.sendMagicLink(EMAIL, CALLBACK)
            val verifier = storedVerifier()
            assertIs<SignInResult.SignedIn>(fox.signInWithMagicLinkCode(EMAIL, "123456"))
            val call = calls.single { it.path == CODE }
            assertEquals("POST", call.method)
            assertEquals("tr.auth.foxlogin.app", call.host)
            assertEquals(tree("""{"email":"$EMAIL","code":"123456","code_verifier":"$verifier"}"""), tree(call.body))
            assertNull(storage.get(STORED))
        }

    @Test
    fun `a code without a verifier sends nothing`() =
        runTest {
            val e = assertFailsWith<FoxLoginError> { frontend().signInWithMagicLinkCode(EMAIL, "123456") }
            assertEquals(0, e.status)
            assertEquals(FoxLoginErrorCodes.MAGIC_LINK_NOT_STARTED, e.code)
            assertEquals("This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.", e.message)
            assertFalse(e.retryable)
            assertEquals(emptyList(), calls)
        }

    @Test
    fun `a link without a verifier is sent as before and the server refuses it`() =
        runTest {
            verifyAnswer = error(400, "link_other_browser")
            val fox = frontend()
            val e = assertFailsWith<FoxLoginError> { fox.handleMagicLinkRedirect(RETURN) }
            assertEquals(400, e.status)
            assertEquals(FoxLoginErrorCodes.LINK_OTHER_BROWSER, e.code)
            assertEquals(tree("""{"token":"fml_1"}"""), sent(VERIFY).single())
            assertNull(fox.currentUser())
        }

    @Test
    fun `a caller that keeps the verifier stores nothing`() =
        runTest {
            val fox = frontend()
            val mine = createPkce()
            fox.sendMagicLink(EMAIL, CALLBACK, mine.challenge)
            assertEquals(mine.challenge, sent(SEND).single().text("code_challenge"))
            assertNull(storage.get(STORED))

            // A verifier the client keeps for its own links is neither used nor removed.
            keep(RFC_VERIFIER, 0)
            val kept = storage.get(STORED)
            fox.sendMagicLink(EMAIL, CALLBACK, codeChallenge = mine.challenge)
            fox.signInWithMagicLink("fml_1", "eu", mine.verifier)
            fox.handleMagicLinkRedirect(RETURN, mine.verifier)
            fox.signInWithMagicLinkCode(EMAIL, "123456", mine.verifier)
            assertEquals(kept, storage.get(STORED))
            assertEquals(listOf(mine.verifier, mine.verifier), sent(VERIFY).map { it.text("code_verifier") })
            assertEquals(mine.verifier, sent(CODE).single().text("code_verifier"))
        }

    @Test
    fun `a second client on the same storage finds the verifier`() =
        runTest {
            val opened = frontend()
            frontend().sendMagicLink(EMAIL, CALLBACK)
            val verifier = storedVerifier()
            assertIs<RedirectResult.Completed>(opened.handleMagicLinkRedirect(RETURN))
            assertEquals(verifier, sent(VERIFY).single().text("code_verifier"))
            assertNull(storage.get(STORED))
        }

    @Test
    fun `the all-in-one client does the same`() =
        runTest {
            val fox = client()
            fox.sendMagicLink(EMAIL, CALLBACK)
            val first = storedVerifier()
            val back = fox.handleRedirect(RETURN, "state-of-a-social-sign-in")
            assertIs<SignInResult.SignedIn>(assertIs<RedirectResult.Completed>(back).result)
            assertEquals(first, sent(VERIFY).single().text("code_verifier"))
            assertNull(storage.get(STORED))

            fox.sendMagicLink(email = EMAIL, redirectUri = CALLBACK)
            val second = storedVerifier()
            assertNotEquals(first, second)
            assertIs<SignInResult.SignedIn>(fox.signInWithMagicLinkCode(EMAIL, "123456"))
            assertEquals(second, sent(CODE).single().text("code_verifier"))
            assertNull(storage.get(STORED))

            val mine = FoxLoginClient.createPkce()
            fox.sendMagicLink(EMAIL, CALLBACK, mine.challenge)
            fox.signInWithMagicLink("fml_1", null, mine.verifier)
            fox.signInWithMagicLinkCode(EMAIL, "123456", codeVerifier = mine.verifier)
            assertEquals(mine.challenge, sent(SEND).last().text("code_challenge"))
            assertEquals(mine.verifier, sent(VERIFY).last().text("code_verifier"))
            assertEquals(mine.verifier, sent(CODE).last().text("code_verifier"))
            assertNull(storage.get(STORED))

            // The calls as 1.12.0 callers write them still pick the old functions.
            fox.sendMagicLink(EMAIL, CALLBACK)
            fox.signInWithMagicLink("fml_1")
            assertNull(storage.get(STORED))
            fox.signInWithMagicLink("fml_1", null)
            fox.signInWithMagicLink(token = "fml_1", region = "eu")

            verifyAnswer = error(400, "link_other_browser")
            fox.sendMagicLink(EMAIL, CALLBACK)
            assertEquals("link_other_browser", assertFailsWith<FoxLoginError> { fox.handleRedirect(RETURN) }.code)
            assertIs<SignInResult.SignedIn>(fox.signInWithMagicLinkCode(EMAIL, "123456"), "the verifier was kept")
        }

    @Test
    fun `a storage that can't remove does not hide the sign-in`() =
        runTest {
            val stuck =
                object : SessionStorage by storage {
                    override suspend fun remove(key: String): Unit = throw IllegalStateException("read-only")
                }
            keep(RFC_VERIFIER, 0)
            assertIs<RedirectResult.Completed>(frontend(stuck).handleMagicLinkRedirect(RETURN))
            assertEquals(RFC_VERIFIER, sent(VERIFY).single().text("code_verifier"))
        }
}
