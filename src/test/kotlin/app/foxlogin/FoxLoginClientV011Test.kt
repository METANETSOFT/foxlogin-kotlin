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
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * SDK contract 0.11 client additions: sign-in with an identifier (email or username),
 * `locate` by username and `sign_in.username` in the app info. A fake transport answers like
 * the EU and TR region servers and records every call.
 */
class FoxLoginClientV011Test {
    private data class Call(val host: String, val path: String, val body: String) {
        val at: String get() = "$host$path"

        fun json(): JsonObject = kotlinx.serialization.json.Json.parseToJsonElement(body).jsonObject
    }

    private val calls = mutableListOf<Call>()

    private fun sessionJson(region: String = "TR"): String =
        """{"user":{"id":"usr_${region.lowercase()}_1","region":"$region","email":"a@b.com","email_verified":true,""" +
            """"country":"$region","status":"active","created_at":"2026-12-10T00:00:00Z"},"session_id":"ses_1",""" +
            """"access_token":"at1","refresh_token":"rt1","token_type":"Bearer","expires_in":600}"""

    private fun appConfig(username: Boolean?): String {
        val signIn = if (username == null) "" else ""","sign_in":{"password":true,"username":$username}"""
        return """{"id":"app_1"$signIn,"regions":{"hosts":{"EU":"https://eu.auth.foxlogin.app",""" +
            """"TR":"https://tr.auth.foxlogin.app"},"countries":{"TR":"TR"},"default":"EU"}}"""
    }

    private val locateTr = 200 to """{"region":"TR","host":"https://tr.auth.foxlogin.app/"}"""

    /** A client whose app info has `sign_in.username` = [username] (`null` = absent). */
    private fun client(username: Boolean?, route: (Call) -> Pair<Int, String>?): FoxLoginClient {
        val http =
            OkHttpClient.Builder()
                .addInterceptor { chain ->
                    val req = chain.request()
                    val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }.orEmpty()
                    val call = Call(host = req.url.host, path = req.url.encodedPath, body = body)
                    val answer =
                        when (call.path) {
                            "/v1/client/app" -> 200 to appConfig(username)
                            DISCOVERY_PATH -> 404 to """{"error":{"code":"not_found","message":"no document"}}"""
                            else -> {
                                calls.add(call)
                                route(call) ?: (404 to """{"error":{"code":"not_found","message":"no route ${call.at}"}}""")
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
    fun `app info exposes sign_in username, false when the server does not send it`() =
        runTest {
            assertTrue(client(true) { null }.getAppConfig().signIn.username)
            assertFalse(client(false) { null }.getAppConfig().signIn.username)
            assertFalse(client(null) { null }.getAppConfig().signIn.username)
        }

    @Test
    fun `signInWithIdentifier with a username locates by username and sends identifier`() =
        runTest {
            val fox =
                client(true) { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/locate" -> locateTr
                        "tr.auth.foxlogin.app/v1/client/sign_in" -> 200 to sessionJson()
                        else -> null
                    }
                }
            val r = fox.signInWithIdentifier(identifier = "ayse", password = "pw")
            assertIs<SignInResult.SignedIn>(r)
            assertEquals(listOf("eu.auth.foxlogin.app/v1/client/locate", "tr.auth.foxlogin.app/v1/client/sign_in"), calls.map { it.at })
            assertEquals(mapOf("username" to "ayse"), calls[0].json().mapValues { it.value.jsonPrimitive.content })
            val body = calls[1].json()
            assertEquals("ayse", body["identifier"]?.jsonPrimitive?.content)
            assertEquals("pw", body["password"]?.jsonPrimitive?.content)
            assertNull(body["email"])
        }

    @Test
    fun `signInWithIdentifier with an email locates by email`() =
        runTest {
            val fox =
                client(true) { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/locate" -> locateTr
                        "tr.auth.foxlogin.app/v1/client/sign_in" -> 200 to sessionJson()
                        else -> null
                    }
                }
            fox.signInWithIdentifier(identifier = "a@b.com", password = "pw")
            assertEquals("a@b.com", calls[0].json()["email"]?.jsonPrimitive?.content)
            assertNull(calls[0].json()["username"])
            assertEquals("a@b.com", calls[1].json()["identifier"]?.jsonPrimitive?.content)
        }

    @Test
    fun `without username sign-in the identifier is located as an email`() =
        runTest {
            val fox =
                client(false) { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/locate" -> locateTr
                        "tr.auth.foxlogin.app/v1/client/sign_in" -> 200 to sessionJson()
                        else -> null
                    }
                }
            fox.signInWithIdentifier(identifier = "ayse", password = "pw")
            assertEquals("ayse", calls[0].json()["email"]?.jsonPrimitive?.content)
            assertNull(calls[0].json()["username"])
        }

    @Test
    fun `signIn with email still sends email and password`() =
        runTest {
            val fox =
                client(true) { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/locate" -> locateTr
                        "tr.auth.foxlogin.app/v1/client/sign_in" -> 200 to sessionJson()
                        else -> null
                    }
                }
            fox.signIn(email = "a@b.com", password = "pw")
            val body = calls[1].json()
            assertEquals("a@b.com", body["email"]?.jsonPrimitive?.content)
            assertNull(body["identifier"])
        }

    @Test
    fun `a wrong username fails like a wrong password`() =
        runTest {
            val fox =
                client(true) { c ->
                    when (c.at) {
                        "eu.auth.foxlogin.app/v1/client/locate" -> 200 to """{"region":"EU","host":"https://eu.auth.foxlogin.app"}"""
                        "eu.auth.foxlogin.app/v1/client/sign_in" ->
                            401 to """{"error":{"code":"invalid_credentials","message":"wrong identifier or password"}}"""
                        else -> null
                    }
                }
            val e = assertFailsWith<FoxLoginError> { fox.signInWithIdentifier(identifier = "nobody", password = "pw") }
            assertEquals(401, e.status)
            assertEquals("invalid_credentials", e.code)
        }

    @Test
    fun `locate by username, email or phone`() =
        runTest {
            val fox = client(true) { c -> if (c.at == "eu.auth.foxlogin.app/v1/client/locate") locateTr else null }
            assertEquals(LocateResult(region = "TR", host = "https://tr.auth.foxlogin.app"), fox.locate(username = "ayse"))
            assertEquals("ayse", calls.last().json()["username"]?.jsonPrimitive?.content)
            fox.locate(email = "a@b.com")
            assertEquals("a@b.com", calls.last().json()["email"]?.jsonPrimitive?.content)
            fox.locate(phone = "+905551112233")
            assertEquals("+905551112233", calls.last().json()["phone"]?.jsonPrimitive?.content)
            assertEquals(3, calls.size)
        }

    @Test
    fun `locate needs exactly one field and passes server errors through`() =
        runTest {
            val fox =
                client(true) { c ->
                    if (c.at == "eu.auth.foxlogin.app/v1/client/locate") {
                        429 to """{"error":{"code":"rate_limited","message":"slow down"}}"""
                    } else {
                        null
                    }
                }
            assertEquals("invalid_field", assertFailsWith<FoxLoginError> { fox.locate() }.code)
            assertEquals("invalid_field", assertFailsWith<FoxLoginError> { fox.locate(email = "a@b.com", username = "a") }.code)
            assertTrue(calls.isEmpty())
            assertEquals("rate_limited", assertFailsWith<FoxLoginError> { fox.locate(username = "ayse") }.code)
        }
}
