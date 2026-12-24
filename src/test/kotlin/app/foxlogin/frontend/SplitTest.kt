package app.foxlogin.frontend

import app.foxlogin.FoxLoginClient
import app.foxlogin.FoxLoginError
import app.foxlogin.RedirectResult
import app.foxlogin.SignInResult
import app.foxlogin.frontend.hosted.createPkce
import app.foxlogin.frontend.magiclink.handleMagicLinkRedirect
import app.foxlogin.frontend.passkeys.listPasskeys
import app.foxlogin.frontend.sms.sendSmsCode
import app.foxlogin.frontend.social.handleRedirect
import app.foxlogin.frontend.social.oauthSignInUrl
import app.foxlogin.server.TokenVerifier
import kotlinx.coroutines.test.runTest
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The frontend / server split, written as an app would: only public imports. The core has no
 * feature methods, feature packages work on the core through a fake transport, the all-in-one
 * client has everything, and the server package names the token verifier.
 */
class SplitTest {
    private val calls = mutableListOf<Pair<String, String>>()

    private fun fakeHttp(route: (String) -> Pair<Int, String>?): OkHttpClient =
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val at = req.url.host + req.url.encodedPath
                val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }.orEmpty()
                val answer =
                    if (req.url.encodedPath == "/.well-known/foxlogin-configuration" || req.url.encodedPath == "/v1/client/app") {
                        404 to """{"error":{"code":"not_found","message":"none"}}"""
                    } else {
                        calls.add(at to body)
                        route(at) ?: (404 to """{"error":{"code":"not_found","message":"no route $at"}}""")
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

    private val featureMethods =
        listOf(
            "sendSmsCode", "signInWithSms", "oauthSignInUrl", "googleSignInUrl", "handleRedirect", "exchangeGoogleCode",
            "completeGoogleSignUp", "sendMagicLink", "signInWithMagicLink", "signInWithMagicLinkCode", "setupTotp", "enableTotp",
            "disableTotp", "setupSmsMfa", "stepUp", "listPasskeys", "startPasskeyRegistration", "finishPasskeySignIn", "hostedSignInUrl",
            "handleHostedRedirect", "lookupInvitation", "acceptInvitation",
        )

    @Test
    fun `FoxLoginFrontend is the core without feature methods`() {
        val names = FoxLoginFrontend::class.java.methods.map { it.name }.toSet()
        for (m in listOf("signIn", "signUp", "startSignUp", "verifyMfa", "getToken", "refresh", "getProfile", "signOut", "locate", "request")) {
            assertTrue(m in names, m)
        }
        for (m in featureMethods) assertTrue(m !in names, "$m must not be on the core")
    }

    @Test
    fun `FoxLoginClient is the frontend with every feature as a member`() {
        val fox = FoxLoginClient(publishableKey = "pk_live_eu_x")
        assertIs<FoxLoginFrontend>(fox)
        val names = FoxLoginClient::class.java.declaredMethods.map { it.name }.toSet()
        for (m in featureMethods) assertTrue(m in names, m)
        assertEquals(43, FoxLoginClient.createPkce().verifier.length)
        assertEquals(43, createPkce().verifier.length)
    }

    @Test
    fun `feature functions work on the core`() =
        runTest {
            val f =
                FoxLoginFrontend(
                    publishableKey = "pk_live_eu_x",
                    httpClient =
                        fakeHttp { at ->
                            when (at) {
                                "eu.auth.foxlogin.app/v1/client/locate" -> 200 to """{"region":"EU","host":"https://eu.auth.foxlogin.app"}"""
                                "eu.auth.foxlogin.app/v1/client/sign_in/sms" -> 200 to """{"status":"code_sent"}"""
                                else -> null
                            }
                        },
                )
            assertEquals("code_sent", f.sendSmsCode("+90 532 123 45 67").status)
            assertTrue(calls.any { (at, body) -> at == "eu.auth.foxlogin.app/v1/client/sign_in/sms" && "+905321234567" in body })
            assertEquals("signed_out", assertFailsWith<FoxLoginError> { f.listPasskeys() }.code)
            assertTrue(f.oauthSignInUrl("github", "myapp://auth").startsWith("https://eu.auth.foxlogin.app/"))
        }

    @Test
    fun `social handleRedirect ignores magic links, magiclink handles them, FoxLoginClient does both`() =
        runTest {
            val magic = "myapp://auth?fox_magic=fml_1&fox_region=tr"
            val core = FoxLoginFrontend(publishableKey = "pk_live_eu_x", httpClient = fakeHttp { null })
            assertNull(core.handleRedirect(magic))
            assertNull(core.handleMagicLinkRedirect("myapp://auth?fox_code=fx1"))
            assertEquals(emptyList(), calls)

            val session =
                """{"user":{"id":"usr_tr_1","region":"TR","email":"a@b.com","email_verified":true,"country":"TR",""" +
                    """"status":"active","created_at":"2026-12-10T00:00:00Z"},"session_id":"ses_1","access_token":"at1",""" +
                    """"refresh_token":"rt1","token_type":"Bearer","expires_in":600}"""
            val full =
                FoxLoginClient(
                    publishableKey = "pk_live_eu_x",
                    httpClient = fakeHttp { at -> if (at == "tr.auth.foxlogin.app/v1/client/sign_in/magic_link/verify") 200 to session else null },
                )
            val r = full.handleRedirect(magic)
            assertIs<RedirectResult.Completed>(r)
            assertIs<SignInResult.SignedIn>(r.result)
            assertEquals(listOf("tr.auth.foxlogin.app/v1/client/sign_in/magic_link/verify"), calls.map { it.first })
            calls.clear()
            // A social return still goes through the social path on the all-in-one client.
            assertFailsWith<FoxLoginError> { full.handleRedirect("myapp://auth?fox_error=access_denied") }
        }

    @Test
    fun `app_foxlogin_server names the token verifier`() {
        assertSame(app.foxlogin.TokenVerifier::class.java, TokenVerifier::class.java)
        TokenVerifier() // constructible through the server name
    }
}
