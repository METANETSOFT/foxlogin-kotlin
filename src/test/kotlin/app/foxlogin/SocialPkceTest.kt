package app.foxlogin

import app.foxlogin.frontend.hosted.createPkce
import kotlinx.coroutines.runBlocking
import okhttp3.HttpUrl.Companion.toHttpUrl
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull

/** fox-operations#4043: social sign-in always has state and PKCE. */
class SocialPkceTest {
    private val cb = "myapp://auth"

    @Test
    fun onePairAndUnstartedOrForeignReturnsAreRefused() =
        runBlocking {
            val fox = FoxLoginClient("pk_live_eu_x")
            assertEquals("invalid_state", assertFailsWith<FoxLoginError> { fox.handleRedirect("$cb?fox_code=attacker") }.code)
            val a = fox.googleSignInUrl(cb).toHttpUrl()
            val b = fox.oauthSignInUrl("github", cb).toHttpUrl()
            assertEquals(a.queryParameter("state"), b.queryParameter("state"))
            assertEquals(a.queryParameter("code_challenge"), b.queryParameter("code_challenge"))
            assertEquals("S256", a.queryParameter("code_challenge_method"))
            assertEquals(43, a.queryParameter("code_challenge")!!.length)
            assertEquals("invalid_state", assertFailsWith<FoxLoginError> { fox.handleRedirect("$cb?fox_code=c&state=guess") }.code)
            assertNotNull(fox.handleRedirect("$cb?fox_status=country_required&fox_ticket=t&state=${a.queryParameter("state")}"))
            assertEquals(
                "invalid_state",
                assertFailsWith<FoxLoginError> { fox.googleSignInUrl(cb, codeChallenge = createPkce().challenge) }.code,
            )
        }
}
