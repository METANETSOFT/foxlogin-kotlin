package app.foxlogin

import kotlinx.coroutines.test.runTest
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.SecureRandom
import java.util.Base64
import java.util.Collections
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `FOXLOGIN_BASE_URL`: the deployment root read from the environment. Explicit options win; then
 * the variable; then the built-in hosts. The environment reader is replaced by hand.
 */
class BaseUrlEnvTest {
    private val original = readEnvironment

    @AfterTest
    fun restore() {
        readEnvironment = original
    }

    private fun env(value: String?) {
        readEnvironment = { name -> if (name == FOXLOGIN_BASE_URL_ENV) value else null }
    }

    private val calls = Collections.synchronizedList(mutableListOf<String>())

    private val random = SecureRandom()
    private val edPrivate = Ed25519PrivateKeyParameters(random)
    private val edPublic = edPrivate.generatePublicKey().encoded

    private fun b64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun doc(root: String) =
        """{"version":1,"issuer":"$root","management_api":"$root","callback":"$root","default_region":"EU",""" +
            """"regions":{"EU":{"host":"https://eu-auth-env.foxlogin.app","jwks_uri":"https://eu-auth-env.foxlogin.app/.well-known/jwks.json","status":"active"}},""" +
            """"jwks_uris":["https://eu-auth-env.foxlogin.app/.well-known/jwks.json"],""" +
            """"operations":{"client.app":{"method":"GET","path":"/v1/client/app","server":"region"}}}"""

    private val http: OkHttpClient =
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val url = req.url.toString()
                calls.add(url)
                val root = "${req.url.scheme}://${req.url.host}"
                val body =
                    when {
                        req.url.encodedPath == DISCOVERY_PATH -> doc(root)
                        req.url.encodedPath == "/.well-known/jwks.json" ->
                            """{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"${b64(edPublic)}"}]}"""
                        else -> """{"id":"app_x","regions":{"countries":{},"default":"EU"}}"""
                    }
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("fake")
                    .header("Cache-Control", "max-age=300")
                    .body(body.toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()

    @Test
    fun `the value is trimmed, trailing slashes go, empty is unset`() {
        env("  https://api-env.foxlogin.app//  ")
        assertEquals("https://api-env.foxlogin.app", envBaseUrl())
        env("   ")
        assertNull(envBaseUrl())
        env(null)
        assertNull(envBaseUrl())
    }

    @Test
    fun `client reads the discovery document from FOXLOGIN_BASE_URL and region hosts from it`() =
        runTest {
            env("https://api-env.foxlogin.app/")
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http)
            fox.getAppConfig()
            assertEquals("https://api-env.foxlogin.app$DISCOVERY_PATH", calls[0])
            assertEquals("https://eu-auth-env.foxlogin.app/v1/client/app", calls[1])
        }

    @Test
    fun `the host of FOXLOGIN_BASE_URL is trusted by the host check`() =
        runTest {
            env("https://auth.example.com")
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http)
            fox.getAppConfig()
            assertEquals("https://auth.example.com$DISCOVERY_PATH", calls[0])
            assertEquals("https://eu-auth-env.foxlogin.app/v1/client/app", calls[1])
        }

    @Test
    fun `explicit discoveryUrl wins over FOXLOGIN_BASE_URL`() =
        runTest {
            env("https://api-env.foxlogin.app")
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http, discoveryUrl = "https://api-other.foxlogin.app")
            fox.getAppConfig()
            assertEquals("https://api-other.foxlogin.app$DISCOVERY_PATH", calls[0])
            assertTrue(calls.none { "api-env" in it })
        }

    @Test
    fun `explicit baseUrl wins over FOXLOGIN_BASE_URL`() =
        runTest {
            env("https://api-env.foxlogin.app")
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http, baseUrl = "https://eu-other.foxlogin.app")
            fox.getAppConfig()
            assertEquals("https://eu-other.foxlogin.app$DISCOVERY_PATH", calls[0])
            assertTrue(calls.none { "api-env" in it })
        }

    @Test
    fun `empty FOXLOGIN_BASE_URL is ignored`() =
        runTest {
            env("  ")
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http)
            fox.getAppConfig()
            assertEquals("https://eu.auth.foxlogin.app$DISCOVERY_PATH", calls[0])
        }

    @Test
    fun `token verification reads issuer and key sets from FOXLOGIN_BASE_URL`() =
        runTest {
            env("https://api-env.foxlogin.app")
            val now = System.currentTimeMillis() / 1000
            val header = b64("""{"alg":"EdDSA","kid":"k1","typ":"JWT"}""".toByteArray())
            val payload =
                b64(
                    ("""{"iss":"https://api-env.foxlogin.app","sub":"usr_eu_1","rgn":"EU","app":"app_1","sid":"ses_1",""" +
                        """"iat":$now,"exp":${now + 600}}""").toByteArray(),
                )
            val input = "$header.$payload".toByteArray()
            val sig = Ed25519Signer().run { init(true, edPrivate); update(input, 0, input.size); generateSignature() }
            val claims = TokenVerifier(http).verify("$header.$payload.${b64(sig)}", VerifyOptions(multiApp = true))
            assertEquals("usr_eu_1", claims.sub)
            assertEquals("https://api-env.foxlogin.app$DISCOVERY_PATH", calls[0])
            assertTrue("https://eu-auth-env.foxlogin.app/.well-known/jwks.json" in calls)
        }
}
