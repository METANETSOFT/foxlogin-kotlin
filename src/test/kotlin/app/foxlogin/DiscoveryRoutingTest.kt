package app.foxlogin

import kotlinx.coroutines.test.runTest
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import java.util.Collections
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Typed methods follow the discovery document: a region that only the document names and a path
 * the document moved are used without a code change. Uses only the API of earlier versions, so
 * it also runs (and fails) against them.
 */
class DiscoveryRoutingTest {
    private val seen = Collections.synchronizedList(mutableListOf<String>())

    private fun doc(regions: String, profilePath: String = "/v1/client/profile"): String =
        """{"version":1,"issuer":"https://api.foxlogin.app","management_api":"https://api.foxlogin.app",""" +
            """"callback":"https://callback.foxlogin.app","default_region":"EU","regions":{$regions},""" +
            """"operations":{"client.profile.get":{"method":"GET","path":"$profilePath","server":"region"}}}"""

    private fun region(code: String, host: String) =
        """"$code":{"host":"$host","jwks_uri":"$host/.well-known/jwks.json","status":"active"}"""

    private fun network(document: String, answersAt: String, profilePath: String): OkHttpClient =
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val path = req.url.encodedPath
                seen.add("${req.method} ${req.url.host}$path")
                val (code, body) =
                    when {
                        path == "/.well-known/foxlogin-configuration" -> 200 to document
                        path == "/v1/client/app" -> 200 to """{"id":"app_1"}"""
                        req.url.host == answersAt && path == profilePath ->
                            200 to
                                """{"id":"usr_us_1","region":"US","email":"a@b.com","email_verified":true,"country":"US",""" +
                                """"status":"active","created_at":"2026-12-11T00:00:00Z"}"""
                        else -> 404 to """{"error":{"code":"not_found","message":"${req.method} ${req.url.host}$path"}}"""
                    }
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(code)
                    .message("fake")
                    .header("Cache-Control", "public, max-age=300")
                    .body(body.toResponseBody("application/json".toMediaType()))
                    .build()
            }
            .build()

    private suspend fun storedSession(region: String): SessionStorage {
        val r = region.lowercase()
        val s = MemorySessionStorage()
        s.set(
            "foxlogin:pk_live_eu_x",
            """{"user":{"id":"usr_${r}_1","region":"$region","email":"a@b.com","email_verified":true,"country":"$region",""" +
                """"status":"active","created_at":"2026-12-11T00:00:00Z"},"refresh_token":"rt0","access_token":"opaque",""" +
                """"expires_at":${System.currentTimeMillis() + 600_000},"session_id":"ses_1"}""",
        )
        return s
    }

    @Test
    fun `a region only the discovery document names is used`() =
        runTest {
            val us1 = "us1.auth.foxlogin.app"
            val document =
                doc(
                    region("EU", "https://eu.auth.foxlogin.app") + "," + region("TR", "https://tr.auth.foxlogin.app") + "," +
                        region("US", "https://$us1"),
                )
            val fox =
                FoxLoginClient(
                    publishableKey = "pk_live_eu_x",
                    httpClient = network(document, answersAt = us1, profilePath = "/v1/client/profile"),
                    storage = storedSession("US"),
                )
            assertEquals("US", fox.getProfile().region)
            assertEquals(listOf("GET $us1/v1/client/profile"), seen.filter { it.contains("/v1/client/profile") })
        }

    @Test
    fun `a path moved in the discovery document is used by a typed method`() =
        runTest {
            val eu = "eu.auth.foxlogin.app"
            val document = doc(region("EU", "https://$eu"), profilePath = "/v2/client/me")
            val fox =
                FoxLoginClient(
                    publishableKey = "pk_live_eu_x",
                    httpClient = network(document, answersAt = eu, profilePath = "/v2/client/me"),
                    storage = storedSession("EU"),
                )
            fox.getProfile()
            assertEquals(listOf("GET $eu/v2/client/me"), seen.filter { it.contains("/client/") && !it.contains("/app") })
        }
}
