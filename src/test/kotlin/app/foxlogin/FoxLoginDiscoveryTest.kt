package app.foxlogin

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import java.util.Collections
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * SDK contract 0.11: the discovery document. A fake network answers the document and the
 * region hosts and records every request; the document's clock is moved by hand.
 */
class FoxLoginDiscoveryTest {
    private data class Req(
        val method: String,
        val url: String,
        val host: String,
        val path: String,
        val query: String?,
        val ifNoneMatch: String?,
        val authorization: String?,
        val publishableKey: String?,
        val body: String,
    )

    private val reqs = Collections.synchronizedList(mutableListOf<Req>())

    private fun discoveryRequests() = synchronized(reqs) { reqs.filter { it.path == DISCOVERY_PATH }.toList() }

    private fun apiCalls() = synchronized(reqs) { reqs.filter { it.path != DISCOVERY_PATH && it.path != "/v1/client/app" }.toList() }

    /** What the document URL answers: status, body, headers. */
    @Volatile private var discoveryAnswer: (Req) -> Triple<Int, String, Map<String, String>> = { Triple(200, doc(), headers()) }

    @Volatile private var route: (Req) -> Pair<Int, String>? = { null }

    private fun headers(etag: String = "\"v1\"", maxAge: Int = 300) = mapOf("ETag" to etag, "Cache-Control" to "public, max-age=$maxAge")

    private fun region(code: String, host: String, status: String = "active") =
        """"$code":{"host":"$host","jwks_uri":"$host/.well-known/jwks.json","status":"$status"}"""

    private val euTr = region("EU", "https://eu.auth.foxlogin.app") + "," + region("TR", "https://tr.auth.foxlogin.app")

    private fun doc(regions: String = euTr, operations: String = "", management: String = "https://api.foxlogin.app"): String =
        """{"version":1,"issuer":"https://api.foxlogin.app","management_api":"$management",""" +
            """"callback":"https://callback.foxlogin.app","default_region":"EU","regions":{$regions},""" +
            """"jwks_uris":[],"operations":{$operations},"future_field":{"ignored":true}}"""

    private fun profileAt(path: String) = """"client.profile.get":{"method":"GET","path":"$path","server":"region"}"""

    private fun userJson(region: String) =
        """{"id":"usr_${region.lowercase()}_1","region":"$region","email":"a@b.com","email_verified":true,"country":"$region",""" +
            """"status":"active","created_at":"2026-12-11T00:00:00Z"}"""

    private val http: OkHttpClient =
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val r =
                    Req(
                        method = req.method,
                        url = req.url.toString(),
                        host = req.url.host,
                        path = req.url.encodedPath,
                        query = req.url.encodedQuery,
                        ifNoneMatch = req.header("If-None-Match"),
                        authorization = req.header("Authorization"),
                        publishableKey = req.header("X-Fox-Publishable-Key"),
                        body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }.orEmpty(),
                    )
                reqs.add(r)
                val (code, body, extra) =
                    when {
                        r.path == DISCOVERY_PATH -> discoveryAnswer(r)
                        r.path == "/v1/client/app" ->
                            Triple(200, """{"id":"app_1","regions":{"countries":{"TR":"TR"},"default":"EU"}}""", emptyMap())
                        else ->
                            route(r)?.let { Triple(it.first, it.second, emptyMap<String, String>()) }
                                ?: Triple(404, """{"error":{"code":"not_found","message":"${r.method} ${r.host}${r.path}"}}""", emptyMap())
                    }
                val b =
                    Response.Builder()
                        .request(req)
                        .protocol(Protocol.HTTP_1_1)
                        .code(code)
                        .message("fake")
                        .body(body.toResponseBody("application/json".toMediaType()))
                for ((k, v) in extra) b.header(k, v)
                b.build()
            }
            .build()

    /** Answers a profile read at any host and path that ends in `/profile` or `/me`. */
    private fun answerProfiles(region: String = "EU") {
        route = { r -> if (r.path.endsWith("/profile") || r.path.endsWith("/me")) 200 to userJson(region) else null }
    }

    private suspend fun stored(region: String, storage: SessionStorage = MemorySessionStorage()): SessionStorage {
        storage.set(
            "foxlogin:pk_live_eu_x",
            """{"user":${userJson(region)},"refresh_token":"rt0","access_token":"at0",""" +
                """"expires_at":${System.currentTimeMillis() + 600_000},"session_id":"ses_1"}""",
        )
        return storage
    }

    private var clock = 1_000_000L

    private fun client(
        storage: SessionStorage = MemorySessionStorage(),
        allowedHosts: List<String> = emptyList(),
    ): FoxLoginClient =
        FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = http, storage = storage, allowedHosts = allowedHosts)
            .also { it.discovery.now = { clock } }

    // ---- 1. a new region, 2. a moved path: see DiscoveryRoutingTest (fails before 0.11) ----

    @Test
    fun `a region the document gives a status other than active gets no new sign-ups`() =
        runTest {
            discoveryAnswer = { Triple(200, doc(region("EU", "https://eu.auth.foxlogin.app") + "," + region("TR", "https://tr2.auth.foxlogin.app", "planned")), headers()) }
            route = { r -> if (r.path == "/v1/client/sign_up") 202 to """{"status":"verification_sent"}""" else null }
            val fox = client()
            fox.signUp(email = "a@b.com", password = "pw-123456789", country = "TR")
            assertEquals("eu.auth.foxlogin.app", apiCalls().single().host)
        }

    // ---- 3. request() ----

    @Test
    fun `request reaches an operation this SDK has no method for`() =
        runTest {
            discoveryAnswer = {
                Triple(
                    200,
                    doc(
                        operations =
                            """"client.devices.get":{"method":"GET","path":"/v1/client/devices/{device_id}","server":"region"},""" +
                                """"client.notes.create":{"method":"POST","path":"/v1/client/notes","server":"region"},""" +
                                """"client.notes.clear":{"method":"DELETE","path":"/v1/client/notes","server":"region"},""" +
                                """"apps.secret":{"method":"GET","path":"/v1/apps","server":"management"}""",
                    ),
                    headers(),
                )
            }
            route = { r ->
                when (r.path) {
                    "/v1/client/devices/d%201%2F2" -> 200 to """{"id":"d 1/2","host":"${r.host}"}"""
                    "/v1/client/notes" -> if (r.method == "POST") 201 to r.body else 204 to ""
                    else -> null
                }
            }
            // Signed out: the entry host, the publishable key, no token.
            val out = client()
            val device = out.request("client.devices.get", params = mapOf("device_id" to "d 1/2"), query = mapOf("q" to "a b"))
            assertEquals("d 1/2", device!!.jsonObject["id"]!!.jsonPrimitive.content)
            val call = apiCalls().last()
            assertEquals("eu.auth.foxlogin.app", call.host)
            assertEquals("q=a%20b", call.query)
            assertEquals("pk_live_eu_x", call.publishableKey)
            assertNull(call.authorization)

            // Signed in (a TR account): the account's region with the access token; a body is sent as JSON.
            val signedIn = client(storage = stored("TR"))
            val note = signedIn.request("client.notes.create", body = mapOf("text" to "hi", "n" to 2))
            assertEquals("""{"text":"hi","n":2}""", note.toString())
            val post = apiCalls().last()
            assertEquals("tr.auth.foxlogin.app", post.host)
            assertEquals("Bearer at0", post.authorization)
            assertEquals("pk_live_eu_x", post.publishableKey)
            assertNull(signedIn.request("client.notes.clear"), "204 → null")

            assertEquals("unknown_operation", assertFailsWith<FoxLoginError> { out.request("client.nothing") }.code)
            assertEquals("invalid_request", assertFailsWith<FoxLoginError> { out.request("client.devices.get") }.code)
            assertEquals("operation_not_callable", assertFailsWith<FoxLoginError> { out.request("apps.secret") }.code)
            assertEquals("operation_not_callable", assertFailsWith<FoxLoginError> { out.request("hosted.sign_in") }.code)
            assertEquals(
                "https://eu.auth.foxlogin.app/hosted/sign-in?locale=tr",
                out.operationUrl("hosted.sign_in", query = mapOf("locale" to "tr")),
            )
            // An error answer is a FoxLoginError like for the typed methods.
            route = { 429 to """{"error":{"code":"rate_limited","message":"slow down"}}""" }
            val e = assertFailsWith<FoxLoginError> { out.request("client.notes.create", body = emptyMap<String, String>()) }
            assertEquals("rate_limited", e.code)
            assertTrue(e.retryable)
        }

    // ---- 4. fallback chain ----

    @Test
    fun `discovery down without a copy uses the built-in hosts and paths`() =
        runTest {
            discoveryAnswer = { Triple(503, """{"error":{"code":"discovery_unavailable","message":"x"}}""", emptyMap()) }
            answerProfiles()
            val fox = client(storage = stored("EU"))
            fox.getProfile()
            assertEquals("eu.auth.foxlogin.app/v1/client/profile", apiCalls().single().let { it.host + it.path })
            assertNull(fox.discoveryDocument())
            // Not asked again on every call while it is down (30 s).
            fox.getProfile()
            assertEquals(1, discoveryRequests().size)
            clock += 31_000
            fox.getProfile()
            assertEquals(2, discoveryRequests().size)
        }

    @Test
    fun `an expired copy is still used while the refresh fails`() =
        runTest {
            discoveryAnswer = { Triple(200, doc(operations = profileAt("/v2/client/me")), headers()) }
            answerProfiles()
            val fox = client(storage = stored("EU"))
            fox.getProfile()
            clock += 301_000
            discoveryAnswer = { Triple(503, "{}", emptyMap()) }
            fox.getProfile()
            fox.discovery.awaitIdle()
            fox.getProfile()
            assertEquals(2, discoveryRequests().size)
            assertEquals(listOf("/v2/client/me", "/v2/client/me", "/v2/client/me"), apiCalls().map { it.path })
            assertNotNull(fox.discoveryDocument())
        }

    @Test
    fun `a new client with discovery down uses the stored copy`() =
        runTest {
            val storage = stored("EU")
            discoveryAnswer = { Triple(200, doc(operations = profileAt("/v2/client/me")), headers()) }
            answerProfiles()
            client(storage = storage).getProfile()
            discoveryAnswer = { Triple(503, "{}", emptyMap()) }
            val later = client(storage = storage)
            later.getProfile()
            assertEquals(listOf("/v2/client/me", "/v2/client/me"), apiCalls().map { it.path })
            assertEquals("/v2/client/me", later.discoveryDocument()!!.operations["client.profile.get"]!!.path)
        }

    // ---- 5. host check ----

    @Test
    fun `a document naming a host outside foxlogin app is refused`() =
        runTest {
            discoveryAnswer = { Triple(200, doc(euTr + "," + region("US", "https://us.evil.example.com")), headers()) }
            answerProfiles("US")
            val fox = client(storage = stored("US"))
            fox.getProfile()
            assertEquals("us.auth.foxlogin.app", apiCalls().single().host, "the built-in host, not the document's")
            assertNull(fox.discoveryDocument())

            // A management host outside foxlogin.app fails the whole document too.
            discoveryAnswer = { Triple(200, doc(management = "https://api.example.com"), headers()) }
            assertNull(client().refreshDiscovery())
        }

    @Test
    fun `a refused document keeps the previous copy`() =
        runTest {
            discoveryAnswer = { Triple(200, doc(operations = profileAt("/v2/client/me")), headers()) }
            answerProfiles()
            val fox = client(storage = stored("EU"))
            fox.getProfile()
            discoveryAnswer = {
                Triple(200, doc(region("EU", "https://eu.evil.example.com"), operations = profileAt("/v3/client/me")), headers("\"v2\""))
            }
            val kept = fox.refreshDiscovery()
            assertEquals("/v2/client/me", kept!!.operations["client.profile.get"]!!.path)
            fox.getProfile()
            assertEquals(listOf("eu.auth.foxlogin.app/v2/client/me", "eu.auth.foxlogin.app/v2/client/me"), apiCalls().map { it.host + it.path })
        }

    @Test
    fun `http localhost and other hosts only when allowed`() =
        runTest {
            val local = doc(region("EU", "http://localhost:8081"))
            discoveryAnswer = { Triple(200, local, headers()) }
            assertNull(client().refreshDiscovery(), "http://localhost is not trusted by default")
            assertEquals("http://localhost:8081", client(allowedHosts = listOf("http://localhost")).refreshDiscovery()!!.regions["EU"]!!.host)

            discoveryAnswer = { Triple(200, doc(region("EU", "https://eu.self.example.com")), headers()) }
            assertNull(client().refreshDiscovery())
            answerProfiles()
            val self = client(storage = stored("EU"), allowedHosts = listOf("self.example.com"))
            self.getProfile()
            assertEquals("eu.self.example.com", apiCalls().single().host)

            val p = HostPolicy(listOf("http://localhost", "http://10.0.0.5", "self.example.com", "https://127.0.0.1:9000"))
            assertTrue(p.allows("https://tr.auth.foxlogin.app"))
            assertTrue(p.allows("https://foxlogin.app/x"))
            assertFalse(p.allows("https://foxlogin.app.evil.com"))
            assertFalse(p.allows("https://evilfoxlogin.app"))
            assertFalse(p.allows("http://eu.auth.foxlogin.app"), "foxlogin.app only over https")
            assertTrue(p.allows("http://localhost:1234"))
            assertFalse(p.allows("http://127.0.0.1:1234"), "http needs an http entry for that host")
            assertTrue(p.allows("https://127.0.0.1:1234"))
            assertFalse(p.allows("http://10.0.0.5"), "http only for localhost and 127.0.0.1")
            assertTrue(p.allows("https://a.self.example.com"))
            assertFalse(p.allows("http://self.example.com"))
            assertFalse(p.allows("https://user@eu.auth.foxlogin.app"))
        }

    @Test
    fun `a baseUrl override is trusted, including http on localhost`() =
        runTest {
            discoveryAnswer = { r -> Triple(200, doc(region("EU", "http://${r.host}:8081"), operations = profileAt("/v2/client/me")), headers()) }
            answerProfiles()
            val fox =
                FoxLoginClient(publishableKey = "pk_live_eu_x", baseUrl = "http://localhost:8081", httpClient = http, storage = stored("EU"))
            fox.getProfile()
            assertEquals("http://localhost:8081$DISCOVERY_PATH", discoveryRequests().single().url)
            assertEquals("localhost/v2/client/me", apiCalls().single().let { it.host + it.path })
        }

    // ---- 6. ETag / 304, 7. cache expiry ----

    @Test
    fun `revalidation sends If-None-Match and a 304 keeps the copy`() =
        runTest {
            discoveryAnswer = { r ->
                if (r.ifNoneMatch == "\"v1\"") Triple(304, "", mapOf("Cache-Control" to "public, max-age=300"))
                else Triple(200, doc(operations = profileAt("/v2/client/me")), headers())
            }
            answerProfiles()
            val fox = client(storage = stored("EU"))
            fox.getProfile()
            assertNull(discoveryRequests().single().ifNoneMatch)
            clock += 301_000
            fox.getProfile()
            fox.discovery.awaitIdle()
            assertEquals("\"v1\"", discoveryRequests().last().ifNoneMatch)
            // The 304 made the copy fresh again: no request until its max-age passes.
            fox.getProfile()
            assertEquals(2, discoveryRequests().size)
            assertEquals(List(3) { "/v2/client/me" }, apiCalls().map { it.path })
        }

    @Test
    fun `the copy is used for max-age and refetched after it`() =
        runTest {
            discoveryAnswer = { Triple(200, doc(operations = profileAt("/v2/client/me")), headers(maxAge = 300)) }
            answerProfiles()
            val fox = client(storage = stored("EU"))
            fox.getProfile()
            clock += 299_000
            fox.getProfile()
            assertEquals(1, discoveryRequests().size, "fresh for max-age")
            clock += 2_000
            discoveryAnswer = { Triple(200, doc(operations = profileAt("/v3/client/me")), headers("\"v2\"")) }
            fox.getProfile() // served from the stale copy while it is refetched
            fox.discovery.awaitIdle()
            fox.getProfile()
            assertEquals(2, discoveryRequests().size)
            assertEquals(listOf("/v2/client/me", "/v2/client/me", "/v2/client/me", "/v3/client/me"), apiCalls().map { it.path })
        }

    @Test
    fun `max-age and document checks`() {
        assertEquals(300, maxAgeSeconds(null))
        assertEquals(60, maxAgeSeconds("public, max-age=60"))
        assertEquals(0, maxAgeSeconds("no-store"))
        assertEquals(300, maxAgeSeconds("public"))
        val policy = HostPolicy(emptyList())
        fun parse(text: String) = parseDiscoveryDocument(json.parseToJsonElement(text), policy)
        assertNotNull(parse(doc()))
        assertNull(parse(doc().replace("\"version\":1", "\"version\":2")), "an unknown version")
        assertNull(parse("""{"version":1}"""))
        assertNull(parse(doc(operations = """"x":{"method":"FETCH","path":"/x","server":"region"}""")))
        assertNull(parse(doc(operations = """"x":{"method":"GET","path":"x","server":"region"}""")))
        assertEquals(listOf("https://eu.auth.foxlogin.app/.well-known/jwks.json"), parse(doc().replace("\"jwks_uris\":[],", "").replace(euTr, region("EU", "https://eu.auth.foxlogin.app")))!!.jwksUris)
        assertEquals("/v1/a%2Fb/x%20y", fillPath("/v1/{a}/{b}", mapOf("a" to "a/b", "b" to "x y")))
        assertEquals("$DISCOVERY_PATH", discoveryDocumentUrl("https://x.foxlogin.app/").removePrefix("https://x.foxlogin.app"))
    }
}
