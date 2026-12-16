package app.foxlogin

import kotlinx.coroutines.test.runTest
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Calls after sign-in go to the region the account lives in. Two regions answer; the
 * publishable key is an EU key (the entry host is EU) and the account lives in TR. A TR access
 * token is not valid at the EU host (each region signs with its own key), so EU answers every
 * call made with it `401 invalid_token`, as the server does.
 */
class FoxLoginRegionsTest {
    private val eu = "eu.auth.foxlogin.app"
    private val tr = "tr.auth.foxlogin.app"

    private data class Call(val host: String, val path: String, val signedIn: Boolean)

    private val calls = mutableListOf<Call>()

    private fun b64(s: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())

    private fun token(n: Int) = "${b64("""{"alg":"EdDSA","kid":"tr-v1"}""")}.${b64("""{"sub":"usr_tr_1","rgn":"TR","n":$n}""")}.sig"

    private fun userJson(region: String = "TR", id: String = "usr_tr_1") =
        """{"id":"$id","region":"$region","email":"elif@example.com","email_verified":true,"country":"TR",""" +
            """"status":"active","created_at":"2026-12-02T00:00:00Z"}"""

    private fun pairJson(n: Int) =
        """"session_id":"ses_tr_1","access_token":"${token(n)}","refresh_token":"rt$n","token_type":"Bearer","expires_in":600"""

    private val appConfig =
        """{"id":"app_1","regions":{"hosts":{"EU":"https://$eu","TR":"https://$tr"},"countries":{"TR":"TR"},"default":"EU"}}"""

    /** A fake EU + TR network. With [wrongRegion] EU answers `409 wrong_region` instead of 401. */
    private fun twoRegions(wrongRegion: Boolean = false): OkHttpClient =
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                val path = req.url.encodedPath
                val signedIn = req.header("Authorization") != null || path == "/v1/client/token" || path == "/v1/client/sign_out"
                calls.add(Call(req.url.host, path, signedIn))
                val answer: Pair<Int, String> =
                    when {
                        path == "/v1/client/app" -> 200 to appConfig
                        path == "/v1/client/locate" -> 200 to """{"region":"TR","host":"https://$tr"}"""
                        req.url.host == eu && signedIn ->
                            if (wrongRegion) {
                                409 to """{"error":{"code":"wrong_region","message":"other region","region":"EU","details":{"region":"TR","host":"https://$tr"}}}"""
                            } else {
                                401 to """{"error":{"code":"invalid_token","message":"invalid"}}"""
                            }
                        req.url.host != tr -> 500 to """{"error":{"code":"unexpected_host","message":"$path reached ${req.url.host}"}}"""
                        else ->
                            when ("${req.method} $path") {
                                "POST /v1/client/sign_in" -> 200 to """{"status":"mfa_required","mfa_token":"mfa_1","factors":["totp"]}"""
                                "POST /v1/client/sign_in/mfa" -> 200 to """{"user":${userJson()},${pairJson(1)}}"""
                                "GET /v1/client/profile", "PATCH /v1/client/profile" -> 200 to userJson()
                                "POST /v1/client/step_up" ->
                                    200 to """{"session_id":"ses_tr_1","access_token":"${token(2)}","expires_in":600,"auth_time":1,"amr":["pwd"],"mfa":false}"""
                                "POST /v1/client/mfa/totp/setup" -> 200 to """{"secret":"S","otpauth_url":"otpauth://x"}"""
                                "POST /v1/client/mfa/totp/enable" -> 200 to """{"recovery_codes":["r1"]}"""
                                "POST /v1/client/mfa/sms/setup", "POST /v1/client/mfa/sms/send" -> 202 to """{"status":"code_sent"}"""
                                "POST /v1/client/passkeys/register/start" -> 200 to """{"passkey_token":"pkt_1","options":{"publicKey":{}},"expires_in":300}"""
                                "GET /v1/client/passkeys" -> 200 to """{"data":[]}"""
                                "POST /v1/client/token" -> 200 to "{${pairJson(3)}}"
                                "POST /v1/client/sign_out" -> 204 to ""
                                else -> 404 to """{"error":{"code":"not_found","message":"${req.method} $path"}}"""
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

    /** Storage holding a session as an earlier version stored it. */
    private suspend fun stored(host: String? = null, user: String = userJson(), accessToken: String = token(0)): SessionStorage {
        val hostField = if (host != null) """"host":"$host",""" else ""
        val s = MemorySessionStorage()
        s.set(
            "foxlogin:pk_live_eu_x",
            """{$hostField"user":$user,"refresh_token":"rt0","access_token":"$accessToken",""" +
                """"expires_at":${System.currentTimeMillis() + 600_000},"session_id":"ses_tr_1"}""",
        )
        return s
    }

    private fun signedInHosts() = calls.filter { it.signedIn }.map { it.host }

    private suspend fun useAccount(fox: FoxLoginClient) {
        fox.getProfile()
        fox.updateProfile(name = "Elif K.")
        fox.stepUp(password = "pw")
        fox.setupTotp()
        fox.enableTotp(code = "123456")
        fox.setupSmsMfa(phone = "+905321234567")
        fox.sendSmsMfaCode()
        fox.startPasskeyRegistration()
        fox.listPasskeys()
        assertNotNull(fox.refresh(), "refresh keeps the session")
        assertTrue(fox.authState.value is AuthState.SignedIn)
        fox.signOut()
    }

    @Test
    fun `a TR account signed in through the EU key - every call after sign-in goes to TR`() =
        runTest {
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = twoRegions())
            assertTrue(fox.signIn(email = "elif@example.com", password = "pw") is SignInResult.MfaRequired)
            fox.verifyMfa(mfaToken = "mfa_1", code = "123456")
            assertEquals("https://$tr", fox.accountHost())
            useAccount(fox)
            assertTrue(signedInHosts().size >= 11)
            assertEquals(setOf(tr), signedInHosts().toSet())
        }

    @Test
    fun `a stored TR session whose host is the EU entry host is used at TR`() =
        runTest {
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = twoRegions(), storage = stored(host = "https://$eu"))
            useAccount(fox)
            assertEquals(setOf(tr), signedInHosts().toSet())
        }

    @Test
    fun `without a region on the user the token rgn then the usr_tr_ id names the region`() =
        runTest {
            for (access in listOf(token(0), "opaque")) {
                calls.clear()
                val fox =
                    FoxLoginClient(
                        publishableKey = "pk_live_eu_x",
                        httpClient = twoRegions(),
                        storage = stored(user = userJson(region = ""), accessToken = access),
                    )
                fox.stepUp(password = "pw")
                fox.setupTotp()
                assertEquals(setOf(tr), signedInHosts().toSet())
            }
        }

    @Test
    fun `a user id with a server number (usr_tr1_) names the region`() =
        runTest {
            for (id in listOf("usr_tr1_1", "usr_tr12_1", "usr_tr_1")) {
                calls.clear()
                val fox =
                    FoxLoginClient(
                        publishableKey = "pk_live_eu_x",
                        httpClient = twoRegions(),
                        storage = stored(user = userJson(region = "", id = id), accessToken = "opaque"),
                    )
                fox.stepUp(password = "pw")
                assertEquals(setOf(tr), signedInHosts().toSet(), id)
            }
        }

    @Test
    fun `a call after sign-in follows 409 wrong_region once and remembers the host`() =
        runTest {
            val storage = stored(host = "https://$eu", user = userJson(region = "", id = "usr_1"), accessToken = "opaque")
            val fox = FoxLoginClient(publishableKey = "pk_live_eu_x", httpClient = twoRegions(wrongRegion = true), storage = storage)
            fox.stepUp(password = "pw")
            assertEquals(listOf(eu, tr), signedInHosts())
            fox.setupTotp()
            assertEquals(listOf(eu, tr, tr), signedInHosts())
            // Another error is not retried.
            val other =
                FoxLoginClient(
                    publishableKey = "pk_live_eu_x",
                    httpClient = twoRegions(),
                    storage = stored(host = "https://$eu", user = userJson(region = "", id = "usr_1"), accessToken = "opaque"),
                )
            assertEquals("invalid_token", assertFailsWith<FoxLoginError> { other.stepUp(password = "pw") }.code)
        }

    @Test
    fun `an EU account with a baseUrl override stays on that host`() =
        runTest {
            val seen = mutableListOf<String>()
            val http =
                OkHttpClient.Builder()
                    .addInterceptor { chain ->
                        val req = chain.request()
                        // The discovery request (answered with a body that is not a document) is not counted.
                        if (req.url.encodedPath != DISCOVERY_PATH) seen.add("${req.url.scheme}://${req.url.host}:${req.url.port}")
                        Response.Builder()
                            .request(req)
                            .protocol(Protocol.HTTP_1_1)
                            .code(200)
                            .message("fake")
                            .body("""{"secret":"S","otpauth_url":"otpauth://x"}""".toResponseBody("application/json".toMediaType()))
                            .build()
                    }
                    .build()
            val fox =
                FoxLoginClient(
                    publishableKey = "pk_live_eu_x",
                    baseUrl = "http://localhost:8081/",
                    httpClient = http,
                    storage = stored(user = userJson(region = "EU", id = "usr_eu_1")),
                )
            fox.setupTotp()
            assertEquals(listOf("http://localhost:8081"), seen)
        }
}
