package app.foxlogin.ktor

import app.foxlogin.FOXLOGIN_ISSUER
import app.foxlogin.VerificationKey
import app.foxlogin.VerifyOptions
import io.ktor.client.request.cookie
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.install
import io.ktor.server.auth.Authentication
import io.ktor.server.auth.authenticate
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.SecureRandom
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class FoxLoginKtorTest {
    private val edPrivate = Ed25519PrivateKeyParameters(SecureRandom())
    private val keys = mapOf(KID to VerificationKey.ed25519(edPrivate.generatePublicKey().encoded))

    private fun b64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun now() = System.currentTimeMillis() / 1000

    private fun token(app: String = "app_1", labels: String = "{}", extra: String = ""): String {
        val payload = """{"iss":"$FOXLOGIN_ISSUER","sub":"usr_1","rgn":"EU","app":"$app","aud":"$app",""" +
            """"sid":"ses_1","labels":$labels,"iat":${now()},"exp":${now() + 600}$extra}"""
        val input = "${b64("""{"alg":"EdDSA","kid":"$KID","typ":"JWT"}""".toByteArray())}.${b64(payload.toByteArray())}"
        val bytes = input.toByteArray()
        val sig = Ed25519Signer().run { init(true, edPrivate); update(bytes, 0, bytes.size); generateSignature() }
        return "$input.${b64(sig)}"
    }

    private fun app(test: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application {
            install(Authentication) {
                foxLogin {
                    applicationId = "app_1"
                    verifyOptions = VerifyOptions(keys = keys)
                }
            }
            routing {
                get("/public") { call.respondText("signedIn=${call.foxUser != null}") }
                authenticate(FOXLOGIN_AUTH) {
                    get("/api/me") { call.respondText(call.foxUser!!.sub) }
                    requireFoxLabel("role", "admin") {
                        get("/admin") { call.respondText("admin ${call.foxUser!!.sub}") }
                    }
                    requireFreshFoxAuth(mfa = true) {
                        get("/sensitive") { call.respondText("ok") }
                    }
                }
                authenticate(FOXLOGIN_AUTH, optional = true) {
                    get("/optional") { call.respondText("signedIn=${call.foxUser != null}") }
                }
            }
        }
        test()
    }

    @Test
    fun validBearerTokenSetsTheUser() = app {
        val r = client.get("/api/me") { header(HttpHeaders.Authorization, "Bearer ${token()}") }
        assertEquals(HttpStatusCode.OK, r.status)
        assertEquals("usr_1", r.bodyAsText())
    }

    @Test
    fun cookieIsReadWithoutHeader() = app {
        val r = client.get("/api/me") { cookie(DEFAULT_COOKIE, token()) }
        assertEquals(HttpStatusCode.OK, r.status)
    }

    @Test
    fun missingTokenIs401Json() = app {
        val r = client.get("/api/me")
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertEquals("""{"error":{"code":"signed_out","message":"Sign in first."}}""", r.bodyAsText())
        assertTrue(r.headers[HttpHeaders.ContentType]!!.startsWith("application/json"))
    }

    @Test
    fun invalidTokenIs401() = app {
        val r = client.get("/api/me") { header(HttpHeaders.Authorization, "Bearer not.a.token") }
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertTrue(r.bodyAsText().contains("\"invalid_token\""))
    }

    @Test
    fun otherApplicationsTokenIs401() = app {
        val r = client.get("/api/me") {
            header(HttpHeaders.Authorization, "Bearer ${token(app = "app_attacker", labels = """{"role":"admin"}""")}")
        }
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertTrue(r.bodyAsText().contains("\"wrong_application\""))
    }

    @Test
    fun requirementsTokenIs403() = app {
        val r = client.get("/api/me") {
            header(HttpHeaders.Authorization, "Bearer ${token(extra = ""","req":["data_required"]""")}")
        }
        assertEquals(HttpStatusCode.Forbidden, r.status)
        assertTrue(r.bodyAsText().contains("\"requirements_pending\""))
    }

    @Test
    fun labelCheckIs403WithoutTheRole() = app {
        val staff = client.get("/admin") { header(HttpHeaders.Authorization, "Bearer ${token(labels = """{"role":"staff"}""")}") }
        assertEquals(HttpStatusCode.Forbidden, staff.status)
        assertTrue(staff.bodyAsText().contains("\"forbidden\""))
        val none = client.get("/admin")
        assertEquals(HttpStatusCode.Unauthorized, none.status)
        val admin = client.get("/admin") {
            header(HttpHeaders.Authorization, "Bearer ${token(labels = """{"role":["staff","admin"]}""")}")
        }
        assertEquals(HttpStatusCode.OK, admin.status)
        assertEquals("admin usr_1", admin.bodyAsText())
    }

    @Test
    fun freshAuthIs403StepUp() = app {
        val r = client.get("/sensitive") { header(HttpHeaders.Authorization, "Bearer ${token()}") }
        assertEquals(HttpStatusCode.Forbidden, r.status)
        assertTrue(r.bodyAsText().contains("\"step_up_required\""))
        val ok = client.get("/sensitive") {
            header(HttpHeaders.Authorization, "Bearer ${token(extra = ""","mfa":true,"mfa_time":${now()},"auth_time":${now()}""")}")
        }
        assertEquals(HttpStatusCode.OK, ok.status)
    }

    @Test
    fun optionalAndPublicRoutesGoOn() = app {
        assertEquals("signedIn=false", client.get("/optional").bodyAsText())
        assertEquals("signedIn=false", client.get("/public").bodyAsText())
        val r = client.get("/optional") { header(HttpHeaders.Authorization, "Bearer ${token()}") }
        assertEquals("signedIn=true", r.bodyAsText())
    }

    @Test
    fun applicationIdIsRequired() {
        assertFailsWith<IllegalArgumentException> {
            FoxLoginAuthenticationProvider.Config(FOXLOGIN_AUTH).effectiveOptions()
        }
    }

    private companion object {
        const val KID = "eu-v1"
    }
}
