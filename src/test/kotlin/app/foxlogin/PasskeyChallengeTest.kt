package app.foxlogin

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Fox Login sends passkey options as `{"publicKey": …}` (the browser shape); Android's Credential
 * Manager (`CreatePublicKeyCredentialRequest`, `GetPublicKeyCredentialOption`) takes the inner
 * object. [PasskeyChallenge.optionsJson] is that inner object; [PasskeyChallenge.fullOptionsJson]
 * keeps the wrapper.
 */
class PasskeyChallengeTest {
    private val json = Json { ignoreUnknownKeys = true }

    private val registration =
        """{"passkey_token":"pkt_1","expires_in":300,"options":{"publicKey":{"rp":{"name":"Shop","id":"shop.example"},""" +
            """"user":{"id":"dXNlcg","name":"ada@example.com","displayName":"Ada"},"challenge":"Y2hhbGxlbmdl",""" +
            """"pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"residentKey":"required","userVerification":"required"}}}}"""

    private val signIn =
        """{"passkey_token":"pkc_2","expires_in":300,"options":{"publicKey":{"challenge":"c2lnbg","rpId":"shop.example",""" +
            """"allowCredentials":[],"userVerification":"required"},"mediation":"conditional"}}"""

    @Test
    fun optionsJsonIsTheInnerPublicKeyObjectForCredentialManager() {
        val c = json.decodeFromString<PasskeyChallenge>(registration)
        val inner = Json.parseToJsonElement(c.optionsJson).jsonObject
        assertNull(inner["publicKey"], "no wrapper: ${c.optionsJson}")
        assertEquals("Y2hhbGxlbmdl", inner["challenge"]?.jsonPrimitive?.content)
        assertEquals("shop.example", inner["rp"]?.jsonObject?.get("id")?.jsonPrimitive?.content)
        assertEquals("dXNlcg", inner["user"]?.jsonObject?.get("id")?.jsonPrimitive?.content)
        assertEquals(c.options.jsonObject["publicKey"], c.publicKey)
        assertEquals("shop.example", c.rpId)

        val s = json.decodeFromString<PasskeyChallenge>(signIn)
        val request = Json.parseToJsonElement(s.optionsJson).jsonObject
        assertEquals(setOf("challenge", "rpId", "allowCredentials", "userVerification"), request.keys)
        assertEquals("shop.example", s.rpId)
    }

    @Test
    fun fullOptionsJsonKeepsTheWrapper() {
        val c = json.decodeFromString<PasskeyChallenge>(signIn)
        val full = Json.parseToJsonElement(c.fullOptionsJson).jsonObject
        assertTrue(full["publicKey"] is JsonObject)
        assertEquals("conditional", full["mediation"]?.jsonPrimitive?.content)
        assertEquals(c.options, full)
    }

    @Test
    fun optionsWithoutAWrapperAreUsedAsTheyAre() {
        val c = json.decodeFromString<PasskeyChallenge>(
            """{"passkey_token":"pkt_3","options":{"challenge":"Y2g","rp":{"id":"example.com"}}}""",
        )
        assertEquals("""{"challenge":"Y2g","rp":{"id":"example.com"}}""", c.optionsJson)
        assertEquals(c.fullOptionsJson, c.optionsJson)
        assertEquals("example.com", c.rpId)
        // Not an object at all: nothing to unwrap, no rpId.
        val odd = json.decodeFromString<PasskeyChallenge>("""{"passkey_token":"pkt_4","options":"x"}""")
        assertEquals("\"x\"", odd.optionsJson)
        assertNull(odd.rpId)
    }
}
