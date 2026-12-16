package app.foxlogin

import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Label values are a string or a list of strings, wherever labels appear. */
class LabelsTest {
    private val wire = Json { ignoreUnknownKeys = true }

    private fun userJson(labels: String): String =
        """{"id":"usr_eu_1","region":"EU","email":"a@b.com","email_verified":true,"name":null,"country":"DE",""" +
            """"status":"active","labels":$labels,"created_at":"2026-12-02T00:00:00Z","last_sign_in_at":null}"""

    private fun invitationJson(labels: String): String =
        """{"status":"pending","application":{"id":"app_1","name":"Shop"},"email":"a@b.com","country":"TR",""" +
            """"inviter_name":"Ece","labels":$labels,"password":{"allowed":true,"required":true},""" +
            """"user_fields":{"fields":{}}}"""

    private val lists = """{"store":"kadikoy","roles":["owner","staff"],"none":[]}"""
    private val plain = """{"store":"kadikoy"}"""

    @Test
    fun `a list-valued label decodes on a user and an invitation`() {
        val user = wire.decodeFromString<User>(userJson(lists))
        val invitation = wire.decodeFromString<InvitationInfo>(invitationJson(lists))
        for (labels in listOf(user.labels, invitation.labels)) {
            assertEquals(LabelValue.Multiple(listOf("owner", "staff")), labels["roles"])
            assertEquals(LabelValue.Single("kadikoy"), labels["store"])
            assertEquals(LabelValue.Multiple(emptyList()), labels["none"])
            assertEquals(listOf("owner", "staff"), labels.getValue("roles").values)
            assertNull(labels.getValue("roles").stringOrNull)
            assertTrue("staff" in labels.getValue("roles"))
            assertFalse("x" in labels.getValue("roles"))
        }
        // Encoding gives back the same JSON (the stored session keeps both shapes).
        assertEquals(lists, wire.encodeToString(user.labels))
        assertEquals(user, wire.decodeFromString<User>(wire.encodeToString(user)))
    }

    @Test
    fun `a label is built from a string or a list and nothing else decodes`() {
        val labels = mapOf("store" to LabelValue.of("kadikoy"), "roles" to LabelValue.of(listOf("owner", "staff")), "none" to LabelValue.of(emptyList()))
        assertEquals(lists, wire.encodeToString(labels))
        for (bad in listOf("""{"a":1}""", """{"a":{"b":"c"}}""", """{"a":["b",2]}""", """{"a":null}""", """{"a":["b",null]}""", """{"a":true}""")) {
            assertFailsWith<SerializationException>(bad) { wire.decodeFromString<Map<String, LabelValue>>(bad) }
        }
    }

    @Test
    fun `a string-valued label still decodes`() {
        val user = wire.decodeFromString<User>(userJson(plain))
        val invitation = wire.decodeFromString<InvitationInfo>(invitationJson(plain))
        assertEquals("kadikoy", user.labels["store"]?.stringOrNull)
        assertEquals(listOf("kadikoy"), invitation.labels.getValue("store").values)
        assertEquals(mapOf("store" to LabelValue.Single("kadikoy")), invitation.labels)
    }
}
