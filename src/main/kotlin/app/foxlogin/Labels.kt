package app.foxlogin

import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive

/**
 * The value of one label: a string ([Single]) or a list of strings ([Multiple]; a label group
 * with `selection: multiple` holds a list). In JSON it is a string or an array of strings.
 *
 * ```kotlin
 * when (val store = user.labels["store"]) {
 *     is LabelValue.Single -> store.value
 *     is LabelValue.Multiple -> store.values.joinToString()
 *     null -> "none"
 * }
 * val isOwner = user.labels["roles"]?.contains("owner") == true
 * ```
 */
@Serializable(with = LabelValueSerializer::class)
public sealed class LabelValue {
    /** Every value: one element for [Single], the elements of [Multiple]. */
    public abstract val values: List<String>

    /** The value when it is a single string; `null` for a list. */
    public val stringOrNull: String?
        get() = (this as? Single)?.value

    /** Whether the label is [value] or its list has [value]. */
    public operator fun contains(value: String): Boolean = value in values

    /** A label with one value. */
    public data class Single(val value: String) : LabelValue() {
        override val values: List<String>
            get() = listOf(value)
    }

    /** A label with a list of values; the list may be empty. */
    public data class Multiple(override val values: List<String>) : LabelValue()

    public companion object {
        /** A label with one value. */
        @JvmStatic
        public fun of(value: String): LabelValue = Single(value)

        /** A label with a list of values. */
        @JvmStatic
        public fun of(values: List<String>): LabelValue = Multiple(values.toList())
    }
}

/** Reads and writes a [LabelValue] as a JSON string or a JSON array of strings. */
internal object LabelValueSerializer : KSerializer<LabelValue> {
    override val descriptor: SerialDescriptor = JsonElement.serializer().descriptor

    override fun deserialize(decoder: Decoder): LabelValue {
        val input = decoder as? JsonDecoder ?: throw SerializationException("Labels are read from JSON only.")
        return when (val element = input.decodeJsonElement()) {
            is JsonArray -> LabelValue.Multiple(element.map(::text))
            else -> LabelValue.Single(text(element))
        }
    }

    override fun serialize(encoder: Encoder, value: LabelValue) {
        val output = encoder as? JsonEncoder ?: throw SerializationException("Labels are written as JSON only.")
        output.encodeJsonElement(
            when (value) {
                is LabelValue.Single -> JsonPrimitive(value.value)
                is LabelValue.Multiple -> JsonArray(value.values.map(::JsonPrimitive))
            },
        )
    }

    private fun text(element: JsonElement): String =
        (element as? JsonPrimitive)?.takeIf { it.isString && it !is JsonNull }?.content
            ?: throw SerializationException("A label is a string or a list of strings, got $element")
}
