// Format checks that run in the app before anything is sent. The API applies the same rules
// (and decides), so these only give users a faster, clearer error.
@file:JvmName("Validate")

package app.foxlogin

private val EMAIL_PATTERN = Regex("^[^\\s@]+@[^\\s@.][^\\s@]*\\.[^\\s@.]+$")
private val PHONE_STRIP = Regex("[\\s\\-()]")
private val PHONE_PATTERN = Regex("^\\+[1-9]\\d{6,14}$")
private val USERNAME_PATTERN = Regex("^[A-Za-z0-9_.-]{3,32}$")

/**
 * Checks that [email] looks like an email address: one `@`, something before it (at most 64
 * characters), a domain with a dot after it, no spaces, no `..` in the domain and at most 254
 * characters in total. Surrounding whitespace is ignored. It does not prove the address exists:
 * Fox Login sends a 6-digit code for that.
 *
 * ```kotlin
 * isValidEmail("ayse@anka.com.tr") // true
 * isValidEmail("ayse@anka")        // false: no dot in the domain
 * isValidEmail("a@b..co")          // false: ".." in the domain
 * ```
 */
public fun isValidEmail(email: String): Boolean {
    val e = email.trim()
    if (e.length > 254) return false
    val at = e.lastIndexOf('@')
    if (at < 1 || at > 64) return false
    return EMAIL_PATTERN.matches(e) && !e.substring(at).contains("..")
}

/**
 * Normalises a phone number to the international (E.164) form Fox Login stores: surrounding
 * whitespace, spaces, dashes and brackets are removed. The number must start with `+` and the
 * country code (`+90` Türkiye, `+49` Germany, `+1` USA…) followed by 7 to 15 digits in total.
 * Returns `null` when it can't be one.
 *
 * ```kotlin
 * normalizePhone("+90 (532) 123-45-67") // "+905321234567"
 * normalizePhone("0532 123 45 67")      // null: the country code is missing
 * ```
 */
public fun normalizePhone(phone: String): String? {
    val p = phone.trim().replace(PHONE_STRIP, "")
    return if (PHONE_PATTERN.matches(p)) p else null
}

/**
 * True when [phone] has a `+`, a country code and 7 to 15 digits, i.e. when [normalizePhone]
 * returns a value.
 *
 * ```kotlin
 * isValidPhone("+1 415 555 2671") // true
 * isValidPhone("05321234567")     // false: needs + and the country code
 * ```
 */
public fun isValidPhone(phone: String): Boolean = normalizePhone(phone) != null

/**
 * Usernames: 3 to 32 characters, letters, digits, `_`, `.` and `-`, no `@` (so a username never
 * looks like an email). Surrounding whitespace is ignored. Usernames are unique in the
 * application, ignoring case: check with [FoxLoginClient.checkAvailability].
 *
 * ```kotlin
 * isValidUsername("ece_k") // true
 * isValidUsername("ec")    // false: shorter than 3 characters
 * isValidUsername("a@b")   // false: "@" is not allowed
 * ```
 */
public fun isValidUsername(username: String): Boolean = USERNAME_PATTERN.matches(username.trim())
