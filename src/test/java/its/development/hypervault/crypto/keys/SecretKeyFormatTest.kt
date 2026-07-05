package its.development.hypervault.crypto.keys

import its.development.hypervault.crypto.hexToBytes
import java.security.SecureRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Тесты формата Recovery Kit.
 *
 * Known-answer векторы сверены с эталонной реализацией
 * Base32 (python base64.b32encode).
 */
class SecretKeyFormatTest {

    @Test
    fun `known answer vector matches reference base32`() {
        assertEquals(
            "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB4",
            SecretKeyFormat.encode(hexToBytes("000102030405060708090a0b0c0d0e0f"))
        )
    }

    @Test
    fun `all ones vector matches reference base32`() {
        assertEquals(
            "77777-77777-77777-77777-777774",
            SecretKeyFormat.encode(hexToBytes("ff".repeat(16)))
        )
    }

    @Test
    fun `random keys roundtrip`() {
        val random = SecureRandom()
        repeat(100) {
            val key = ByteArray(16).also(random::nextBytes)

            assertArrayEquals(key, SecretKeyFormat.decode(SecretKeyFormat.encode(key)))
        }
    }

    @Test
    fun `decode tolerates case whitespace and missing dashes`() {
        val key = hexToBytes("000102030405060708090a0b0c0d0e0f")

        assertArrayEquals(key, SecretKeyFormat.decode("aaaqe ayeau daoca jbifq ydiob4"))
        assertArrayEquals(key, SecretKeyFormat.decode("AAAQEAYEAUDAOCAJBIFQYDIOB4"))
    }

    @Test
    fun `decode rejects wrong length and bad characters`() {
        assertNull(SecretKeyFormat.decode("AAAQE-AYEAU"))
        assertNull(SecretKeyFormat.decode("AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB1")) // '1' вне алфавита
        assertNull(SecretKeyFormat.decode(""))
    }

}
