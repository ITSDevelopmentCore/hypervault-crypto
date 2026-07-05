package its.development.hypervault.crypto.otp

import its.development.hypervault.crypto.bytesToHex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Тесты Base32 на векторах RFC 4648.
 */
class Base32Test {

    @Test
    fun `rfc4648 vectors`() {
        assertEquals("66", bytesToHex(Base32.decode("MY======")!!))
        assertEquals("666f", bytesToHex(Base32.decode("MZXQ====")!!))
        assertEquals("666f6f", bytesToHex(Base32.decode("MZXW6===")!!))
        assertEquals("666f6f62", bytesToHex(Base32.decode("MZXW6YQ=")!!))
        assertEquals("666f6f6261", bytesToHex(Base32.decode("MZXW6YTB")!!))
    }

    @Test
    fun `tolerates lowercase spaces and missing padding`() {
        assertEquals(
            bytesToHex(Base32.decode("MZXW6YTB")!!),
            bytesToHex(Base32.decode("mzxw 6ytb")!!)
        )
    }

    @Test
    fun `rejects invalid characters`() {
        assertNull(Base32.decode("MZXW0187")) // 0 и 1 вне алфавита
    }

    @Test
    fun `empty string returns null`() {
        assertNull(Base32.decode("   "))
    }
}
