package its.development.hypervault.crypto.kdf

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.hexToBytes
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Тесты HKDF-SHA-256 на официальных векторах RFC 5869 (Appendix A).
 */
class HkdfTest {

    @Test
    fun `rfc5869 test case 1 - extract`() {
        val prk = Hkdf.extract(
            salt = hexToBytes("000102030405060708090a0b0c"),
            ikm  = hexToBytes("0b".repeat(22))
        )

        assertEquals(
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            bytesToHex(prk)
        )
    }

    @Test
    fun `rfc5869 test case 1 - derive`() {
        val okm = Hkdf.derive(
            ikm          = hexToBytes("0b".repeat(22)),
            salt         = hexToBytes("000102030405060708090a0b0c"),
            info         = hexToBytes("f0f1f2f3f4f5f6f7f8f9"),
            outputLength = 42
        )

        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            bytesToHex(okm)
        )
    }

    @Test
    fun `rfc5869 test case 2 - long inputs`() {
        val okm = Hkdf.derive(
            ikm          = ByteArray(80) { index -> index.toByte() },
            salt         = ByteArray(80) { index -> (0x60 + index).toByte() },
            info         = ByteArray(80) { index -> (0xb0 + index).toByte() },
            outputLength = 82
        )

        assertEquals(
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c" +
                "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71" +
                "cc30c58179ec3e87c14c01d5c1f3434f1d87",
            bytesToHex(okm)
        )
    }

    @Test
    fun `rfc5869 test case 3 - empty salt and info`() {
        val okm = Hkdf.derive(
            ikm          = hexToBytes("0b".repeat(22)),
            salt         = ByteArray(0),
            info         = ByteArray(0),
            outputLength = 42
        )

        assertEquals(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d" +
                "9d201395faa4b61a96c8",
            bytesToHex(okm)
        )
    }

}
