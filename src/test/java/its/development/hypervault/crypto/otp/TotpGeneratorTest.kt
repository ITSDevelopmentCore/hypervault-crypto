package its.development.hypervault.crypto.otp

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Тесты TOTP на официальных векторах RFC 6238 Appendix B.
 *
 * Секрет "12345678901234567890" (ASCII), период 30, SHA1.
 */
class TotpGeneratorTest {

    private val secret = "12345678901234567890".toByteArray(Charsets.US_ASCII)

    private fun codeAt(epochSeconds: Long, digits: Int): String =
        TotpGenerator.generate(
            secret      = secret,
            epochMillis = epochSeconds * 1000,
            params      = TotpParams(algorithm = TotpAlgorithm.SHA1, digits = digits, periodSecs = 30)
        ).code

    @Test
    fun `rfc6238 sha1 eight digit vectors`() {
        assertEquals("94287082", codeAt(59, 8))
        assertEquals("07081804", codeAt(1_111_111_109, 8))
        assertEquals("14050471", codeAt(1_111_111_111, 8))
        assertEquals("89005924", codeAt(1_234_567_890, 8))
        assertEquals("69279037", codeAt(2_000_000_000, 8))
        assertEquals("65353130", codeAt(20_000_000_000, 8))
    }

    @Test
    fun `six digit code is truncation of eight digit`() {
        assertEquals("287082", codeAt(59, 6))
        assertEquals("005924", codeAt(1_234_567_890, 6))
    }

    @Test
    fun `seconds remaining counts down within period`() {
        val atStart = TotpGenerator.generate(secret, 0)
        val atMid = TotpGenerator.generate(secret, 10_000)

        assertEquals(30, atStart.secondsRemaining)
        assertEquals(20, atMid.secondsRemaining)
    }

    @Test
    fun `code is stable within same period`() {
        val early = TotpGenerator.generate(secret, 30_000)
        val late = TotpGenerator.generate(secret, 59_000)

        assertEquals(early.code, late.code)
    }
}
