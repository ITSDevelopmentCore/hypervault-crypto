package its.development.hypervault.crypto.share

import its.development.hypervault.crypto.random.SecureCryptoRandom
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Тесты словесного отпечатка: симметрия, детерминизм, словарь.
 */
class ShareFingerprintTest {

    private val random = SecureCryptoRandom()

    private fun identity(): ByteArray = random.nextBytes(64)

    @Test
    fun `fingerprint is symmetric regardless of order`() {
        val a = identity()
        val b = identity()

        assertEquals(ShareFingerprint.words(a, b), ShareFingerprint.words(b, a))
    }

    @Test
    fun `fingerprint is deterministic`() {
        val a = identity()
        val b = identity()

        assertEquals(ShareFingerprint.words(a, b), ShareFingerprint.words(a, b))
    }

    @Test
    fun `fingerprint has the expected word count`() {
        assertEquals(ShareFingerprint.WORD_COUNT, ShareFingerprint.words(identity(), identity()).size)
    }

    @Test
    fun `different identities give different words`() {
        val a = identity()
        val b = identity()
        val c = identity()

        assertNotEquals(ShareFingerprint.words(a, b), ShareFingerprint.words(a, c))
    }

    @Test
    fun `all words belong to the BIP-39 dictionary`() {
        val words = ShareFingerprint.words(identity(), identity())

        assertTrue(words.all { word -> word in its.development.hypervault.crypto.wallet.Bip39Words.INDEX })
    }

}
