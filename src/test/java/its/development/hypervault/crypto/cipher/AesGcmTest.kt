package its.development.hypervault.crypto.cipher

import its.development.hypervault.crypto.FixedCryptoRandom
import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.hexToBytes
import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.SecureCryptoRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты AES-256-GCM.
 *
 * Known-answer вектор сверен с независимой реализацией
 * (python cryptography / OpenSSL).
 */
class AesGcmTest {

    private val random = SecureCryptoRandom()

    private fun key(byte: Byte = 0x11) = SecretBytes(ByteArray(AesGcm.KEY_LENGTH) { byte })

    @Test
    fun `known answer vector matches independent implementation`() {
        val box = AesGcm.seal(
            key       = key(),
            plaintext = "attack at dawn".toByteArray(Charsets.US_ASCII),
            aad       = "hypervault-test-aad".toByteArray(Charsets.US_ASCII),
            random    = FixedCryptoRandom(hexToBytes("22".repeat(12)))
        )

        assertEquals(
            "76837328a3a4bf3e911fba5d3fc871913750866737eeb53610a6cf2d7b17",
            bytesToHex(box.ciphertext)
        )
    }

    @Test
    fun `seal then open returns plaintext`() {
        val plaintext = "секретное содержимое хранилища".toByteArray()
        val aad = byteArrayOf(1, 2, 3)

        val box = AesGcm.seal(key = key(), plaintext = plaintext, aad = aad, random = random)
        val opened = AesGcm.open(key = key(), box = box, aad = aad)

        assertArrayEquals(plaintext, opened)
    }

    @Test
    fun `tampered ciphertext fails authentication`() {
        val box = AesGcm.seal(key = key(), plaintext = ByteArray(64), aad = ByteArray(0), random = random)
        box.ciphertext[10] = (box.ciphertext[10].toInt() xor 1).toByte()

        assertThrows(AeadAuthenticationException::class.java) {
            AesGcm.open(key = key(), box = box, aad = ByteArray(0))
        }
    }

    @Test
    fun `different aad fails authentication`() {
        val box = AesGcm.seal(key = key(), plaintext = ByteArray(64), aad = byteArrayOf(1), random = random)

        assertThrows(AeadAuthenticationException::class.java) {
            AesGcm.open(key = key(), box = box, aad = byteArrayOf(2))
        }
    }

    @Test
    fun `different key fails authentication`() {
        val box = AesGcm.seal(key = key(0x11), plaintext = ByteArray(64), aad = ByteArray(0), random = random)

        assertThrows(AeadAuthenticationException::class.java) {
            AesGcm.open(key = key(0x12), box = box, aad = ByteArray(0))
        }
    }

    @Test
    fun `every seal uses fresh nonce`() {
        val first = AesGcm.seal(key = key(), plaintext = ByteArray(16), aad = ByteArray(0), random = random)
        val second = AesGcm.seal(key = key(), plaintext = ByteArray(16), aad = ByteArray(0), random = random)

        assertFalse(first.nonce.contentEquals(second.nonce))
        assertFalse(first.ciphertext.contentEquals(second.ciphertext))
    }

}
