package its.development.hypervault.crypto.share

import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.SecureCryptoRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Тесты Ed25519: подпись/проверка, детерминизм, отказ на подделке.
 */
class Ed25519Test {

    private val random = SecureCryptoRandom()

    @Test
    fun `valid signature verifies`() {
        val keyPair = Ed25519.generateKeyPair(random)
        val message = "hypervault share payload".toByteArray()

        val signature = Ed25519.sign(keyPair.privateKey, message)

        assertTrue(Ed25519.verify(keyPair.publicKey, message, signature))
    }

    @Test
    fun `signature is deterministic`() {
        val seed = random.nextBytes(Ed25519.SEED_LENGTH)
        val message = byteArrayOf(1, 2, 3, 4, 5)

        val first = Ed25519.sign(SecretBytes(seed.copyOf()), message)
        val second = Ed25519.sign(SecretBytes(seed.copyOf()), message)

        assertArrayEquals(first, second)
    }

    @Test
    fun `tampered message fails verification`() {
        val keyPair = Ed25519.generateKeyPair(random)
        val message = byteArrayOf(10, 20, 30)
        val signature = Ed25519.sign(keyPair.privateKey, message)

        val tampered = message.copyOf().also { it[0] = 11 }

        assertFalse(Ed25519.verify(keyPair.publicKey, tampered, signature))
    }

    @Test
    fun `wrong public key fails verification`() {
        val signer = Ed25519.generateKeyPair(random)
        val other = Ed25519.generateKeyPair(random)
        val message = "auth".toByteArray()
        val signature = Ed25519.sign(signer.privateKey, message)

        assertFalse(Ed25519.verify(other.publicKey, message, signature))
    }

    @Test
    fun `malformed key or signature returns false`() {
        val keyPair = Ed25519.generateKeyPair(random)
        val message = "x".toByteArray()
        val signature = Ed25519.sign(keyPair.privateKey, message)

        assertFalse(Ed25519.verify(ByteArray(10), message, signature))
        assertFalse(Ed25519.verify(keyPair.publicKey, message, ByteArray(10)))
    }

}
