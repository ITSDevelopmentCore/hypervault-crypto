package its.development.hypervault.crypto.share

import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.SecureCryptoRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Test

/**
 * Тесты X25519: известный вектор RFC 7748 §6.1 и симметрия ECDH.
 */
class X25519Test {

    private fun hex(value: String): ByteArray =
        value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    // RFC 7748 §6.1.
    private val alicePriv = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    private val alicePub = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    private val bobPriv = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    private val bobPub = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    private val shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    @Test
    fun `public key matches RFC 7748 vector`() {
        assertArrayEquals(alicePub, X25519.publicKeyOf(SecretBytes(alicePriv.copyOf())))
        assertArrayEquals(bobPub, X25519.publicKeyOf(SecretBytes(bobPriv.copyOf())))
    }

    @Test
    fun `agreement matches RFC 7748 vector`() {
        assertArrayEquals(shared, X25519.agree(SecretBytes(alicePriv.copyOf()), bobPub).bytes())
        assertArrayEquals(shared, X25519.agree(SecretBytes(bobPriv.copyOf()), alicePub).bytes())
    }

    @Test
    fun `both sides derive the same secret for random keys`() {
        val random = SecureCryptoRandom()
        val a = X25519.generateKeyPair(random)
        val b = X25519.generateKeyPair(random)

        assertArrayEquals(
            X25519.agree(a.privateKey, b.publicKey).bytes(),
            X25519.agree(b.privateKey, a.publicKey).bytes()
        )
    }

}
