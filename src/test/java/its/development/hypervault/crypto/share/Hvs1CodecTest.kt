package its.development.hypervault.crypto.share

import its.development.hypervault.crypto.cipher.AeadAuthenticationException
import its.development.hypervault.crypto.random.SecureCryptoRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Тесты кодека конверта HVS1: round-trip, чужой ключ, подделка,
 * структура, проверка подписи отправителя.
 */
class Hvs1CodecTest {

    private val random = SecureCryptoRandom()
    private val recipient = X25519.generateKeyPair(random)
    private val sender = Ed25519.generateKeyPair(random)

    private val itemKind: Byte = 7
    private val item = "секретная запись 🔐".toByteArray()

    private fun seal(
        recipientPublicKey: ByteArray = recipient.publicKey,
        senderPublicKey: ByteArray = sender.publicKey
    ): ByteArray = Hvs1Codec.seal(
        recipientPublicKey     = recipientPublicKey,
        senderSigningKey       = sender.privateKey,
        senderSigningPublicKey = senderPublicKey,
        itemKind               = itemKind,
        item                   = item,
        random                 = random
    )

    @Test
    fun `seal then open restores content and verifies sender`() {
        val opened = Hvs1Codec.open(recipient.privateKey, seal())

        assertArrayEquals(item, opened.item)
        assertEquals(itemKind, opened.itemKind)
        assertArrayEquals(sender.publicKey, opened.senderPublicKey)
        assertTrue(opened.signatureValid)
    }

    @Test
    fun `empty item round-trips`() {
        val envelope = Hvs1Codec.seal(
            recipientPublicKey     = recipient.publicKey,
            senderSigningKey       = sender.privateKey,
            senderSigningPublicKey = sender.publicKey,
            itemKind               = 0,
            item                   = ByteArray(0),
            random                 = random
        )
        val opened = Hvs1Codec.open(recipient.privateKey, envelope)

        assertEquals(0, opened.item.size)
        assertTrue(opened.signatureValid)
    }

    @Test
    fun `wrong recipient cannot open`() {
        val stranger = X25519.generateKeyPair(random)

        assertThrows(AeadAuthenticationException::class.java) {
            Hvs1Codec.open(stranger.privateKey, seal())
        }
    }

    @Test
    fun `tampered envelope fails authentication`() {
        val envelope = seal()
        envelope[envelope.size - 1] = (envelope[envelope.size - 1] + 1).toByte()

        assertThrows(AeadAuthenticationException::class.java) {
            Hvs1Codec.open(recipient.privateKey, envelope)
        }
    }

    @Test
    fun `tampered ephemeral key fails authentication`() {
        val envelope = seal()
        // Байт эфемерного ключа (после magic+версии) — часть AAD и HKDF-salt.
        envelope[6] = (envelope[6] + 1).toByte()

        assertThrows(AeadAuthenticationException::class.java) {
            Hvs1Codec.open(recipient.privateKey, envelope)
        }
    }

    @Test
    fun `foreign magic is a format error`() {
        assertThrows(Hvs1Codec.HvsFormatException::class.java) {
            Hvs1Codec.open(recipient.privateKey, ByteArray(120))
        }
    }

    @Test
    fun `mismatched sender public key opens but signature is invalid`() {
        val other = Ed25519.generateKeyPair(random)
        // Отправитель кладёт чужой публичный ключ — конверт вскрывается,
        // но подпись не сходится с заявленным ключом.
        val opened = Hvs1Codec.open(recipient.privateKey, seal(senderPublicKey = other.publicKey))

        assertFalse(opened.signatureValid)
    }

}
