package its.development.hypervault.crypto.attachment

import its.development.hypervault.crypto.cipher.AeadAuthenticationException
import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.SecureCryptoRandom
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты чанк-схемы HVA1.
 *
 * Свойства под проверкой: roundtrip любых размеров (пустой, меньше
 * чанка, ровно чанк, кратный чанкам, с хвостом), обнаружение подделки
 * чанка и заголовка, перестановки чанков, трункации (в том числе
 * на границе чанка) и чужого ключа.
 */
class AttachmentCodecTest {

    private val random = SecureCryptoRandom()
    private val seedRandom = SecureRandom()

    /** Малый чанк, чтобы тесты покрывали многочанковые блобы. */
    private val chunkSize = 16

    private fun freshKey(): SecretBytes =
        SecretBytes(ByteArray(AttachmentCodec.KEY_LENGTH).also(seedRandom::nextBytes))

    private fun encrypt(key: SecretBytes, plaintext: ByteArray): ByteArray {
        val output = ByteArrayOutputStream()
        AttachmentCodec.encrypt(
            key       = key,
            input     = ByteArrayInputStream(plaintext),
            output    = output,
            random    = random,
            chunkSize = chunkSize
        )
        return output.toByteArray()
    }

    private fun decrypt(key: SecretBytes, blob: ByteArray): ByteArray {
        val output = ByteArrayOutputStream()
        AttachmentCodec.decrypt(
            key    = key,
            input  = ByteArrayInputStream(blob),
            output = output
        )
        return output.toByteArray()
    }

    @Test
    fun `roundtrip preserves plaintext for boundary sizes`() {
        // 0, меньше чанка, ровно чанк, кратно чанкам, с хвостом, много чанков.
        val sizes = listOf(0, 1, chunkSize - 1, chunkSize, chunkSize * 2, chunkSize * 2 + 5, chunkSize * 7 + 3)
        for (size in sizes) {
            val key = freshKey()
            val plaintext = ByteArray(size).also(seedRandom::nextBytes)
            val expected = plaintext.copyOf()

            assertArrayEquals("размер $size", expected, decrypt(key, encrypt(key, plaintext)))
        }
    }

    @Test
    fun `tampered chunk byte fails authentication`() {
        val key = freshKey()
        val blob = encrypt(key, ByteArray(chunkSize * 3).also(seedRandom::nextBytes))

        // Байт в середине второго чанка.
        val tampered = blob.copyOf()
        val index = HEADER_LENGTH + (chunkSize + TAG_LENGTH) + chunkSize / 2
        tampered[index] = (tampered[index].toInt() xor 0x01).toByte()

        assertThrows(AeadAuthenticationException::class.java) { decrypt(key, tampered) }
    }

    @Test
    fun `tampered header fails authentication`() {
        val key = freshKey()
        val blob = encrypt(key, ByteArray(chunkSize).also(seedRandom::nextBytes))

        // noncePrefix в заголовке (за пределами magic и chunkSize,
        // чтобы не отсечься структурной валидацией раньше AEAD).
        val tampered = blob.copyOf()
        tampered[HEADER_LENGTH - 1] = (tampered[HEADER_LENGTH - 1].toInt() xor 0x01).toByte()

        assertThrows(AeadAuthenticationException::class.java) { decrypt(key, tampered) }
    }

    @Test
    fun `reordered chunks fail authentication`() {
        val key = freshKey()
        val blob = encrypt(key, ByteArray(chunkSize * 3 + 4).also(seedRandom::nextBytes))

        val sealedLength = chunkSize + TAG_LENGTH
        val reordered = blob.copyOf()
        // Меняем местами чанки 0 и 1.
        val first = blob.copyOfRange(HEADER_LENGTH, HEADER_LENGTH + sealedLength)
        val second = blob.copyOfRange(HEADER_LENGTH + sealedLength, HEADER_LENGTH + sealedLength * 2)
        second.copyInto(reordered, HEADER_LENGTH)
        first.copyInto(reordered, HEADER_LENGTH + sealedLength)

        assertThrows(AeadAuthenticationException::class.java) { decrypt(key, reordered) }
    }

    @Test
    fun `truncation at chunk boundary fails authentication`() {
        val key = freshKey()
        val blob = encrypt(key, ByteArray(chunkSize * 3).also(seedRandom::nextBytes))

        // Отбрасываем последний чанк — обрыв ровно на границе.
        val truncated = blob.copyOf(blob.size - (chunkSize + TAG_LENGTH))

        assertThrows(AeadAuthenticationException::class.java) { decrypt(key, truncated) }
    }

    @Test
    fun `truncation mid chunk fails authentication`() {
        val key = freshKey()
        val blob = encrypt(key, ByteArray(chunkSize * 2 + 7).also(seedRandom::nextBytes))

        val truncated = blob.copyOf(blob.size - 3)

        assertThrows(AeadAuthenticationException::class.java) { decrypt(key, truncated) }
    }

    @Test
    fun `wrong key fails authentication`() {
        val blob = encrypt(freshKey(), ByteArray(chunkSize + 1).also(seedRandom::nextBytes))

        assertThrows(AeadAuthenticationException::class.java) { decrypt(freshKey(), blob) }
    }

    @Test
    fun `foreign blob magic is rejected`() {
        val garbage = ByteArray(64).also(seedRandom::nextBytes)

        assertThrows(AeadAuthenticationException::class.java) { decrypt(freshKey(), garbage) }
    }

    private companion object {
        private const val HEADER_LENGTH = 15
        private const val TAG_LENGTH = 16
    }

}
