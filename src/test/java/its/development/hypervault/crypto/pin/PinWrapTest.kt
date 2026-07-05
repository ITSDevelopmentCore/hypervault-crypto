package its.development.hypervault.crypto.pin

import its.development.hypervault.crypto.cipher.AeadAuthenticationException
import its.development.hypervault.crypto.kdf.Argon2Params
import its.development.hypervault.crypto.kdf.BouncyCastleArgon2Engine
import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.SecureCryptoRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты PIN-обёртки DEK.
 */
class PinWrapTest {

    private val engine = BouncyCastleArgon2Engine()
    private val random = SecureCryptoRandom()
    private val params = Argon2Params(memoryKib = 64, iterations = 1, parallelism = 1)

    private val pinSalt = ByteArray(16) { 0x11 }
    private val pinGuard = ByteArray(32) { 0x22 }
    private val dek = ByteArray(32) { index -> index.toByte() }

    private fun pin(value: String) = SecretBytes(value.toByteArray())

    @Test
    fun `correct pin unwraps dek`() {
        val box = PinWrap.wrap(engine, pin("1234"), pinSalt, pinGuard, params, SecretBytes(dek.copyOf()), random)

        val unwrapped = PinWrap.unwrap(engine, pin("1234"), pinSalt, pinGuard, params, box)

        assertArrayEquals(dek, unwrapped.bytes())
    }

    @Test
    fun `wrong pin fails authentication`() {
        val box = PinWrap.wrap(engine, pin("1234"), pinSalt, pinGuard, params, SecretBytes(dek.copyOf()), random)

        assertThrows(AeadAuthenticationException::class.java) {
            PinWrap.unwrap(engine, pin("9999"), pinSalt, pinGuard, params, box)
        }
    }

    @Test
    fun `wrong pin guard fails - stolen file without device is useless`() {
        val box = PinWrap.wrap(engine, pin("1234"), pinSalt, pinGuard, params, SecretBytes(dek.copyOf()), random)

        assertThrows(AeadAuthenticationException::class.java) {
            PinWrap.unwrap(engine, pin("1234"), pinSalt, ByteArray(32) { 0x33 }, params, box)
        }
    }
}
