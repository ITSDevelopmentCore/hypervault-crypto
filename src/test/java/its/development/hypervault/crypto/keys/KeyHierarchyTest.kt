package its.development.hypervault.crypto.keys

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.kdf.Argon2Params
import its.development.hypervault.crypto.kdf.BouncyCastleArgon2Engine
import its.development.hypervault.crypto.memory.SecretBytes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты иерархии ключей MUK -> KEK.
 */
class KeyHierarchyTest {

    private val engine = BouncyCastleArgon2Engine()

    private val params = Argon2Params(
        memoryKib   = 64,
        iterations  = 1,
        parallelism = 1
    )

    private fun password() = SecretBytes("master-password".toByteArray())
    private fun secretKey(byte: Byte = 0x0A) = SecretBytes(ByteArray(KeyHierarchy.SECRET_KEY_LENGTH) { byte })
    private fun kdfSalt() = ByteArray(32) { 0x01 }
    private fun hkdfSalt() = ByteArray(32) { 0x02 }

    private fun deriveKek(
        password : SecretBytes = password(),
        secretKey: SecretBytes = secretKey(),
        kdfSalt  : ByteArray = kdfSalt()
    ): SecretBytes {
        val muk = KeyHierarchy.deriveMuk(
            engine   = engine,
            password = password,
            kdfSalt  = kdfSalt,
            params   = params
        )
        return muk.use {
            KeyHierarchy.deriveKek(muk = muk, secretKey = secretKey, hkdfSalt = hkdfSalt())
        }
    }

    @Test
    fun `same inputs derive same kek`() {
        assertEquals(
            bytesToHex(deriveKek().bytes()),
            bytesToHex(deriveKek().bytes())
        )
    }

    @Test
    fun `different password derives different kek`() {
        assertNotEquals(
            bytesToHex(deriveKek(password = SecretBytes("master-password".toByteArray())).bytes()),
            bytesToHex(deriveKek(password = SecretBytes("master-passworE".toByteArray())).bytes())
        )
    }

    @Test
    fun `one bit of secret key changes whole kek`() {
        assertNotEquals(
            bytesToHex(deriveKek(secretKey = secretKey(0x0A)).bytes()),
            bytesToHex(deriveKek(secretKey = secretKey(0x0B)).bytes())
        )
    }

    @Test
    fun `different kdf salt derives different kek`() {
        assertNotEquals(
            bytesToHex(deriveKek(kdfSalt = ByteArray(32) { 0x01 }).bytes()),
            bytesToHex(deriveKek(kdfSalt = ByteArray(32) { 0x02 }).bytes())
        )
    }

    @Test
    fun `secret key of wrong length is rejected`() {
        val muk = KeyHierarchy.deriveMuk(
            engine   = engine,
            password = password(),
            kdfSalt  = kdfSalt(),
            params   = params
        )

        assertThrows(IllegalArgumentException::class.java) {
            KeyHierarchy.deriveKek(
                muk       = muk,
                secretKey = SecretBytes(ByteArray(8)),
                hkdfSalt  = hkdfSalt()
            )
        }
    }

    @Test
    fun `wiped secret is inaccessible`() {
        val secret = SecretBytes(byteArrayOf(1, 2, 3))
        secret.wipe()

        assertThrows(IllegalStateException::class.java) {
            secret.bytes()
        }
    }

}
