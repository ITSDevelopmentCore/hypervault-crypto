package its.development.hypervault.crypto.vault

import its.development.hypervault.crypto.cipher.AeadAuthenticationException
import its.development.hypervault.crypto.kdf.Argon2Params
import its.development.hypervault.crypto.kdf.BouncyCastleArgon2Engine
import its.development.hypervault.crypto.keys.KeyHierarchy
import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.SecureCryptoRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты кодека HV1: инварианты I2 (обе компоненты обязательны),
 * I4 (любая подделка обнаруживается), смена пароля с ротацией DEK.
 */
class Hv1CodecTest {

    private val engine = BouncyCastleArgon2Engine()
    private val random = SecureCryptoRandom()

    private val params = Argon2Params(
        memoryKib   = 64,
        iterations  = 1,
        parallelism = 1
    )

    private val payload = "vault-payload-Ω-секрет".toByteArray()

    private fun password(value: String = "correct horse battery staple") = SecretBytes(value.toByteArray())
    private fun secretKey(byte: Byte = 0x0A) = SecretBytes(ByteArray(KeyHierarchy.SECRET_KEY_LENGTH) { byte })

    private fun createVault(): ByteArray = Hv1Codec.create(
        engine    = engine,
        random    = random,
        password  = password(),
        secretKey = secretKey(),
        params    = params,
        payload   = payload
    )

    @Test
    fun `create then open returns payload`() {
        val file = createVault()

        Hv1Codec.open(engine, file, password(), secretKey()).use { vault ->
            assertArrayEquals(payload, vault.payload)
            assertEquals(0L, vault.header.writeCounter)
        }
    }

    @Test
    fun `wrong password fails authentication`() {
        val file = createVault()

        assertThrows(AeadAuthenticationException::class.java) {
            Hv1Codec.open(engine, file, password("wrong password"), secretKey())
        }
    }

    @Test
    fun `correct password without correct secret key fails - invariant I2`() {
        val file = createVault()

        assertThrows(AeadAuthenticationException::class.java) {
            Hv1Codec.open(engine, file, password(), secretKey(0x0B))
        }
    }

    @Test
    fun `tampered kdf salt in header is detected`() {
        val file = createVault()
        file[20] = (file[20].toInt() xor 1).toByte()

        assertThrows(AeadAuthenticationException::class.java) {
            Hv1Codec.open(engine, file, password(), secretKey())
        }
    }

    @Test
    fun `tampered write counter is detected`() {
        val file = createVault()
        val counterOffset = 4 + 2 + 1 + 12 + 32 + 32 + 1
        file[counterOffset + 7] = (file[counterOffset + 7].toInt() xor 1).toByte()

        assertThrows(AeadAuthenticationException::class.java) {
            Hv1Codec.open(engine, file, password(), secretKey())
        }
    }

    @Test
    fun `tampered body is detected`() {
        val file = createVault()
        file[file.size - 1] = (file[file.size - 1].toInt() xor 1).toByte()

        assertThrows(AeadAuthenticationException::class.java) {
            Hv1Codec.open(engine, file, password(), secretKey())
        }
    }

    @Test
    fun `wrong magic is rejected as format error`() {
        val file = createVault()
        file[0] = 0x00

        assertThrows(Hv1FormatException::class.java) {
            Hv1Codec.open(engine, file, password(), secretKey())
        }
    }

    @Test
    fun `truncated file is rejected as format error`() {
        val file = createVault()

        assertThrows(Hv1FormatException::class.java) {
            Hv1Codec.open(engine, file.copyOfRange(0, 60), password(), secretKey())
        }
    }

    @Test
    fun `seal increments counter and keeps password valid`() {
        val file = createVault()
        val newPayload = "updated-payload".toByteArray()

        val resealed = Hv1Codec.open(engine, file, password(), secretKey()).use { vault ->
            Hv1Codec.seal(
                header  = vault.header,
                dek     = vault.dek,
                payload = newPayload,
                random  = random
            )
        }

        assertEquals(1L, resealed.header.writeCounter)
        Hv1Codec.open(engine, resealed.file, password(), secretKey()).use { vault ->
            assertArrayEquals(newPayload, vault.payload)
            assertEquals(1L, vault.header.writeCounter)
        }
    }

    @Test
    fun `change password keeps payload and rotates dek`() {
        val file = createVault()

        val oldDekHex = Hv1Codec.open(engine, file, password(), secretKey()).use { vault ->
            vault.dek.bytes().joinToString("") { byte -> "%02x".format(byte) }
        }

        val changed = Hv1Codec.changePassword(
            engine      = engine,
            random      = random,
            file        = file,
            oldPassword = password(),
            newPassword = password("new strong password"),
            secretKey   = secretKey(),
            newParams   = params
        )

        Hv1Codec.open(engine, changed, password("new strong password"), secretKey()).use { vault ->
            assertArrayEquals(payload, vault.payload)
            val newDekHex = vault.dek.bytes().joinToString("") { byte -> "%02x".format(byte) }
            org.junit.Assert.assertNotEquals(oldDekHex, newDekHex)
        }
    }

    @Test
    fun `old password fails after change`() {
        val changed = Hv1Codec.changePassword(
            engine      = engine,
            random      = random,
            file        = createVault(),
            oldPassword = password(),
            newPassword = password("new strong password"),
            secretKey   = secretKey(),
            newParams   = params
        )

        assertThrows(AeadAuthenticationException::class.java) {
            Hv1Codec.open(engine, changed, password(), secretKey())
        }
    }

    @Test
    fun `open with exported dek returns payload without password`() {
        val file = createVault()

        val dekCopy = Hv1Codec.open(engine, file, password(), secretKey()).use { vault ->
            SecretBytes(vault.dek.bytes().copyOf())
        }

        Hv1Codec.openWithDek(file = file, dek = dekCopy).use { vault ->
            assertArrayEquals(payload, vault.payload)
        }
    }

    @Test
    fun `open with wrong dek fails and wipes it`() {
        val file = createVault()
        val wrongDek = SecretBytes(ByteArray(32) { 0x42 })

        assertThrows(AeadAuthenticationException::class.java) {
            Hv1Codec.openWithDek(file = file, dek = wrongDek)
        }
        assertThrows(IllegalStateException::class.java) {
            wrongDek.bytes()
        }
    }

    @Test
    fun `stale dek after password change fails`() {
        val file = createVault()
        val staleDek = Hv1Codec.open(engine, file, password(), secretKey()).use { vault ->
            SecretBytes(vault.dek.bytes().copyOf())
        }
        val changed = Hv1Codec.changePassword(
            engine      = engine,
            random      = random,
            file        = file,
            oldPassword = password(),
            newPassword = password("new strong password"),
            secretKey   = secretKey(),
            newParams   = params
        )

        assertThrows(AeadAuthenticationException::class.java) {
            Hv1Codec.openWithDek(file = changed, dek = staleDek)
        }
    }

    @Test
    fun `opened vault close wipes dek`() {
        val file = createVault()
        val vault = Hv1Codec.open(engine, file, password(), secretKey())
        vault.close()

        assertThrows(IllegalStateException::class.java) {
            vault.dek.bytes()
        }
    }

}
