package its.development.hypervault.crypto.kdf

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.memory.SecretBytes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/**
 * Тесты движка Argon2id.
 *
 * Known-answer вектор сверен с эталонной реализацией
 * phc-winner-argon2 (через argon2-cffi): параметры RFC 9106 §5.3
 * без secret/associated data.
 */
class Argon2EngineTest {

    private val engine = BouncyCastleArgon2Engine()

    private val katParams = Argon2Params(
        memoryKib   = 32,
        iterations  = 3,
        parallelism = 4
    )

    @Test
    fun `known answer vector matches reference implementation`() {
        val key = engine.deriveKey(
            password     = SecretBytes(ByteArray(32) { 0x01 }),
            salt         = ByteArray(16) { 0x02 },
            params       = katParams,
            outputLength = 32
        )

        assertEquals(
            "03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e",
            bytesToHex(key.bytes())
        )
    }

    @Test
    fun `derivation is deterministic`() {
        val first = engine.deriveKey(
            password     = SecretBytes(ByteArray(32) { 0x01 }),
            salt         = ByteArray(16) { 0x02 },
            params       = katParams,
            outputLength = 32
        )
        val second = engine.deriveKey(
            password     = SecretBytes(ByteArray(32) { 0x01 }),
            salt         = ByteArray(16) { 0x02 },
            params       = katParams,
            outputLength = 32
        )

        assertEquals(bytesToHex(first.bytes()), bytesToHex(second.bytes()))
    }

    @Test
    fun `different salt produces different key`() {
        val first = engine.deriveKey(
            password     = SecretBytes(ByteArray(32) { 0x01 }),
            salt         = ByteArray(16) { 0x02 },
            params       = katParams,
            outputLength = 32
        )
        val second = engine.deriveKey(
            password     = SecretBytes(ByteArray(32) { 0x01 }),
            salt         = ByteArray(16) { 0x03 },
            params       = katParams,
            outputLength = 32
        )

        assertNotEquals(bytesToHex(first.bytes()), bytesToHex(second.bytes()))
    }

    @Test
    fun `different params produce different key`() {
        val first = engine.deriveKey(
            password     = SecretBytes(ByteArray(32) { 0x01 }),
            salt         = ByteArray(16) { 0x02 },
            params       = katParams,
            outputLength = 32
        )
        val second = engine.deriveKey(
            password     = SecretBytes(ByteArray(32) { 0x01 }),
            salt         = ByteArray(16) { 0x02 },
            params       = katParams.copy(iterations = 4),
            outputLength = 32
        )

        assertNotEquals(bytesToHex(first.bytes()), bytesToHex(second.bytes()))
    }

}
