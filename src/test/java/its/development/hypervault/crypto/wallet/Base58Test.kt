package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.hexToBytes
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты Base58/Base58Check на общеизвестных векторах Bitcoin
 * (адрес P2PKH, сохранение ведущих нулей) и roundtrip.
 */
class Base58Test {

    @Test
    fun `кодирование ASCII-строки`() {
        assertEquals("2NEpo7TZRRrLZSi2U", Base58.encode("Hello World!".toByteArray()))
    }

    @Test
    fun `ведущие нули сохраняются символами 1`() {
        assertEquals("11233QC4", Base58.encode(hexToBytes("0000287fb4cd")))
    }

    @Test
    fun `пустой вход - пустая строка`() {
        assertEquals("", Base58.encode(ByteArray(0)))
        assertArrayEquals(ByteArray(0), Base58.decode(""))
    }

    @Test
    fun `декодирование обратно к байтам`() {
        assertArrayEquals(hexToBytes("0000287fb4cd"), Base58.decode("11233QC4"))
        assertArrayEquals("Hello World!".toByteArray(), Base58.decode("2NEpo7TZRRrLZSi2U"))
    }

    @Test
    fun `недопустимый символ отклоняется`() {
        assertThrows(IllegalArgumentException::class.java) { Base58.decode("10Ol") }
    }

    @Test
    fun `Base58Check - адрес P2PKH из спецификации`() {
        val payload = hexToBytes("00f54a5851e9372b87810a8e60cdd2e7cfd80b6e31")
        assertEquals("1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs", Base58.encodeCheck(payload))
        assertArrayEquals(payload, Base58.decodeCheck("1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs"))
    }

    @Test
    fun `Base58Check - повреждённая контрольная сумма отклоняется`() {
        assertThrows(IllegalArgumentException::class.java) {
            Base58.decodeCheck("1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAt")
        }
    }

    @Test
    fun `Base58Check - слишком короткая строка отклоняется`() {
        assertThrows(IllegalArgumentException::class.java) { Base58.decodeCheck("2g") }
    }

    @Test
    fun `roundtrip произвольных байтов`() {
        val samples = listOf(
            hexToBytes("00"),
            hexToBytes("000000"),
            hexToBytes("ff"),
            hexToBytes("00010203040506070809ff"),
            ByteArray(78) { index -> (index * 7 + 1).toByte() }
        )
        for (sample in samples) {
            assertArrayEquals(sample, Base58.decode(Base58.encode(sample)))
            assertArrayEquals(sample, Base58.decodeCheck(Base58.encodeCheck(sample)))
        }
    }

}
