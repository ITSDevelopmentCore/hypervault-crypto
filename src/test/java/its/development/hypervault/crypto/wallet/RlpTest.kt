package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.hexToBytes
import java.math.BigInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Тесты RLP на канонических примерах ethereum wiki.
 */
class RlpTest {

    @Test
    fun `строка dog кодируется с префиксом длины`() {
        val encoded = Rlp.encode(RlpItem.Str("dog".toByteArray()))
        assertEquals("83646f67", bytesToHex(encoded))
    }

    @Test
    fun `список cat dog кодируется как вложенные строки`() {
        val encoded = Rlp.encode(
            RlpItem.Seq(
                listOf(
                    RlpItem.Str("cat".toByteArray()),
                    RlpItem.Str("dog".toByteArray())
                )
            )
        )
        assertEquals("c88363617483646f67", bytesToHex(encoded))
    }

    @Test
    fun `пустая строка и пустой список`() {
        assertEquals("80", bytesToHex(Rlp.encode(RlpItem.Str(ByteArray(0)))))
        assertEquals("c0", bytesToHex(Rlp.encode(RlpItem.Seq(emptyList()))))
    }

    @Test
    fun `одиночный байт до 0x7f кодируется сам собой`() {
        assertEquals("0f", bytesToHex(Rlp.encode(RlpItem.of(BigInteger.valueOf(15)))))
    }

    @Test
    fun `число 1024 кодируется минимальным big-endian`() {
        assertEquals("820400", bytesToHex(Rlp.encode(RlpItem.of(BigInteger.valueOf(1024)))))
    }

    @Test
    fun `ноль кодируется пустой строкой`() {
        assertEquals("80", bytesToHex(Rlp.encode(RlpItem.of(BigInteger.ZERO))))
    }

    @Test
    fun `длинная строка получает двухбайтовый префикс и восстанавливается`() {
        val payload = ByteArray(60) { 'a'.code.toByte() }
        val encoded = Rlp.encode(RlpItem.Str(payload))

        assertEquals(0xB8, encoded[0].toInt() and 0xFF)
        assertEquals(60, encoded[1].toInt() and 0xFF)

        val decoded = Rlp.decode(encoded) as RlpItem.Str
        assertArrayEquals(payload, decoded.bytes)
    }

    @Test
    fun `вложенные списки восстанавливаются`() {
        val original = RlpItem.Seq(
            listOf(
                RlpItem.Seq(emptyList()),
                RlpItem.Seq(listOf(RlpItem.Str("cat".toByteArray()))),
                RlpItem.Str(hexToBytes("0400"))
            )
        )
        val decoded = Rlp.decode(Rlp.encode(original)) as RlpItem.Seq

        assertEquals(3, decoded.items.size)
        assertTrue(decoded.items[0] is RlpItem.Seq)
        val inner = decoded.items[1] as RlpItem.Seq
        assertArrayEquals("cat".toByteArray(), (inner.items[0] as RlpItem.Str).bytes)
    }

    @Test
    fun `обрезанные данные отклоняются`() {
        assertThrows(RlpException::class.java) { Rlp.decode(hexToBytes("83646f")) }
        assertThrows(RlpException::class.java) { Rlp.decode(hexToBytes("c883636174")) }
    }

    @Test
    fun `лишние байты после элемента отклоняются`() {
        assertThrows(RlpException::class.java) { Rlp.decode(hexToBytes("83646f6700")) }
    }

}
