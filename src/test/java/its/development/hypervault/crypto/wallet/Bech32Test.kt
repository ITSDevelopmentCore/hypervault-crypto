package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.hexToBytes
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты Bech32/Bech32m на официальных векторах BIP-173 и BIP-350
 * (валидные строки, невалидные строки, адреса SegWit).
 */
class Bech32Test {

    @Test
    fun `валидные строки Bech32 из BIP-173`() {
        val valid = listOf(
            "A12UEL5L",
            "a12uel5l",
            "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
            "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
            "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
            "?1ezyfcl"
        )
        for (encoded in valid) {
            assertEquals(encoded, Bech32.Encoding.BECH32, Bech32.decode(encoded).encoding)
        }
    }

    @Test
    fun `валидные строки Bech32m из BIP-350`() {
        val valid = listOf(
            "A1LQFN3A",
            "a1lqfn3a",
            "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
            "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
            "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
            "?1v759aa"
        )
        for (encoded in valid) {
            assertEquals(encoded, Bech32.Encoding.BECH32M, Bech32.decode(encoded).encoding)
        }
    }

    @Test
    fun `невалидные строки отклоняются`() {
        val invalid = listOf(
            " 1nwldj5",                   // символ hrp вне диапазона (пробел)
            "1axkwrx",                   // символ hrp вне диапазона (DEL)
            "1eym55h",                   // символ hrp вне диапазона (0x80)
            "pzry9x8gf2tvdw0s3jn54khce6mua7l", // нет разделителя
            "1pzry9x8gf2tvdw0s3jn54khce6mua7l", // пустой hrp
            "x1b4n0q5v",                       // недопустимый символ данных
            "li1dgmt3",                        // слишком короткая контрольная сумма
            "de1lg7wtÿ",                  // недопустимый символ контрольной суммы
            "A1G7SGD8",                        // сумма от hrp в верхнем регистре
            "10a06t8",                         // пустой hrp
            "1qzzfhee",                        // пустой hrp
            "A12UeL5L",                        // смешанный регистр
            "abcdef1qpzrz9x8gf2tvdw0s3jn54khce6mua7lmqqqxw" // повреждённые данные
        )
        for (encoded in invalid) {
            assertThrows(encoded, IllegalArgumentException::class.java) { Bech32.decode(encoded) }
        }
    }

    @Test
    fun `граница длины - 90 символов проходит, 91 отклоняется`() {
        val atLimit = Bech32.encode("1", ByteArray(82), Bech32.Encoding.BECH32)
        assertEquals(90, atLimit.length)
        assertArrayEquals(ByteArray(82), Bech32.decode(atLimit).data)

        val overLimit = Bech32.encode("1", ByteArray(83), Bech32.Encoding.BECH32)
        assertThrows(IllegalArgumentException::class.java) { Bech32.decode(overLimit) }
    }

    @Test
    fun `адрес SegWit v0 из BIP-173`() {
        assertEquals(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Bech32.segwitAddress("bc", 0, hexToBytes("751e76e8199196d454941c45d1b3a323f1433bd6"))
        )
    }

    @Test
    fun `адреса SegWit v1+ кодируются Bech32m по BIP-350`() {
        assertEquals(
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
            Bech32.segwitAddress(
                "bc", 1,
                hexToBytes(
                    "751e76e8199196d454941c45d1b3a323f1433bd6" +
                        "751e76e8199196d454941c45d1b3a323f1433bd6"
                )
            )
        )
        assertEquals(
            "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
            Bech32.segwitAddress("bc", 2, hexToBytes("751e76e8199196d454941c45d1b3a323"))
        )
        assertEquals("bc1sw50qgdz25j", Bech32.segwitAddress("bc", 16, hexToBytes("751e")))
    }

    @Test
    fun `недопустимые параметры witness отклоняются`() {
        assertThrows(IllegalArgumentException::class.java) {
            Bech32.segwitAddress("bc", 17, hexToBytes("751e76e8199196d454941c45d1b3a323f1433bd6"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            Bech32.segwitAddress("bc", 0, hexToBytes("751e"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            Bech32.segwitAddress("bc", 0, ByteArray(25))
        }
        assertThrows(IllegalArgumentException::class.java) {
            Bech32.segwitAddress("bc", 1, ByteArray(41))
        }
    }

}
