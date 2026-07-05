package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.hexToBytes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты Keccak-256 и адреса EVM (контрольная сумма EIP-55
 * на официальных векторах ERC-55).
 */
class EvmAddressTest {

    @Test
    fun `keccak256 пустой строки`() {
        assertEquals(
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            bytesToHex(Keccak.hash256(ByteArray(0)))
        )
    }

    @Test
    fun `keccak256 строки abc`() {
        assertEquals(
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
            bytesToHex(Keccak.hash256("abc".toByteArray()))
        )
    }

    @Test
    fun `контрольная сумма EIP-55 на официальных векторах`() {
        val vectors = listOf(
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x27b1fdb04752bbc536007a920d24acb045561c26",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"
        )

        for (expected in vectors) {
            val address = hexToBytes(expected.removePrefix("0x").lowercase())
            assertEquals(expected, EvmAddress.toChecksumString(address))
        }
    }

    @Test
    fun `адрес неверной длины отклоняется`() {
        assertThrows(IllegalArgumentException::class.java) {
            EvmAddress.toChecksumString(ByteArray(19))
        }
    }

    @Test
    fun `публичный ключ неверного формата отклоняется`() {
        assertThrows(IllegalArgumentException::class.java) {
            EvmAddress.fromPublicKey(ByteArray(33))
        }
    }

}
