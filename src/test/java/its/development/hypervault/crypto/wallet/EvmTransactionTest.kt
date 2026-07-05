package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.hexToBytes
import java.math.BigInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Тесты транзакций EVM: полный официальный вектор EIP-155
 * (разбор, хеш подписи, подпись, сборка подписанной транзакции)
 * и самосогласованность EIP-1559.
 */
class EvmTransactionTest {

    private val eip155SigningData =
        "ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080"

    private val eip155PrivateKey =
        hexToBytes("4646464646464646464646464646464646464646464646464646464646464646")

    @Test
    fun `EIP-155 - разбор подписываемых данных`() {
        val transaction = EvmTransaction.parse(hexToBytes(eip155SigningData))

        assertEquals(EvmTransaction.Type.LEGACY, transaction.type)
        assertEquals(BigInteger.ONE, transaction.chainId)
        assertEquals(BigInteger.valueOf(9), transaction.nonce)
        assertEquals(BigInteger.valueOf(20_000_000_000L), transaction.gasPrice)
        assertEquals(BigInteger.valueOf(21000), transaction.gasLimit)
        assertEquals("3535353535353535353535353535353535353535", bytesToHex(transaction.to!!))
        assertEquals(BigInteger.TEN.pow(18), transaction.value)
        assertEquals(0, transaction.data.size)
    }

    @Test
    fun `EIP-155 - подписываемые байты и хеш совпадают со спецификацией`() {
        val transaction = EvmTransaction.parse(hexToBytes(eip155SigningData))

        assertEquals(eip155SigningData, bytesToHex(transaction.signingBytes()))
        assertEquals(
            "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53",
            bytesToHex(transaction.signingHash())
        )
    }

    @Test
    fun `EIP-155 - подписанная транзакция побайтово совпадает со спецификацией`() {
        val transaction = EvmTransaction.parse(hexToBytes(eip155SigningData))
        val signature = EvmSigner.sign(transaction.signingHash(), eip155PrivateKey)

        assertEquals(
            "f86c098504a817c800825208943535353535353535353535353535353535353535880" +
                "de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e" +
                "1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
            bytesToHex(transaction.encodeSigned(signature))
        )
    }

    @Test
    fun `legacy из 6 полей берет chainId из метаданных запроса`() {
        val unsigned = Rlp.encode(
            RlpItem.Seq(
                listOf(
                    RlpItem.of(BigInteger.valueOf(9)),
                    RlpItem.of(BigInteger.valueOf(20_000_000_000L)),
                    RlpItem.of(BigInteger.valueOf(21000)),
                    RlpItem.Str(hexToBytes("3535353535353535353535353535353535353535")),
                    RlpItem.of(BigInteger.TEN.pow(18)),
                    RlpItem.Str(ByteArray(0))
                )
            )
        )
        val transaction = EvmTransaction.parse(unsigned, fallbackChainId = BigInteger.valueOf(137))

        assertEquals(BigInteger.valueOf(137), transaction.chainId)
        assertEquals(BigInteger.valueOf(9), transaction.nonce)
    }

    @Test
    fun `EIP-1559 - разбор, подпись и восстановление адреса подписанта`() {
        val chainId = BigInteger.valueOf(137)
        val unsignedFields = RlpItem.Seq(
            listOf(
                RlpItem.of(chainId),
                RlpItem.of(BigInteger.valueOf(42)),
                RlpItem.of(BigInteger.valueOf(1_500_000_000L)),
                RlpItem.of(BigInteger.valueOf(40_000_000_000L)),
                RlpItem.of(BigInteger.valueOf(21000)),
                RlpItem.Str(hexToBytes("3535353535353535353535353535353535353535")),
                RlpItem.of(BigInteger.TEN.pow(16)),
                RlpItem.Str(ByteArray(0)),
                RlpItem.Seq(emptyList())
            )
        )
        val raw = byteArrayOf(0x02) + Rlp.encode(unsignedFields)

        val transaction = EvmTransaction.parse(raw)
        assertEquals(EvmTransaction.Type.EIP1559, transaction.type)
        assertEquals(chainId, transaction.chainId)
        assertEquals(BigInteger.valueOf(42), transaction.nonce)
        assertEquals(BigInteger.valueOf(1_500_000_000L), transaction.maxPriorityFeePerGas)
        assertEquals(BigInteger.valueOf(40_000_000_000L), transaction.maxFeePerGas)
        assertNull(transaction.gasPrice)
        assertArrayEquals(raw, transaction.signingBytes())

        val signature = EvmSigner.sign(transaction.signingHash(), eip155PrivateKey)
        val signed = transaction.encodeSigned(signature)

        assertEquals(0x02, signed[0].toInt())
        val signedList = Rlp.decode(signed.copyOfRange(1, signed.size)) as RlpItem.Seq
        assertEquals(12, signedList.items.size)

        val recovered = EvmSigner.recoverPublicKey(transaction.signingHash(), signature)
        assertNotNull(recovered)

        val expectedAddress = expectedAddressOf(eip155PrivateKey)
        assertArrayEquals(expectedAddress, EvmAddress.fromPublicKey(recovered!!))
    }

    @Test
    fun `максимальная комиссия считается из лимита и цены газа`() {
        val transaction = EvmTransaction.parse(hexToBytes(eip155SigningData))
        assertEquals(
            BigInteger.valueOf(21000).multiply(BigInteger.valueOf(20_000_000_000L)),
            transaction.maxFeeWei
        )
    }

    @Test
    fun `подписанная legacy транзакция отклоняется`() {
        val signed = hexToBytes(
            "f86c098504a817c800825208943535353535353535353535353535353535353535880" +
                "de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e" +
                "1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        )
        assertThrows(EvmTransactionException::class.java) { EvmTransaction.parse(signed) }
    }

    @Test
    fun `неподдерживаемый тип транзакции отклоняется с понятной ошибкой`() {
        val raw = byteArrayOf(0x01, 0xC0.toByte())
        val exception = assertThrows(EvmTransactionException::class.java) {
            EvmTransaction.parse(raw)
        }
        assertTrue(exception.message!!.contains("0x01"))
    }

    @Test
    fun `пустые байты отклоняются`() {
        assertThrows(EvmTransactionException::class.java) { EvmTransaction.parse(ByteArray(0)) }
    }

    private fun expectedAddressOf(privateKey: ByteArray): ByteArray {
        val curve = org.bouncycastle.crypto.ec.CustomNamedCurves.getByName("secp256k1")
        val publicPoint = curve.g.multiply(BigInteger(1, privateKey)).normalize()
        return EvmAddress.fromPublicKey(publicPoint.getEncoded(false))
    }

}
