package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.hexToBytes
import java.math.BigInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Тесты подписанта ECDSA/secp256k1: детерминированность (RFC 6979),
 * нормализация low-s, официальные r и s вектора EIP-155,
 * восстановление публичного ключа.
 */
class EvmSignerTest {

    private val privateKey =
        hexToBytes("4646464646464646464646464646464646464646464646464646464646464646")

    private val eip155Hash =
        hexToBytes("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53")

    private val halfOrder = BigInteger(
        "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0", 16
    )

    @Test
    fun `подпись совпадает с r и s из спецификации EIP-155`() {
        val signature = EvmSigner.sign(eip155Hash, privateKey)

        assertEquals(
            "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276",
            bytesToHex(signature.r)
        )
        assertEquals(
            "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
            bytesToHex(signature.s)
        )
        assertEquals(0, signature.recId)
    }

    @Test
    fun `подпись детерминирована`() {
        val first = EvmSigner.sign(eip155Hash, privateKey)
        val second = EvmSigner.sign(eip155Hash, privateKey)

        assertArrayEquals(first.r, second.r)
        assertArrayEquals(first.s, second.s)
        assertEquals(first.recId, second.recId)
    }

    @Test
    fun `s нормализуется в low-s`() {
        for (seed in 1..8) {
            val hash = Keccak.hash256(byteArrayOf(seed.toByte()))
            val signature = EvmSigner.sign(hash, privateKey)
            assertTrue(BigInteger(1, signature.s) <= halfOrder)
        }
    }

    @Test
    fun `публичный ключ восстанавливается из подписи`() {
        for (seed in 1..8) {
            val hash = Keccak.hash256(byteArrayOf(seed.toByte()))
            val signature = EvmSigner.sign(hash, privateKey)
            val recovered = EvmSigner.recoverPublicKey(hash, signature)

            assertNotNull(recovered)
            val expected = org.bouncycastle.crypto.ec.CustomNamedCurves.getByName("secp256k1")
                .g.multiply(BigInteger(1, privateKey)).normalize().getEncoded(false)
            assertArrayEquals(expected, recovered)
        }
    }

}
