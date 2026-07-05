package its.development.hypervault.crypto.wallet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Сквозные тесты адреса Solana: мнемоника → SLIP-0010
 * m/44'/501'/0'/0' → Base58 (Phantom-совместимая деривация).
 *
 * Эталоны сняты независимой реализацией (SLIP-0010 + Ed25519 по
 * RFC 8032 на Python), самопроверенной на официальных векторах
 * SLIP-0010; сама деривация дополнительно доказана векторами
 * спецификации в [Slip10Test].
 */
class SolAddressTest {

    @Test
    fun `сквозной вектор - адрес из 12-словной тестовой мнемоники`() {
        assertEquals(
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk",
            addressFromMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
        )
    }

    @Test
    fun `сквозной вектор - адрес из 24-словной тестовой мнемоники`() {
        assertEquals(
            "3Cy3YNTFywCmxoxt8n7UH6hg6dLo5uACowX3CFceaSnx",
            addressFromMnemonic(
                "abandon abandon abandon abandon abandon abandon abandon abandon " +
                    "abandon abandon abandon abandon abandon abandon abandon abandon " +
                    "abandon abandon abandon abandon abandon abandon abandon art"
            )
        )
    }

    @Test
    fun `некорректная длина ключа отклоняется`() {
        assertThrows(IllegalArgumentException::class.java) { SolAddress.fromPublicKey(ByteArray(33)) }
    }

    private fun addressFromMnemonic(mnemonic: String): String {
        val seed = Bip39.seedFromMnemonic(mnemonic.split(" "))
        val master = Slip10Node.fromSeed(seed.bytes())
        val node = master.derivePath(Bip32Path.parse(Bip32Path.SOL_DEFAULT))

        val address = SolAddress.fromPublicKey(node.publicKey())

        node.wipe()
        master.wipe()
        seed.wipe()
        return address
    }

}
