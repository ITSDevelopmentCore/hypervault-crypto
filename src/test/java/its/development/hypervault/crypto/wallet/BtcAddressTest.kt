package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.hexToBytes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты адресов BTC на официальных сквозных векторах BIP-84
 * (Native SegWit) и BIP-86 (Taproot): тестовая мнемоника
 * "abandon … about" → аккаунт → первые адреса.
 */
class BtcAddressTest {

    @Test
    fun `BIP-84 - zpub аккаунта и первые адреса Native SegWit`() {
        val account = accountNode(Bip32Path.BTC_SEGWIT_ACCOUNT)

        assertEquals(
            "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs",
            Bip32Xpub.encode(account, Bip32Xpub.VERSION_ZPUB)
        )

        assertEquals(
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            addressAt(account, 0, 0) { key -> BtcAddress.p2wpkh(key) }
        )
        assertEquals(
            "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g",
            addressAt(account, 0, 1) { key -> BtcAddress.p2wpkh(key) }
        )
        assertEquals(
            "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el",
            addressAt(account, 1, 0) { key -> BtcAddress.p2wpkh(key) }
        )

        account.wipe()
    }

    @Test
    fun `BIP-86 - xpub аккаунта и первые адреса Taproot`() {
        val account = accountNode(Bip32Path.BTC_TAPROOT_ACCOUNT)

        assertEquals(
            "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ",
            Bip32Xpub.encode(account, Bip32Xpub.VERSION_XPUB)
        )

        assertEquals(
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
            addressAt(account, 0, 0) { key -> BtcAddress.p2tr(key) }
        )
        assertEquals(
            "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh",
            addressAt(account, 0, 1) { key -> BtcAddress.p2tr(key) }
        )
        assertEquals(
            "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7",
            addressAt(account, 1, 0) { key -> BtcAddress.p2tr(key) }
        )

        account.wipe()
    }

    @Test
    fun `BIP-341 - output key из internal key (вектор BIP-86)`() {
        assertEquals(
            "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c",
            bytesToHex(
                BtcAddress.taprootOutputKey(
                    hexToBytes("cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115")
                )
            )
        )
    }

    @Test
    fun `некорректная длина ключа отклоняется`() {
        assertThrows(IllegalArgumentException::class.java) { BtcAddress.p2wpkh(ByteArray(32)) }
        assertThrows(IllegalArgumentException::class.java) { BtcAddress.p2tr(ByteArray(65)) }
        assertThrows(IllegalArgumentException::class.java) { BtcAddress.taprootOutputKey(ByteArray(33)) }
    }

    private fun accountNode(path: String): Bip32Node {
        val mnemonic = ("abandon abandon abandon abandon abandon abandon " +
            "abandon abandon abandon abandon abandon about").split(" ")

        val seed = Bip39.seedFromMnemonic(mnemonic)
        val master = Bip32Node.fromSeed(seed.bytes())
        val account = master.derivePath(Bip32Path.parse(path))

        master.wipe()
        seed.wipe()
        return account
    }

    private fun addressAt(account: Bip32Node, change: Int, index: Int, build: (ByteArray) -> String): String {
        val node = account.deriveChild(change).deriveChild(index)
        val address = build(node.publicKeyCompressed())
        node.wipe()
        return address
    }

}
