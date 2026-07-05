package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.hexToBytes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Тесты SLIP-0010 (Ed25519) на официальных векторах спецификации
 * (satoshilabs/slips slip-0010.md, Test vector 1-2 for ed25519).
 *
 * Публичные ключи в спецификации даны с ведущим байтом 0x00 —
 * здесь он опущен (сравнивается сам ключ Ed25519).
 */
class Slip10Test {

    @Test
    fun `вектор 1 - мастер-узел`() {
        val master = Slip10Node.fromSeed(hexToBytes("000102030405060708090a0b0c0d0e0f"))

        assertEquals("2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7", bytesToHex(master.privateKey))
        assertEquals("90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb", bytesToHex(master.chainCode))
        assertEquals("a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed", bytesToHex(master.publicKey()))
        master.wipe()
    }

    @Test
    fun `вектор 1 - цепочка до m-0h-1h-2h-2h-1000000000h`() {
        val master = Slip10Node.fromSeed(hexToBytes("000102030405060708090a0b0c0d0e0f"))

        val level1 = master.deriveChild(Bip32Node.hardened(0))
        assertEquals("68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3", bytesToHex(level1.privateKey))
        assertEquals("8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69", bytesToHex(level1.chainCode))
        assertEquals("8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c", bytesToHex(level1.publicKey()))

        val leaf = level1.derivePath(Bip32Path.parse("m/1'/2'/2'/1000000000'"))
        assertEquals("8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793", bytesToHex(leaf.privateKey))
        assertEquals("68789923a0cac2cd5a29172a475fe9e0fb14cd6adb5ad98a3fa70333e7afa230", bytesToHex(leaf.chainCode))
        assertEquals("3c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a", bytesToHex(leaf.publicKey()))

        leaf.wipe()
        level1.wipe()
        master.wipe()
    }

    @Test
    fun `вектор 2 - мастер-узел и m-0h`() {
        val master = Slip10Node.fromSeed(
            hexToBytes(
                "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2" +
                    "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542"
            )
        )
        assertEquals("171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012", bytesToHex(master.privateKey))
        assertEquals("ef70a74db9c3a5af931b5fe73ed8e1a53464133654fd55e7a66f8570b8e33c3b", bytesToHex(master.chainCode))
        assertEquals("8fe9693f8fa62a4305a140b9764c5ee01e455963744fe18204b4fb948249308a", bytesToHex(master.publicKey()))

        val child = master.deriveChild(Bip32Node.hardened(0))
        assertEquals("1559eb2bbec5790b0c65d8693e4d0875b1747f4970ae8b650486ed7470845635", bytesToHex(child.privateKey))
        assertEquals("0b78a3226f915c082bf118f83618a618ab6dec793752624cbeb622acb562862d", bytesToHex(child.chainCode))
        assertEquals("86fab68dcb57aa196c77c5f264f215a112c22a912c10d123b0d03c3c28ef1037", bytesToHex(child.publicKey()))

        child.wipe()
        master.wipe()
    }

    @Test
    fun `non-hardened деривация отклоняется`() {
        val master = Slip10Node.fromSeed(hexToBytes("000102030405060708090a0b0c0d0e0f"))

        assertThrows(IllegalArgumentException::class.java) { master.deriveChild(0) }
        assertThrows(IllegalArgumentException::class.java) {
            master.derivePath(Bip32Path.parse("m/44'/501'/0'/0"))
        }
        master.wipe()
    }

    @Test
    fun `wipe зануляет секреты узла`() {
        val master = Slip10Node.fromSeed(hexToBytes("000102030405060708090a0b0c0d0e0f"))
        master.wipe()

        assertEquals("0".repeat(64), bytesToHex(master.privateKey))
        assertEquals("0".repeat(64), bytesToHex(master.chainCode))
    }

}
