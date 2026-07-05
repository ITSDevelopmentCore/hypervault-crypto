package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.hexToBytes
import java.math.BigInteger
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Тесты BIP-32 на официальных векторах спецификации
 * (bitcoin/bips bip-0032.mediawiki, Test vector 1-3) и сквозной
 * вектор EVM-адреса по пути BIP-44.
 *
 * Сравнение с векторами идёт через каноническую xprv/xpub
 * сериализацию (Base58Check) — она покрывает ключ, chain code,
 * depth, fingerprint родителя и номер узла одновременно.
 */
class Bip32Test {

    @Test
    fun `вектор 1 - цепочка m до m-0h-1-2h-2-1000000000`() {
        val master = Bip32Node.fromSeed(hexToBytes("000102030405060708090a0b0c0d0e0f"))

        assertEquals(
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
            xprv(master)
        )
        assertEquals(
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
            xpub(master)
        )

        val level1 = master.deriveChild(Bip32Node.hardened(0))
        assertEquals(
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
            xprv(level1)
        )

        val level2 = level1.deriveChild(1)
        assertEquals(
            "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
            xprv(level2)
        )

        val level3 = level2.deriveChild(Bip32Node.hardened(2))
        assertEquals(
            "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
            xprv(level3)
        )

        val level4 = level3.deriveChild(2)
        assertEquals(
            "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
            xprv(level4)
        )

        val level5 = level4.deriveChild(1000000000)
        assertEquals(
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
            xprv(level5)
        )
        assertEquals(
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
            xpub(level5)
        )
    }

    @Test
    fun `вектор 2 - обычный корень и максимальные индексы`() {
        val master = Bip32Node.fromSeed(
            hexToBytes(
                "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2" +
                    "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542"
            )
        )

        assertEquals(
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
            xprv(master)
        )

        val path = master.derivePath(Bip32Path.parse("m/0/2147483647'/1/2147483646'/2"))
        assertEquals(
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
            xprv(path)
        )
        assertEquals(
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt",
            xpub(path)
        )
    }

    @Test
    fun `вектор 3 - сохранение ведущих нулей ключа`() {
        val master = Bip32Node.fromSeed(
            hexToBytes(
                "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4ac" +
                    "ba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be"
            )
        )

        assertEquals(
            "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
            xprv(master)
        )

        val child = master.deriveChild(Bip32Node.hardened(0))
        assertEquals(
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
            xprv(child)
        )
    }

    @Test
    fun `сквозной вектор - адрес EVM по пути BIP-44 из тестовой мнемоники`() {
        val mnemonic = ("abandon abandon abandon abandon abandon abandon " +
            "abandon abandon abandon abandon abandon about").split(" ")

        val seed = Bip39.seedFromMnemonic(mnemonic)
        val master = Bip32Node.fromSeed(seed.bytes())
        val account = master.derivePath(Bip32Path.parse(Bip32Path.EVM_DEFAULT))

        val address = EvmAddress.toChecksumString(
            EvmAddress.fromPublicKey(account.publicKeyUncompressed())
        )
        assertEquals("0x9858EfFD232B4033E47d90003D41EC34EcaEda94", address)

        seed.wipe()
        master.wipe()
        account.wipe()
    }

    @Test
    fun `парсинг и форматирование пути деривации`() {
        val path = Bip32Path.parse("m/44'/60'/0'/0/5")

        assertEquals(5, path.size)
        assertEquals(Bip32Node.hardened(44), path[0])
        assertEquals(Bip32Node.hardened(60), path[1])
        assertEquals(0, path[3])
        assertEquals(5, path[4])
        assertEquals("m/44'/60'/0'/0/5", Bip32Path.format(path))
    }

    private fun xprv(node: Bip32Node): String = base58Check(
        serializeNode(node, versionHex = "0488ade4", keyBytes = byteArrayOf(0) + node.privateKey)
    )

    private fun xpub(node: Bip32Node): String = base58Check(
        serializeNode(node, versionHex = "0488b21e", keyBytes = node.publicKeyCompressed())
    )

    private fun serializeNode(node: Bip32Node, versionHex: String, keyBytes: ByteArray): ByteArray =
        hexToBytes(versionHex) +
            byteArrayOf(node.depth.toByte()) +
            intBytes(node.parentFingerprint) +
            intBytes(node.childNumber) +
            node.chainCode +
            keyBytes

    private fun intBytes(value: Int): ByteArray = byteArrayOf(
        (value ushr 24).toByte(),
        (value ushr 16).toByte(),
        (value ushr 8).toByte(),
        value.toByte()
    )

    private fun base58Check(payload: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val checksum = digest.digest(digest.digest(payload)).copyOfRange(0, 4)
        val data = payload + checksum

        val alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        val builder = StringBuilder()
        var number = BigInteger(1, data)

        while (number.signum() > 0) {
            val (quotient, remainder) = number.divideAndRemainder(BigInteger.valueOf(58))
            builder.append(alphabet[remainder.toInt()])
            number = quotient
        }
        for (byte in data) {
            if (byte.toInt() == 0) builder.append('1') else break
        }
        return builder.reverse().toString()
    }

}
