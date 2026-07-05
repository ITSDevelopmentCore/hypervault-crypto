package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.hexToBytes
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Тесты сериализации xpub на официальных векторах BIP-32
 * (zpub покрыт сквозным вектором BIP-84 в [BtcAddressTest]).
 */
class Bip32XpubTest {

    @Test
    fun `xpub мастер-узла - вектор 1 BIP-32`() {
        val master = Bip32Node.fromSeed(hexToBytes("000102030405060708090a0b0c0d0e0f"))

        assertEquals(
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
            Bip32Xpub.encode(master, Bip32Xpub.VERSION_XPUB)
        )
        master.wipe()
    }

    @Test
    fun `xpub производного узла - вектор 1 BIP-32, m-0h-1-2h-2-1000000000`() {
        val master = Bip32Node.fromSeed(hexToBytes("000102030405060708090a0b0c0d0e0f"))
        val node = master.derivePath(Bip32Path.parse("m/0'/1/2'/2/1000000000"))

        assertEquals(
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
            Bip32Xpub.encode(node, Bip32Xpub.VERSION_XPUB)
        )
        node.wipe()
        master.wipe()
    }

}
