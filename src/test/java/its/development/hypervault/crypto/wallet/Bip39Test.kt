package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.bytesToHex
import its.development.hypervault.crypto.hexToBytes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Тесты BIP-39 на официальных векторах Trezor
 * (python-mnemonic/vectors.json, passphrase "TREZOR").
 */
class Bip39Test {

    private val trezorPassphrase = "TREZOR".toByteArray(Charsets.UTF_8)

    private data class Vector(
        val entropyHex : String,
        val mnemonic   : String,
        val seedHex    : String
    )

    private val vectors = listOf(
        Vector(
            entropyHex = "00000000000000000000000000000000",
            mnemonic   = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            seedHex    = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        ),
        Vector(
            entropyHex = "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            mnemonic   = "legal winner thank year wave sausage worth useful legal winner thank yellow",
            seedHex    = "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607"
        ),
        Vector(
            entropyHex = "80808080808080808080808080808080",
            mnemonic   = "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
            seedHex    = "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8"
        ),
        Vector(
            entropyHex = "ffffffffffffffffffffffffffffffff",
            mnemonic   = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            seedHex    = "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069"
        ),
        Vector(
            entropyHex = "c10ec20dc3cd9f652c7fac2f1230f7a3c828389a14392f05",
            mnemonic   = "scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump",
            seedHex    = "7b4a10be9d98e6cba265566db7f136718e1398c71cb581e1b2f464cac1ceedf4f3e274dc270003c670ad8d02c4558b2f8e39edea2775c9e232c7cb798b069e88"
        ),
        Vector(
            entropyHex = "f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
            mnemonic   = "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
            seedHex    = "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998"
        )
    )

    @Test
    fun `мнемоника из энтропии совпадает с векторами Trezor`() {
        for (vector in vectors) {
            val words = Bip39.mnemonicFromEntropy(hexToBytes(vector.entropyHex))
            assertEquals(vector.mnemonic, words.joinToString(" "))
        }
    }

    @Test
    fun `энтропия из мнемоники совпадает с векторами Trezor`() {
        for (vector in vectors) {
            val entropy = Bip39.entropyFromMnemonic(vector.mnemonic.split(" "))
            assertEquals(vector.entropyHex, bytesToHex(entropy))
        }
    }

    @Test
    fun `seed из мнемоники совпадает с векторами Trezor`() {
        for (vector in vectors) {
            val seed = Bip39.seedFromMnemonic(
                words      = vector.mnemonic.split(" "),
                passphrase = trezorPassphrase
            )
            assertEquals(vector.seedHex, bytesToHex(seed.bytes()))
            seed.wipe()
        }
    }

    @Test
    fun `мнемоника с неверной контрольной суммой отклоняется`() {
        val words = List(12) { "abandon" }

        assertFalse(Bip39.isValid(words))
        assertThrows(IllegalArgumentException::class.java) {
            Bip39.entropyFromMnemonic(words)
        }
    }

    @Test
    fun `слово вне словаря отклоняется`() {
        val words = List(11) { "abandon" } + "гранат"

        assertFalse(Bip39.isValid(words))
    }

    @Test
    fun `неверное количество слов отклоняется`() {
        assertThrows(IllegalArgumentException::class.java) {
            Bip39.entropyFromMnemonic(List(13) { "abandon" })
        }
    }

    @Test
    fun `валидная мнемоника проходит проверку`() {
        assertTrue(Bip39.isValid(vectors[0].mnemonic.split(" ")))
    }

    @Test
    fun `энтропия неподдерживаемой длины отклоняется`() {
        assertThrows(IllegalArgumentException::class.java) {
            Bip39.mnemonicFromEntropy(ByteArray(15))
        }
    }

}
