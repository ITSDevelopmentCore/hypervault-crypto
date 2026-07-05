package its.development.hypervault.crypto.wallet

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters

/**
 * Узел дерева ключей SLIP-0010 для Ed25519 (Solana).
 *
 * Кейсы использования:
 * - вывод мастер-узла из BIP-39 seed;
 * - деривация ключа Solana по пути m/44'/501'/0'/0'.
 *
 * Ed25519 в SLIP-0010 допускает только hardened-деривацию:
 * публичной деривации не существует, каждый шаг идёт от
 * приватного ключа. Приватный ключ узла — это 32-байтовый seed
 * Ed25519 (RFC 8032), не скаляр.
 *
 * Последние живые копии секретов ([privateKey], [chainCode])
 * стираются методом [wipe].
 *
 * @param privateKey - seed Ed25519, 32 байта; во владении узла
 * @param chainCode  - chain code, 32 байта; во владении узла
 */
class Slip10Node private constructor(
    val privateKey: ByteArray,
    val chainCode : ByteArray
) {

    /**
     * Публичный ключ Ed25519 узла.
     *
     * Входных параметров нет.
     * @return публичный ключ, 32 байта
     */
    fun publicKey(): ByteArray =
        Ed25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded

    /**
     * Выводит дочерний узел (только hardened).
     *
     * @param index - номер дочернего узла со старшим hardened-битом
     *                (используйте [Bip32Node.hardened])
     * @return дочерний узел во владении вызывающего
     * @throws IllegalArgumentException при non-hardened индексе
     */
    fun deriveChild(index: Int): Slip10Node {
        require(index < 0) { "SLIP-0010 Ed25519 допускает только hardened-деривацию" }

        val data = ByteArray(37)
        privateKey.copyInto(data, 1)
        data[33] = (index ushr 24).toByte()
        data[34] = (index ushr 16).toByte()
        data[35] = (index ushr 8).toByte()
        data[36] = index.toByte()

        val hmac = hmacSha512(chainCode, data)
        data.fill(0)

        val node = Slip10Node(
            privateKey = hmac.copyOfRange(0, 32),
            chainCode  = hmac.copyOfRange(32, 64)
        )
        hmac.fill(0)
        return node
    }

    /**
     * Выводит узел по пути деривации.
     *
     * @param path - индексы пути (см. [Bip32Path.parse]), все
     *               hardened; промежуточные узлы зануляются
     *               автоматически
     * @return конечный узел во владении вызывающего
     */
    fun derivePath(path: IntArray): Slip10Node {
        var node = this

        for (index in path) {
            val child = node.deriveChild(index)
            if (node !== this) node.wipe()
            node = child
        }
        return node
    }

    /**
     * Зануляет секреты узла.
     *
     * Входных параметров нет.
     * Возвращаемого значения нет.
     */
    fun wipe() {
        privateKey.fill(0)
        chainCode.fill(0)
    }

    companion object {

        private val MASTER_HMAC_KEY = "ed25519 seed".toByteArray(Charsets.US_ASCII)

        /**
         * Выводит мастер-узел из BIP-39 seed.
         *
         * @param seed - seed кошелька (обычно 64 байта); остаётся
         *               во владении вызывающего
         * @return мастер-узел во владении вызывающего
         */
        fun fromSeed(seed: ByteArray): Slip10Node {
            val hmac = hmacSha512(MASTER_HMAC_KEY, seed)

            val node = Slip10Node(
                privateKey = hmac.copyOfRange(0, 32),
                chainCode  = hmac.copyOfRange(32, 64)
            )
            hmac.fill(0)
            return node
        }

        private fun hmacSha512(key: ByteArray, data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA512")
            mac.init(SecretKeySpec(key, "HmacSHA512"))
            return mac.doFinal(data)
        }

    }

}
