package its.development.hypervault.crypto.wallet

import java.math.BigInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.digests.RIPEMD160Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.math.ec.FixedPointCombMultiplier
import org.bouncycastle.util.BigIntegers

/**
 * Узел дерева ключей BIP-32 (secp256k1).
 *
 * Кейсы использования:
 * - вывод мастер-узла из BIP-39 seed;
 * - деривация дочерних ключей по пути BIP-44 (m/44'/60'/0'/0/i);
 * - экспорт публичного ключа и chain code для watch-кошелька
 *   (crypto-hdkey EIP-4527).
 *
 * Ограничение JVM (whitepaper §8.5): арифметика приватного ключа
 * идёт через BigInteger, промежуточные копии которого не зануляемы.
 * Последние живые копии ([privateKey], [chainCode]) стираются
 * методом [wipe].
 *
 * @param privateKey        - приватный ключ, 32 байта; во владении узла
 * @param chainCode         - chain code, 32 байта; во владении узла
 * @param depth             - глубина узла в дереве (0 для мастер-узла)
 * @param childNumber       - номер узла у родителя (старший бит = hardened)
 * @param parentFingerprint - fingerprint родителя (0 для мастер-узла)
 */
class Bip32Node private constructor(
    val privateKey       : ByteArray,
    val chainCode        : ByteArray,
    val depth            : Int,
    val childNumber      : Int,
    val parentFingerprint: Int
) {

    /**
     * Публичный ключ узла в сжатой форме.
     *
     * Входных параметров нет.
     * @return сжатый публичный ключ, 33 байта
     */
    fun publicKeyCompressed(): ByteArray = publicPoint().getEncoded(true)

    /**
     * Публичный ключ узла в несжатой форме (для адреса EVM).
     *
     * Входных параметров нет.
     * @return несжатый публичный ключ, 65 байт (0x04 || X || Y)
     */
    fun publicKeyUncompressed(): ByteArray = publicPoint().getEncoded(false)

    /**
     * Fingerprint узла: первые 4 байта HASH160 сжатого публичного ключа.
     *
     * Входных параметров нет.
     * @return fingerprint как знаковый Int (big-endian)
     */
    fun fingerprint(): Int {
        val hash = hash160(publicKeyCompressed())
        return (hash[0].toInt() and 0xFF shl 24) or
            (hash[1].toInt() and 0xFF shl 16) or
            (hash[2].toInt() and 0xFF shl 8) or
            (hash[3].toInt() and 0xFF)
    }

    /**
     * Выводит дочерний узел.
     *
     * @param index - номер дочернего узла; старший бит = hardened
     *                (используйте [hardened])
     * @return дочерний узел во владении вызывающего
     */
    fun deriveChild(index: Int): Bip32Node {
        val data = ByteArray(37)

        if (index < 0) {
            data[0] = 0
            privateKey.copyInto(data, 1)
        } else {
            publicKeyCompressed().copyInto(data, 0)
        }
        data[33] = (index ushr 24).toByte()
        data[34] = (index ushr 16).toByte()
        data[35] = (index ushr 8).toByte()
        data[36] = index.toByte()

        val hmac = hmacSha512(chainCode, data)
        data.fill(0)

        val factor = BigInteger(1, hmac, 0, 32)
        val parentKey = BigInteger(1, privateKey)
        val childKey = factor.add(parentKey).mod(CURVE_ORDER)

        require(factor < CURVE_ORDER && childKey.signum() != 0) {
            "Недопустимый дочерний ключ BIP-32 — возьмите следующий индекс"
        }

        val node = Bip32Node(
            privateKey        = toBytes32(childKey),
            chainCode         = hmac.copyOfRange(32, 64),
            depth             = depth + 1,
            childNumber       = index,
            parentFingerprint = fingerprint()
        )
        hmac.fill(0)
        return node
    }

    /**
     * Выводит узел по пути деривации.
     *
     * @param path - индексы пути (см. [Bip32Path.parse]); промежуточные
     *               узлы зануляются автоматически
     * @return конечный узел во владении вызывающего
     */
    fun derivePath(path: IntArray): Bip32Node {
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

    private fun publicPoint() =
        FixedPointCombMultiplier().multiply(CURVE.g, BigInteger(1, privateKey)).normalize()

    companion object {

        private val CURVE = CustomNamedCurves.getByName("secp256k1")
        private val CURVE_ORDER: BigInteger = CURVE.n
        private val MASTER_HMAC_KEY = "Bitcoin seed".toByteArray(Charsets.US_ASCII)
        private const val HARDENED_BIT = 1 shl 31

        /**
         * Выводит мастер-узел из BIP-39 seed.
         *
         * @param seed - seed кошелька (обычно 64 байта); остаётся
         *               во владении вызывающего
         * @return мастер-узел во владении вызывающего
         */
        fun fromSeed(seed: ByteArray): Bip32Node {
            val hmac = hmacSha512(MASTER_HMAC_KEY, seed)

            val key = BigInteger(1, hmac, 0, 32)
            require(key.signum() != 0 && key < CURVE_ORDER) { "Недопустимый seed BIP-32" }

            val node = Bip32Node(
                privateKey        = hmac.copyOfRange(0, 32),
                chainCode         = hmac.copyOfRange(32, 64),
                depth             = 0,
                childNumber       = 0,
                parentFingerprint = 0
            )
            hmac.fill(0)
            return node
        }

        /**
         * Возвращает hardened-индекс деривации.
         *
         * @param index - обычный индекс (0..2^31-1)
         * @return индекс со старшим hardened-битом
         */
        fun hardened(index: Int): Int = index or HARDENED_BIT

        private fun hmacSha512(key: ByteArray, data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA512")
            mac.init(SecretKeySpec(key, "HmacSHA512"))
            return mac.doFinal(data)
        }

        private fun hash160(data: ByteArray): ByteArray {
            val sha = SHA256Digest()
            sha.update(data, 0, data.size)
            val shaOut = ByteArray(sha.digestSize)
            sha.doFinal(shaOut, 0)

            val ripemd = RIPEMD160Digest()
            ripemd.update(shaOut, 0, shaOut.size)
            val out = ByteArray(ripemd.digestSize)
            ripemd.doFinal(out, 0)
            return out
        }

        private fun toBytes32(value: BigInteger): ByteArray = BigIntegers.asUnsignedByteArray(32, value)

    }

}

/**
 * Путь деривации BIP-32/BIP-44.
 *
 * Кейсы использования:
 * - парсинг путей вида "m/44'/60'/0'/0/0" (crypto-keypath EIP-4527);
 * - формирование стандартного пути EVM-аккаунта.
 */
object Bip32Path {

    /**
     * Стандартный путь первого EVM-адреса (BIP-44, coin type 60).
     */
    const val EVM_DEFAULT = "m/44'/60'/0'/0/0"

    /**
     * Аккаунт Native SegWit (BIP-84, coin type 0).
     */
    const val BTC_SEGWIT_ACCOUNT = "m/84'/0'/0'"

    /**
     * Аккаунт Taproot (BIP-86, coin type 0).
     */
    const val BTC_TAPROOT_ACCOUNT = "m/86'/0'/0'"

    /**
     * Стандартный путь первого адреса Solana (SLIP-0010,
     * coin type 501, Phantom-совместимый).
     */
    const val SOL_DEFAULT = "m/44'/501'/0'/0'"

    /**
     * Парсит текстовый путь деривации.
     *
     * @param path - путь вида "m/44'/60'/0'/0/0"; апостроф или h —
     *               hardened-компонент
     * @return индексы деривации для [Bip32Node.derivePath]
     * @throws IllegalArgumentException при некорректном пути
     */
    fun parse(path: String): IntArray {
        val parts = path.trim().split("/")
        require(parts.isNotEmpty() && parts[0].lowercase() == "m") { "Путь должен начинаться с m/" }

        return parts.drop(1).map { part ->
            val isHardened = part.endsWith("'") || part.endsWith("h") || part.endsWith("H")
            val number = (if (isHardened) part.dropLast(1) else part).toIntOrNull()
            require(number != null && number >= 0) { "Некорректный компонент пути: $part" }
            if (isHardened) Bip32Node.hardened(number) else number
        }.toIntArray()
    }

    /**
     * Форматирует индексы пути в текстовый вид.
     *
     * @param path - индексы деривации
     * @return путь вида "m/44'/60'/0'/0/0"
     */
    fun format(path: IntArray): String = buildString {
        append("m")
        for (index in path) {
            append('/')
            append(index and Int.MAX_VALUE)
            if (index < 0) append('\'')
        }
    }

}
