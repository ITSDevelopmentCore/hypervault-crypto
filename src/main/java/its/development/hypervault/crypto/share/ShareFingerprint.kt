package its.development.hypervault.crypto.share

import its.development.hypervault.crypto.wallet.Bip39Words
import java.security.MessageDigest

/**
 * Отпечаток пары личностей (safety-number) словами (ADR-002, whitepaper §9).
 *
 * Кейсы использования:
 * - ручная сверка ключей по доверенному каналу (защита от MITM
 *   при out-of-band обмене): оба зачитывают одинаковые слова.
 *
 * Слова берутся из словаря BIP-39 (2048 слов) — легче зачитывать
 * вслух, чем цифры. Отпечаток СИММЕТРИЧЕН: одинаков у обеих сторон
 * независимо от того, кто отправитель. Личность стороны — пара её
 * публичных ключей `xPub ‖ edPub`.
 *
 * Вывод: `h = SHA-256(min(A,B) ‖ max(A,B))` по байтовому сравнению
 * личностей; из `h` берутся [WORD_COUNT] индексов по 11 бит
 * (2048 = 2^11) MSB-first → слова словаря.
 */
object ShareFingerprint {

    /** Количество слов отпечатка (6 × 11 бит = 66 бит). */
    const val WORD_COUNT = 6

    private const val BITS_PER_WORD = 11

    /**
     * Возвращает слова отпечатка для пары личностей.
     *
     * @param identityA - личность одной стороны (`xPub ‖ edPub`)
     * @param identityB - личность другой стороны (`xPub ‖ edPub`)
     * @return [WORD_COUNT] слов словаря BIP-39
     */
    fun words(identityA: ByteArray, identityB: ByteArray): List<String> {
        require(identityA.isNotEmpty() && identityB.isNotEmpty()) { "Пустая личность" }

        val ordered = if (compareUnsigned(identityA, identityB) <= 0) {
            identityA + identityB
        } else {
            identityB + identityA
        }
        val hash = MessageDigest.getInstance("SHA-256").digest(ordered)

        return (0 until WORD_COUNT).map { wordIndex ->
            Bip39Words.LIST[readBits(hash, wordIndex * BITS_PER_WORD, BITS_PER_WORD)]
        }
    }

    /** Читает [count] бит из [data] начиная с бита [offset], MSB-first. */
    private fun readBits(data: ByteArray, offset: Int, count: Int): Int {
        var value = 0
        for (i in 0 until count) {
            val bit = offset + i
            val byte = data[bit ushr 3].toInt() and 0xFF
            val bitInByte = 7 - (bit and 7)
            value = (value shl 1) or ((byte ushr bitInByte) and 1)
        }
        return value
    }

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        val common = minOf(a.size, b.size)
        for (i in 0 until common) {
            val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (diff != 0) return diff
        }
        return a.size - b.size
    }

}
