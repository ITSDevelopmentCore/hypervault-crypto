package its.development.hypervault.crypto.kdf

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * HKDF-SHA-256 (RFC 5869).
 *
 * Кейсы использования:
 * - смешивание MUK и Secret Key в KEK (whitepaper §2);
 * - вывод независимых ключей под разные назначения через info-этикетки.
 *
 * Тонкая обёртка над стандартным HMAC-SHA-256: никакой новой
 * математики (ADR-001). Верифицирована тестами на официальных
 * векторах RFC 5869 (Test Case 1-3).
 *
 * Работает с ByteArray: зануление входов и выходов — обязанность
 * вызывающего (KeyHierarchy оборачивает результат в SecretBytes).
 */
object Hkdf {

    private const val HASH_LENGTH = 32
    private const val HMAC_ALGORITHM = "HmacSHA256"

    /**
     * Шаг extract: отжимает равномерный псевдослучайный ключ из сырья.
     *
     * @param salt - соль (при пустой используется нулевой блок по RFC)
     * @param ikm  - входной ключевой материал
     * @return псевдослучайный ключ PRK длиной 32 байта
     */
    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val effectiveSalt = if (salt.isEmpty()) ByteArray(HASH_LENGTH) else salt

        return hmac(key = effectiveSalt, data = ikm)
    }

    /**
     * Шаг expand: раскатывает PRK в ключ нужной длины с этикеткой.
     *
     * @param prk          - псевдослучайный ключ из [extract]
     * @param info         - этикетка назначения ключа
     * @param outputLength - требуемая длина ключа в байтах
     * @return выведенный ключевой материал
     */
    fun expand(prk: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        require(outputLength >= 1) { "outputLength >= 1" }
        require(outputLength <= 255 * HASH_LENGTH) { "outputLength <= 255 * 32 (RFC 5869)" }

        val output = ByteArray(outputLength)
        var previousBlock = ByteArray(0)
        var written = 0
        var blockIndex = 1

        while (written < outputLength) {
            previousBlock = hmac(
                key  = prk,
                data = previousBlock + info + byteArrayOf(blockIndex.toByte())
            )
            val toCopy = minOf(HASH_LENGTH, outputLength - written)
            previousBlock.copyInto(output, written, 0, toCopy)
            written += toCopy
            blockIndex++
        }
        return output
    }

    /**
     * Полный вывод ключа: extract + expand.
     *
     * @param ikm          - входной ключевой материал
     * @param salt         - соль
     * @param info         - этикетка назначения ключа
     * @param outputLength - требуемая длина ключа в байтах
     * @return выведенный ключевой материал
     */
    fun derive(ikm: ByteArray, salt: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        val prk = extract(salt = salt, ikm = ikm)
        val output = expand(prk = prk, info = info, outputLength = outputLength)
        prk.fill(0)
        return output
    }

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALGORITHM)
        mac.init(SecretKeySpec(key, HMAC_ALGORITHM))
        return mac.doFinal(data)
    }

}
