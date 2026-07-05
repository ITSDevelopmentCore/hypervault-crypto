package its.development.hypervault.crypto.wallet

import org.bouncycastle.crypto.digests.SHA256Digest

/**
 * Base58 и Base58Check (Bitcoin-алфавит).
 *
 * Кейсы использования:
 * - адрес Solana из публичного ключа Ed25519;
 * - сериализация расширенных публичных ключей BIP-32
 *   (xpub/zpub, Base58Check) для watch-кошелька.
 *
 * Работает только с публичными артефактами (адреса, xpub),
 * поэтому зануление промежуточных буферов не требуется.
 */
object Base58 {

    private const val ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    private const val ENCODED_ZERO = '1'
    private const val CHECKSUM_LENGTH = 4

    /**
     * Кодирует байты в Base58.
     *
     * @param data - входные байты; ведущие нули сохраняются
     *               символами '1'
     * @return строка Base58
     */
    fun encode(data: ByteArray): String {
        if (data.isEmpty()) return ""

        var zeros = 0
        while (zeros < data.size && data[zeros].toInt() == 0) zeros++

        // Перевод основания 256 -> 58 делением в столбик на копии.
        val digits = data.copyOf()
        val encoded = CharArray(data.size * 2)
        var outputStart = encoded.size
        var inputStart = zeros

        while (inputStart < digits.size) {
            encoded[--outputStart] = ALPHABET[divmod(digits, inputStart, 256, 58)]
            if (digits[inputStart].toInt() == 0) inputStart++
        }
        while (outputStart < encoded.size && encoded[outputStart] == ENCODED_ZERO) outputStart++
        repeat(zeros) { encoded[--outputStart] = ENCODED_ZERO }

        return String(encoded, outputStart, encoded.size - outputStart)
    }

    /**
     * Декодирует строку Base58 в байты.
     *
     * @param encoded - строка Base58
     * @return исходные байты
     * @throws IllegalArgumentException при недопустимом символе
     */
    fun decode(encoded: String): ByteArray {
        if (encoded.isEmpty()) return ByteArray(0)

        val digits = ByteArray(encoded.length)
        for (index in encoded.indices) {
            val digit = ALPHABET.indexOf(encoded[index])
            require(digit >= 0) { "Недопустимый символ Base58: ${encoded[index]}" }
            digits[index] = digit.toByte()
        }

        var zeros = 0
        while (zeros < digits.size && digits[zeros].toInt() == 0) zeros++

        val decoded = ByteArray(encoded.length)
        var outputStart = decoded.size
        var inputStart = zeros

        while (inputStart < digits.size) {
            decoded[--outputStart] = divmod(digits, inputStart, 58, 256).toByte()
            if (digits[inputStart].toInt() == 0) inputStart++
        }
        while (outputStart < decoded.size && decoded[outputStart].toInt() == 0) outputStart++

        return decoded.copyOfRange(outputStart - zeros, decoded.size)
    }

    /**
     * Кодирует байты в Base58Check (payload || SHA256d[0..3]).
     *
     * @param payload - полезная нагрузка
     * @return строка Base58Check
     */
    fun encodeCheck(payload: ByteArray): String = encode(payload + checksum(payload))

    /**
     * Декодирует строку Base58Check и сверяет контрольную сумму.
     *
     * @param encoded - строка Base58Check
     * @return полезная нагрузка без контрольной суммы
     * @throws IllegalArgumentException при неверной контрольной сумме
     */
    fun decodeCheck(encoded: String): ByteArray {
        val decoded = decode(encoded)
        require(decoded.size >= CHECKSUM_LENGTH) { "Строка Base58Check слишком короткая" }

        val payload = decoded.copyOfRange(0, decoded.size - CHECKSUM_LENGTH)
        val checksum = decoded.copyOfRange(decoded.size - CHECKSUM_LENGTH, decoded.size)
        require(checksum.contentEquals(checksum(payload))) { "Контрольная сумма Base58Check не сходится" }
        return payload
    }

    private fun checksum(payload: ByteArray): ByteArray =
        sha256(sha256(payload)).copyOfRange(0, CHECKSUM_LENGTH)

    private fun sha256(data: ByteArray): ByteArray {
        val digest = SHA256Digest()
        digest.update(data, 0, data.size)
        val out = ByteArray(digest.digestSize)
        digest.doFinal(out, 0)
        return out
    }

    /**
     * Делит число (массив цифр по основанию [base]) на [divisor]
     * начиная с [firstDigit], частное пишет на место, возвращает
     * остаток.
     */
    private fun divmod(number: ByteArray, firstDigit: Int, base: Int, divisor: Int): Int {
        var remainder = 0
        for (index in firstDigit until number.size) {
            val digit = number[index].toInt() and 0xFF
            val temp = remainder * base + digit
            number[index] = (temp / divisor).toByte()
            remainder = temp % divisor
        }
        return remainder
    }

}
