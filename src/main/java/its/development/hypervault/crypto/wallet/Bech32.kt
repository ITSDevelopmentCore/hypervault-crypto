package its.development.hypervault.crypto.wallet

/**
 * Bech32 и Bech32m (BIP-173, BIP-350).
 *
 * Кейсы использования:
 * - адреса SegWit v0 (P2WPKH, bc1q…) — кодировка Bech32;
 * - адреса SegWit v1+ (P2TR, bc1p…) — кодировка Bech32m.
 *
 * Работает только с публичными артефактами (адреса), поэтому
 * зануление промежуточных буферов не требуется.
 */
object Bech32 {

    /**
     * Вариант контрольной суммы.
     *
     * @param checksumConst - константа финального XOR полинома
     */
    enum class Encoding(internal val checksumConst: Int) {
        BECH32(1),
        BECH32M(0x2bc830a3)
    }

    /**
     * Результат декодирования строки Bech32/Bech32m.
     *
     * @param hrp      - человекочитаемый префикс в нижнем регистре
     * @param data     - 5-битные значения без контрольной суммы
     * @param encoding - распознанный вариант контрольной суммы
     */
    class Decoded(
        val hrp     : String,
        val data    : ByteArray,
        val encoding: Encoding
    )

    private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private val GENERATOR = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    private const val MAX_LENGTH = 90
    private const val CHECKSUM_LENGTH = 6

    /**
     * Кодирует 5-битные значения в строку Bech32/Bech32m.
     *
     * @param hrp      - человекочитаемый префикс ("bc")
     * @param data     - 5-битные значения (каждый байт 0..31)
     * @param encoding - вариант контрольной суммы
     * @return строка вида "hrp1data+checksum" в нижнем регистре
     */
    fun encode(hrp: String, data: ByteArray, encoding: Encoding): String {
        require(hrp.isNotEmpty()) { "Пустой hrp" }

        val checksum = createChecksum(hrp, data, encoding)
        return buildString {
            append(hrp)
            append('1')
            for (value in data) append(CHARSET[value.toInt()])
            for (value in checksum) append(CHARSET[value.toInt()])
        }
    }

    /**
     * Декодирует строку Bech32/Bech32m с полной валидацией
     * (регистр, диапазон символов, контрольная сумма).
     *
     * @param encoded - строка Bech32/Bech32m
     * @return декодированные hrp, данные и вариант кодировки
     * @throws IllegalArgumentException при некорректной строке
     */
    fun decode(encoded: String): Decoded {
        require(encoded.length <= MAX_LENGTH) { "Строка Bech32 длиннее $MAX_LENGTH символов" }
        require(encoded.none { it.code < 33 || it.code > 126 }) { "Недопустимый символ Bech32" }
        require(encoded.lowercase() == encoded || encoded.uppercase() == encoded) {
            "Смешанный регистр Bech32"
        }

        val lower = encoded.lowercase()
        val separator = lower.lastIndexOf('1')
        require(separator >= 1) { "Нет разделителя Bech32" }
        require(lower.length - separator - 1 >= CHECKSUM_LENGTH) { "Контрольная сумма Bech32 короче $CHECKSUM_LENGTH символов" }

        val hrp = lower.substring(0, separator)
        val values = ByteArray(lower.length - separator - 1)
        for (index in values.indices) {
            val value = CHARSET.indexOf(lower[separator + 1 + index])
            require(value >= 0) { "Недопустимый символ данных Bech32: ${lower[separator + 1 + index]}" }
            values[index] = value.toByte()
        }

        val encoding = when (polymod(hrpExpand(hrp) + values)) {
            Encoding.BECH32.checksumConst -> Encoding.BECH32
            Encoding.BECH32M.checksumConst -> Encoding.BECH32M
            else -> throw IllegalArgumentException("Контрольная сумма Bech32 не сходится")
        }
        return Decoded(
            hrp      = hrp,
            data     = values.copyOfRange(0, values.size - CHECKSUM_LENGTH),
            encoding = encoding
        )
    }

    /**
     * Собирает адрес SegWit из witness-программы.
     *
     * Версия 0 кодируется Bech32 (BIP-173), версии 1+ — Bech32m
     * (BIP-350).
     *
     * @param hrp            - префикс сети ("bc" для mainnet)
     * @param witnessVersion - версия witness-программы (0..16)
     * @param program        - witness-программа (2..40 байт)
     * @return адрес SegWit в нижнем регистре
     */
    fun segwitAddress(hrp: String, witnessVersion: Int, program: ByteArray): String {
        require(witnessVersion in 0..16) { "Недопустимая версия witness: $witnessVersion" }
        require(program.size in 2..40) { "Недопустимая длина witness-программы: ${program.size}" }
        if (witnessVersion == 0) {
            require(program.size == 20 || program.size == 32) {
                "Witness-программа v0 должна быть 20 или 32 байта"
            }
        }

        val encoding = if (witnessVersion == 0) Encoding.BECH32 else Encoding.BECH32M
        val data = byteArrayOf(witnessVersion.toByte()) + convertBits(program, 8, 5, pad = true)
        return encode(hrp, data, encoding)
    }

    /**
     * Перепаковывает биты между разрядностями групп.
     *
     * @param data - входные значения (каждый байт < 2^[from])
     * @param from - исходная разрядность группы
     * @param to   - целевая разрядность группы
     * @param pad  - дополнять ли хвост нулями (true при кодировании)
     * @return перепакованные значения
     * @throws IllegalArgumentException при недопустимом остатке
     */
    fun convertBits(data: ByteArray, from: Int, to: Int, pad: Boolean): ByteArray {
        var accumulator = 0
        var bits = 0
        val result = ArrayList<Byte>(data.size * from / to + 1)
        val maxValue = (1 shl to) - 1

        for (byte in data) {
            val value = byte.toInt() and 0xFF
            require(value shr from == 0) { "Значение $value шире $from бит" }
            accumulator = (accumulator shl from) or value
            bits += from
            while (bits >= to) {
                bits -= to
                result.add(((accumulator shr bits) and maxValue).toByte())
            }
        }
        if (pad) {
            if (bits > 0) result.add(((accumulator shl (to - bits)) and maxValue).toByte())
        } else {
            require(bits < from && ((accumulator shl (to - bits)) and maxValue) == 0) {
                "Недопустимый остаток битов"
            }
        }
        return result.toByteArray()
    }

    private fun createChecksum(hrp: String, data: ByteArray, encoding: Encoding): ByteArray {
        val values = hrpExpand(hrp) + data + ByteArray(CHECKSUM_LENGTH)
        val polymod = polymod(values) xor encoding.checksumConst
        return ByteArray(CHECKSUM_LENGTH) { index ->
            ((polymod shr (5 * (5 - index))) and 31).toByte()
        }
    }

    private fun hrpExpand(hrp: String): ByteArray {
        val result = ByteArray(hrp.length * 2 + 1)
        for (index in hrp.indices) {
            result[index] = (hrp[index].code shr 5).toByte()
            result[hrp.length + 1 + index] = (hrp[index].code and 31).toByte()
        }
        return result
    }

    private fun polymod(values: ByteArray): Int {
        var checksum = 1
        for (value in values) {
            val top = checksum ushr 25
            checksum = (checksum and 0x1ffffff) shl 5 xor (value.toInt() and 0xFF)
            for (bit in 0..4) {
                if ((top shr bit) and 1 == 1) checksum = checksum xor GENERATOR[bit]
            }
        }
        return checksum
    }

}
