package its.development.hypervault.crypto.keys

/**
 * Человекочитаемый формат Secret Key для Recovery Kit.
 *
 * Кейсы использования:
 * - отображение Secret Key при создании хранилища;
 * - ручной ввод Secret Key при восстановлении на новом устройстве.
 *
 * Кодировка — Base32 (RFC 4648, алфавит A-Z2-7) без padding:
 * 16 байт -> 26 символов, группы по 5 через дефис
 * (XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX). Алфавит без визуально
 * похожих 0/O и 1/I — переписывание с бумаги без ошибок.
 * Декодер терпим к регистру, пробелам и дефисам.
 */
object SecretKeyFormat {

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private const val GROUP_LENGTH = 5
    private const val ENCODED_LENGTH = 26
    private const val BITS_PER_CHAR = 5
    private const val BITS_PER_BYTE = 8

    /**
     * Кодирует Secret Key в формат Recovery Kit.
     *
     * @param secretKey - Secret Key (16 байт)
     * @return строка вида XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX
     */
    fun encode(secretKey: ByteArray): String {
        require(secretKey.size == KeyHierarchy.SECRET_KEY_LENGTH) {
            "Secret Key должен быть ${KeyHierarchy.SECRET_KEY_LENGTH} байт"
        }

        val encoded = StringBuilder(ENCODED_LENGTH)
        var buffer = 0
        var bufferBits = 0

        for (byte in secretKey) {
            buffer = (buffer shl BITS_PER_BYTE) or (byte.toInt() and 0xFF)
            bufferBits += BITS_PER_BYTE
            while (bufferBits >= BITS_PER_CHAR) {
                bufferBits -= BITS_PER_CHAR
                encoded.append(ALPHABET[(buffer shr bufferBits) and 0x1F])
            }
        }
        if (bufferBits > 0) {
            encoded.append(ALPHABET[(buffer shl (BITS_PER_CHAR - bufferBits)) and 0x1F])
        }

        // Группы 5-5-5-5-6: остаток уходит в последнюю группу,
        // чтобы не оставлять односимвольный хвост.
        val raw = encoded.toString()
        return listOf(
            raw.substring(0, GROUP_LENGTH),
            raw.substring(GROUP_LENGTH, GROUP_LENGTH * 2),
            raw.substring(GROUP_LENGTH * 2, GROUP_LENGTH * 3),
            raw.substring(GROUP_LENGTH * 3, GROUP_LENGTH * 4),
            raw.substring(GROUP_LENGTH * 4)
        ).joinToString(separator = "-")
    }

    /**
     * Декодирует строку Recovery Kit в Secret Key.
     *
     * @param formatted - строка из Recovery Kit (регистр, пробелы
     *                    и дефисы игнорируются)
     * @return Secret Key (16 байт) или null, если строка некорректна
     */
    fun decode(formatted: String): ByteArray? {
        val normalized = formatted
            .uppercase()
            .filter { char -> char != '-' && !char.isWhitespace() }

        if (normalized.length != ENCODED_LENGTH) return null

        val output = ByteArray(KeyHierarchy.SECRET_KEY_LENGTH)
        var outputIndex = 0
        var buffer = 0
        var bufferBits = 0

        for (char in normalized) {
            val value = ALPHABET.indexOf(char)
            if (value < 0) return null

            buffer = (buffer shl BITS_PER_CHAR) or value
            bufferBits += BITS_PER_CHAR
            if (bufferBits >= BITS_PER_BYTE && outputIndex < output.size) {
                bufferBits -= BITS_PER_BYTE
                output[outputIndex++] = ((buffer shr bufferBits) and 0xFF).toByte()
            }
        }

        return if (outputIndex == output.size) output else null
    }

}
