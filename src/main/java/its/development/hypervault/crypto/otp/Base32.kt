package its.development.hypervault.crypto.otp

/**
 * Кодек Base32 (RFC 4648, алфавит A-Z2-7).
 *
 * Кейсы использования:
 * - декодирование TOTP-секрета из otpauth-ссылки или ручного ввода.
 *
 * В отличие от [its.development.hypervault.crypto.keys.SecretKeyFormat]
 * (собственный формат Recovery Kit фиксированной длины), это стандартный
 * Base32: переменная длина, необязательный padding '=', терпимость
 * к регистру и пробелам.
 */
object Base32 {

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private const val BITS_PER_CHAR = 5
    private const val BITS_PER_BYTE = 8

    /**
     * Декодирует строку Base32 в байты.
     *
     * @param encoded - строка Base32 (регистр, пробелы и padding
     *                  игнорируются)
     * @return байты или null, если строка содержит недопустимые символы
     */
    fun decode(encoded: String): ByteArray? {
        val normalized = encoded
            .uppercase()
            .filter { char -> char != '=' && !char.isWhitespace() }

        if (normalized.isEmpty()) return null

        val output = ArrayList<Byte>(normalized.length * BITS_PER_CHAR / BITS_PER_BYTE)
        var buffer = 0
        var bufferBits = 0

        for (char in normalized) {
            val value = ALPHABET.indexOf(char)
            if (value < 0) return null

            buffer = (buffer shl BITS_PER_CHAR) or value
            bufferBits += BITS_PER_CHAR
            if (bufferBits >= BITS_PER_BYTE) {
                bufferBits -= BITS_PER_BYTE
                output.add(((buffer shr bufferBits) and 0xFF).toByte())
            }
        }

        return output.toByteArray()
    }

}
