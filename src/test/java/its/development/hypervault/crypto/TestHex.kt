package its.development.hypervault.crypto

import its.development.hypervault.crypto.random.CryptoRandom

/**
 * Переводит hex-строку в байты для тестовых векторов.
 *
 * @param hex - строка шестнадцатеричных цифр чётной длины
 * @return массив байтов
 */
fun hexToBytes(hex: String): ByteArray {
    require(hex.length % 2 == 0) { "Чётная длина hex" }

    return ByteArray(hex.length / 2) { index ->
        hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
}

/**
 * Переводит байты в hex-строку для сравнения с векторами.
 *
 * @param bytes - массив байтов
 * @return строка шестнадцатеричных цифр в нижнем регистре
 */
fun bytesToHex(bytes: ByteArray): String {
    return bytes.joinToString(separator = "") { byte ->
        "%02x".format(byte)
    }
}

/**
 * Детерминированный источник "случайности" для known-answer тестов.
 *
 * Кейсы использования:
 * - подстановка фиксированного nonce в KAT AES-GCM;
 * - воспроизводимые заголовки HV1 в тестах кодека.
 *
 * @param chunks - байтовые блоки, выдаваемые по очереди
 */
class FixedCryptoRandom(
    private vararg val chunks: ByteArray
) : CryptoRandom {

    private var next = 0

    override fun nextBytes(length: Int): ByteArray {
        check(next < chunks.size) { "FixedCryptoRandom исчерпан" }

        val chunk = chunks[next++]
        check(chunk.size == length) { "Ожидался запрос ${chunk.size} байт, запрошено $length" }
        return chunk.copyOf()
    }

}
