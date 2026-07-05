package its.development.hypervault.crypto.attachment

import its.development.hypervault.crypto.cipher.AeadAuthenticationException
import its.development.hypervault.crypto.cipher.AesGcm
import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.CryptoRandom
import java.io.InputStream
import java.io.OutputStream

/**
 * Потоковый AEAD-кодек вложений — формат HVA1.
 *
 * Кейсы использования:
 * - шифрование фото и файлов хранилища в отдельные блобы
 *   (payload HV1 хранит только ключ блоба — crypto-erase);
 * - расшифровка блоба для in-app просмотра.
 *
 * Схема (собственная, без внешних зависимостей — угроза A8):
 * ```
 * [заголовок 15 байт: magic "HVA1" (4) | chunkSize uint32 BE (4) | noncePrefix (7)]
 * [чанк 0: ciphertext(≤chunkSize) + tag(16)] [чанк 1: ...] ...
 * nonce чанка (12) = noncePrefix (7) ‖ счётчик uint32 BE (4) ‖ флаг (1)
 * ```
 * Свойства:
 * - уникальность nonce структурная: случайный prefix на файл,
 *   счётчик на чанк; ключ блоба к тому же одноразовый (CSPRNG);
 * - перестановка чанков невозможна — счётчик в nonce;
 * - трункация невозможна — последний чанк помечен флагом 0x01 в nonce,
 *   обрыв на границе чанка даёт ошибку аутентификации;
 * - заголовок аутентифицирован — он AAD каждого чанка;
 * - подмена чанка из другого блоба невозможна — у каждого блоба
 *   свой ключ.
 *
 * Пустой файл кодируется одним пустым последним чанком.
 */
object AttachmentCodec {

    /**
     * Длина ключа блоба в байтах (AES-256).
     */
    const val KEY_LENGTH = AesGcm.KEY_LENGTH

    /** Magic формата. */
    private val MAGIC = byteArrayOf('H'.code.toByte(), 'V'.code.toByte(), 'A'.code.toByte(), '1'.code.toByte())

    private const val NONCE_PREFIX_LENGTH = 7
    private const val COUNTER_LENGTH = 4
    private const val FLAG_LENGTH = 1
    private const val HEADER_LENGTH = 4 + 4 + NONCE_PREFIX_LENGTH

    private const val FLAG_MIDDLE: Byte = 0x00
    private const val FLAG_LAST: Byte = 0x01

    /** Размер чанка по умолчанию: 1 МиБ открытых данных. */
    private const val DEFAULT_CHUNK_SIZE = 1 shl 20

    /** Предохранитель декодера от заголовка с гигантским чанком. */
    private const val MAX_CHUNK_SIZE = 4 shl 20

    /**
     * Шифрует поток вложения в блоб HVA1.
     *
     * @param key       - одноразовый ключ блоба (32 байта, CSPRNG)
     * @param input     - открытые данные; поток не закрывается
     * @param output    - блоб HVA1; поток не закрывается
     * @param random    - источник noncePrefix
     * @param chunkSize - размер чанка (менять только в тестах)
     * Возвращаемого значения нет.
     */
    fun encrypt(
        key      : SecretBytes,
        input    : InputStream,
        output   : OutputStream,
        random   : CryptoRandom,
        chunkSize: Int = DEFAULT_CHUNK_SIZE
    ) {
        require(chunkSize in 1..MAX_CHUNK_SIZE) { "Недопустимый размер чанка: $chunkSize" }

        val noncePrefix = random.nextBytes(NONCE_PREFIX_LENGTH)
        val header = buildHeader(chunkSize = chunkSize, noncePrefix = noncePrefix)
        output.write(header)

        // Lookahead-буфер: последний ли чанк, известно только после
        // попытки прочитать следующий.
        var current = readUpTo(input, chunkSize)
        var counter = 0

        while (true) {
            val next = if (current.size == chunkSize) readUpTo(input, chunkSize) else EMPTY
            val last = current.size < chunkSize || next.isEmpty()

            val sealed = AesGcm.sealWithNonce(
                key       = key,
                plaintext = current,
                aad       = header,
                nonce     = chunkNonce(prefix = noncePrefix, counter = counter, last = last)
            )
            current.fill(0)
            output.write(sealed)

            if (last) break
            current = next
            counter = incrementCounter(counter)
        }
    }

    /**
     * Расшифровывает блоб HVA1 с полной проверкой целостности.
     *
     * @param key    - ключ блоба
     * @param input  - блоб HVA1; поток не закрывается
     * @param output - открытые данные; поток не закрывается.
     *                 Вызывающий отвечает за судьбу расшифрованного:
     *                 плейнтекст не должен покидать процесс (I3)
     * Возвращаемого значения нет.
     * @throws AeadAuthenticationException при неверном ключе, подделке,
     *         перестановке или трункации блоба
     */
    fun decrypt(
        key   : SecretBytes,
        input : InputStream,
        output: OutputStream
    ) {
        val header = readUpTo(input, HEADER_LENGTH)
        if (header.size != HEADER_LENGTH || !header.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            throw AeadAuthenticationException("Блоб не является вложением HVA1")
        }

        val chunkSize = readUInt32(header, offset = MAGIC.size)
        if (chunkSize !in 1..MAX_CHUNK_SIZE) {
            throw AeadAuthenticationException("Недопустимый размер чанка в заголовке HVA1")
        }
        val noncePrefix = header.copyOfRange(MAGIC.size + 4, HEADER_LENGTH)

        val sealedFullLength = chunkSize + AesGcm.TAG_LENGTH
        var current = readUpTo(input, sealedFullLength)
        var counter = 0

        while (true) {
            if (current.size < AesGcm.TAG_LENGTH) {
                throw AeadAuthenticationException("Блоб HVA1 обрезан")
            }
            val next = if (current.size == sealedFullLength) readUpTo(input, sealedFullLength) else EMPTY
            val last = current.size < sealedFullLength || next.isEmpty()

            // Обрыв на границе чанков даст здесь last=true для чанка,
            // запечатанного флагом 0x00 — метка не сойдётся.
            val plain = AesGcm.openWithNonce(
                key        = key,
                ciphertext = current,
                aad        = header,
                nonce      = chunkNonce(prefix = noncePrefix, counter = counter, last = last)
            )
            output.write(plain)
            plain.fill(0)

            if (last) break
            current = next
            counter = incrementCounter(counter)
        }
    }

    private fun buildHeader(chunkSize: Int, noncePrefix: ByteArray): ByteArray {
        val header = ByteArray(HEADER_LENGTH)
        MAGIC.copyInto(header)
        writeUInt32(header, offset = MAGIC.size, value = chunkSize)
        noncePrefix.copyInto(header, destinationOffset = MAGIC.size + 4)
        return header
    }

    private fun chunkNonce(prefix: ByteArray, counter: Int, last: Boolean): ByteArray {
        val nonce = ByteArray(NONCE_PREFIX_LENGTH + COUNTER_LENGTH + FLAG_LENGTH)
        prefix.copyInto(nonce)
        writeUInt32(nonce, offset = NONCE_PREFIX_LENGTH, value = counter)
        nonce[nonce.size - 1] = if (last) FLAG_LAST else FLAG_MIDDLE
        return nonce
    }

    private fun incrementCounter(counter: Int): Int {
        check(counter != Int.MAX_VALUE) { "Переполнение счётчика чанков HVA1" }
        return counter + 1
    }

    /**
     * Читает из потока ровно [limit] байт либо меньше на EOF.
     */
    private fun readUpTo(input: InputStream, limit: Int): ByteArray {
        val buffer = ByteArray(limit)
        var filled = 0
        while (filled < limit) {
            val read = input.read(buffer, filled, limit - filled)
            if (read < 0) break
            filled += read
        }
        return if (filled == limit) buffer else buffer.copyOf(filled)
    }

    private fun writeUInt32(target: ByteArray, offset: Int, value: Int) {
        target[offset] = (value ushr 24).toByte()
        target[offset + 1] = (value ushr 16).toByte()
        target[offset + 2] = (value ushr 8).toByte()
        target[offset + 3] = value.toByte()
    }

    private fun readUInt32(source: ByteArray, offset: Int): Int {
        return ((source[offset].toInt() and 0xFF) shl 24) or
            ((source[offset + 1].toInt() and 0xFF) shl 16) or
            ((source[offset + 2].toInt() and 0xFF) shl 8) or
            (source[offset + 3].toInt() and 0xFF)
    }

    private val EMPTY = ByteArray(0)

}
