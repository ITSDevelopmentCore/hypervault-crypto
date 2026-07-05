package its.development.hypervault.crypto.wallet

import java.io.ByteArrayOutputStream
import java.math.BigInteger

/**
 * Элемент RLP-структуры (Recursive Length Prefix, Ethereum Yellow Paper §B).
 *
 * Кейсы использования:
 * - разбор неподписанной транзакции из eth-sign-request;
 * - сборка подписанной транзакции для broadcast.
 */
sealed interface RlpItem {

    /**
     * Байтовая строка RLP.
     *
     * @param bytes - содержимое строки (может быть пустым)
     */
    class Str(val bytes: ByteArray) : RlpItem

    /**
     * Список RLP.
     *
     * @param items - вложенные элементы
     */
    class Seq(val items: List<RlpItem>) : RlpItem

    companion object {

        /**
         * Кодирует целое число минимальным big-endian представлением.
         *
         * @param value - неотрицательное число (0 кодируется пустой строкой)
         * @return строковый RLP-элемент
         */
        fun of(value: BigInteger): Str {
            require(value.signum() >= 0) { "RLP кодирует только неотрицательные числа" }
            if (value.signum() == 0) return Str(ByteArray(0))

            val raw = value.toByteArray()
            return Str(if (raw[0].toInt() == 0) raw.copyOfRange(1, raw.size) else raw)
        }

    }

}

/**
 * Ошибка разбора RLP.
 *
 * Кейсы использования:
 * - повреждённые или обрезанные данные транзакции из QR.
 */
class RlpException(message: String) : Exception(message)

/**
 * Кодек RLP.
 *
 * Кейсы использования:
 * - декодирование неподписанных транзакций EVM;
 * - кодирование подписанных транзакций EVM.
 *
 * Верифицирован тестами на канонических примерах ethereum wiki
 * и полном векторе EIP-155.
 */
object Rlp {

    private const val SINGLE_BYTE_MAX = 0x7F
    private const val SHORT_STRING_BASE = 0x80
    private const val LONG_STRING_BASE = 0xB7
    private const val SHORT_LIST_BASE = 0xC0
    private const val LONG_LIST_BASE = 0xF7
    private const val SHORT_LENGTH_MAX = 55

    /**
     * Кодирует элемент в байты RLP.
     *
     * @param item - строка или список
     * @return байты RLP
     */
    fun encode(item: RlpItem): ByteArray {
        val out = ByteArrayOutputStream()
        encodeTo(item, out)
        return out.toByteArray()
    }

    /**
     * Декодирует байты RLP в один элемент.
     *
     * @param bytes - байты RLP (потребляются целиком)
     * @return корневой элемент
     * @throws RlpException при повреждённых данных или хвосте после элемента
     */
    fun decode(bytes: ByteArray): RlpItem {
        val (item, consumed) = decodeAt(bytes, 0)
        if (consumed != bytes.size) throw RlpException("Лишние байты после RLP-элемента")
        return item
    }

    private fun encodeTo(item: RlpItem, out: ByteArrayOutputStream) {
        when (item) {
            is RlpItem.Str -> {
                val bytes = item.bytes
                if (bytes.size == 1 && (bytes[0].toInt() and 0xFF) <= SINGLE_BYTE_MAX) {
                    out.write(bytes[0].toInt())
                } else {
                    writeLength(out, bytes.size, SHORT_STRING_BASE, LONG_STRING_BASE)
                    out.write(bytes, 0, bytes.size)
                }
            }
            is RlpItem.Seq -> {
                val body = ByteArrayOutputStream()
                for (child in item.items) encodeTo(child, body)
                writeLength(out, body.size(), SHORT_LIST_BASE, LONG_LIST_BASE)
                body.writeTo(out)
            }
        }
    }

    private fun writeLength(out: ByteArrayOutputStream, length: Int, shortBase: Int, longBase: Int) {
        if (length <= SHORT_LENGTH_MAX) {
            out.write(shortBase + length)
        } else {
            val lengthBytes = RlpItem.of(BigInteger.valueOf(length.toLong())).bytes
            out.write(longBase + lengthBytes.size)
            out.write(lengthBytes, 0, lengthBytes.size)
        }
    }

    private fun decodeAt(bytes: ByteArray, offset: Int): Pair<RlpItem, Int> {
        if (offset >= bytes.size) throw RlpException("Неожиданный конец RLP")
        val prefix = bytes[offset].toInt() and 0xFF

        return when {
            prefix <= SINGLE_BYTE_MAX ->
                RlpItem.Str(byteArrayOf(bytes[offset])) to offset + 1

            prefix <= LONG_STRING_BASE -> {
                val length = prefix - SHORT_STRING_BASE
                val end = checkedEnd(bytes, offset + 1, length)
                RlpItem.Str(bytes.copyOfRange(offset + 1, end)) to end
            }

            prefix < SHORT_LIST_BASE -> {
                val (length, dataStart) = readLongLength(bytes, offset, LONG_STRING_BASE)
                val end = checkedEnd(bytes, dataStart, length)
                RlpItem.Str(bytes.copyOfRange(dataStart, end)) to end
            }

            prefix <= LONG_LIST_BASE ->
                decodeList(bytes, offset + 1, prefix - SHORT_LIST_BASE)

            else -> {
                val (length, dataStart) = readLongLength(bytes, offset, LONG_LIST_BASE)
                decodeList(bytes, dataStart, length)
            }
        }
    }

    private fun decodeList(bytes: ByteArray, start: Int, length: Int): Pair<RlpItem, Int> {
        val end = checkedEnd(bytes, start, length)
        val items = ArrayList<RlpItem>()
        var position = start

        while (position < end) {
            val (item, next) = decodeAt(bytes, position)
            if (next > end) throw RlpException("Элемент списка выходит за его границы")
            items.add(item)
            position = next
        }
        return RlpItem.Seq(items) to end
    }

    private fun readLongLength(bytes: ByteArray, offset: Int, base: Int): Pair<Int, Int> {
        val lengthOfLength = (bytes[offset].toInt() and 0xFF) - base
        val lengthEnd = checkedEnd(bytes, offset + 1, lengthOfLength)

        var length = 0L
        for (index in offset + 1 until lengthEnd) {
            length = length shl 8 or (bytes[index].toLong() and 0xFF)
            if (length > Int.MAX_VALUE) throw RlpException("Длина RLP слишком велика")
        }
        return length.toInt() to lengthEnd
    }

    private fun checkedEnd(bytes: ByteArray, start: Int, length: Int): Int {
        if (length < 0 || start + length > bytes.size) throw RlpException("RLP обрезан")
        return start + length
    }

}
