package its.development.hypervault.crypto.wallet

import java.math.BigInteger

/**
 * Ошибка разбора транзакции EVM.
 *
 * Кейсы использования:
 * - неподдерживаемый тип транзакции из eth-sign-request;
 * - повреждённые байты транзакции из QR.
 */
class EvmTransactionException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Неподписанная транзакция EVM.
 *
 * Кейсы использования:
 * - разбор sign-data из eth-sign-request (EIP-4527) для показа
 *   пользователю перед подписью;
 * - вычисление хеша подписи;
 * - сборка подписанной транзакции для возврата watch-кошельку.
 *
 * Поддерживаются legacy транзакции (с EIP-155 и без) и EIP-1559
 * (type 2). Транзакция не содержит секретов: все поля публичны
 * и попадают в блокчейн после broadcast.
 *
 * @param type                 - тип транзакции
 * @param chainId              - идентификатор сети (EIP-155) или null
 *                               для legacy без защиты от replay
 * @param nonce                - nonce отправителя
 * @param gasLimit             - лимит газа
 * @param gasPrice             - цена газа (только legacy)
 * @param maxPriorityFeePerGas - приоритетная комиссия (только EIP-1559)
 * @param maxFeePerGas         - максимальная комиссия (только EIP-1559)
 * @param to                   - адрес получателя (20 байт) или null
 *                               при создании контракта
 * @param value                - сумма в wei
 * @param data                 - calldata (пустой массив для перевода)
 * @param accessList           - access list EIP-2930 как исходный
 *                               RLP-элемент (переносится без изменений)
 */
class EvmTransaction private constructor(
    val type                : Type,
    val chainId             : BigInteger?,
    val nonce               : BigInteger,
    val gasLimit            : BigInteger,
    val gasPrice            : BigInteger?,
    val maxPriorityFeePerGas: BigInteger?,
    val maxFeePerGas        : BigInteger?,
    val to                  : ByteArray?,
    val value               : BigInteger,
    val data                : ByteArray,
    val accessList          : RlpItem?
) {

    /**
     * Тип транзакции EVM.
     */
    enum class Type { LEGACY, EIP1559 }

    /**
     * Максимальная комиссия транзакции в wei (gasLimit * цена газа).
     */
    val maxFeeWei: BigInteger
        get() = gasLimit.multiply(gasPrice ?: maxFeePerGas ?: BigInteger.ZERO)

    /**
     * Возвращает байты, хеш которых подписывается.
     *
     * Входных параметров нет.
     * @return подписываемые байты (RLP для legacy, 0x02 || RLP для EIP-1559)
     */
    fun signingBytes(): ByteArray = when (type) {
        Type.LEGACY -> {
            val fields = mutableListOf(
                RlpItem.of(nonce),
                RlpItem.of(gasPrice ?: BigInteger.ZERO),
                RlpItem.of(gasLimit),
                RlpItem.Str(to ?: ByteArray(0)),
                RlpItem.of(value),
                RlpItem.Str(data)
            )
            chainId?.let {
                fields.add(RlpItem.of(it))
                fields.add(RlpItem.Str(ByteArray(0)))
                fields.add(RlpItem.Str(ByteArray(0)))
            }
            Rlp.encode(RlpItem.Seq(fields))
        }
        Type.EIP1559 ->
            byteArrayOf(EIP1559_TYPE) + Rlp.encode(RlpItem.Seq(unsigned1559Fields()))
    }

    /**
     * Возвращает Keccak-256 хеш подписываемых байтов.
     *
     * Входных параметров нет.
     * @return хеш подписи, 32 байта
     */
    fun signingHash(): ByteArray = Keccak.hash256(signingBytes())

    /**
     * Возвращает значение v подписи для типа транзакции.
     *
     * Legacy: EIP-155 (chainId * 2 + 35 + recId) либо 27 + recId
     * без chainId. EIP-1559: yParity (0/1).
     *
     * @param recId - recovery id подписи (0 или 1)
     * @return значение v
     */
    fun signatureV(recId: Int): BigInteger = when (type) {
        Type.LEGACY -> when (chainId) {
            null -> BigInteger.valueOf(27L + recId)
            else -> chainId.multiply(BigInteger.TWO).add(BigInteger.valueOf(35L + recId))
        }
        Type.EIP1559 -> BigInteger.valueOf(recId.toLong())
    }

    /**
     * Собирает подписанную транзакцию для broadcast.
     *
     * @param signature - подпись хеша [signingHash]
     * @return байты подписанной транзакции
     */
    fun encodeSigned(signature: EvmSignature): ByteArray = when (type) {
        Type.LEGACY -> {
            val v = signatureV(signature.recId)
            Rlp.encode(
                RlpItem.Seq(
                    listOf(
                        RlpItem.of(nonce),
                        RlpItem.of(gasPrice ?: BigInteger.ZERO),
                        RlpItem.of(gasLimit),
                        RlpItem.Str(to ?: ByteArray(0)),
                        RlpItem.of(value),
                        RlpItem.Str(data),
                        RlpItem.of(v),
                        RlpItem.of(BigInteger(1, signature.r)),
                        RlpItem.of(BigInteger(1, signature.s))
                    )
                )
            )
        }
        Type.EIP1559 -> {
            val fields = unsigned1559Fields() + listOf(
                RlpItem.of(signatureV(signature.recId)),
                RlpItem.of(BigInteger(1, signature.r)),
                RlpItem.of(BigInteger(1, signature.s))
            )
            byteArrayOf(EIP1559_TYPE) + Rlp.encode(RlpItem.Seq(fields))
        }
    }

    private fun unsigned1559Fields(): List<RlpItem> = listOf(
        RlpItem.of(chainId ?: BigInteger.ZERO),
        RlpItem.of(nonce),
        RlpItem.of(maxPriorityFeePerGas ?: BigInteger.ZERO),
        RlpItem.of(maxFeePerGas ?: BigInteger.ZERO),
        RlpItem.of(gasLimit),
        RlpItem.Str(to ?: ByteArray(0)),
        RlpItem.of(value),
        RlpItem.Str(data),
        accessList ?: RlpItem.Seq(emptyList())
    )

    companion object {

        private const val EIP1559_TYPE: Byte = 0x02
        private const val LEGACY_FIELDS = 6
        private const val LEGACY_EIP155_FIELDS = 9
        private const val EIP1559_UNSIGNED_FIELDS = 9

        /**
         * Разбирает неподписанную транзакцию из sign-data.
         *
         * Legacy принимается в двух формах: 6 полей (chainId берётся
         * из [fallbackChainId]) и 9 полей (EIP-155: chainId, 0, 0).
         *
         * @param raw             - байты транзакции из eth-sign-request
         * @param fallbackChainId - chainId из метаданных запроса или null
         * @return разобранная транзакция
         * @throws EvmTransactionException при неподдерживаемом типе
         *         или повреждённых данных
         */
        fun parse(raw: ByteArray, fallbackChainId: BigInteger? = null): EvmTransaction {
            if (raw.isEmpty()) throw EvmTransactionException("Пустые байты транзакции")

            return try {
                when {
                    raw[0] == EIP1559_TYPE -> parse1559(raw.copyOfRange(1, raw.size))
                    (raw[0].toInt() and 0xFF) >= 0xC0 -> parseLegacy(raw, fallbackChainId)
                    else -> throw EvmTransactionException(
                        "Неподдерживаемый тип транзакции 0x%02x".format(raw[0])
                    )
                }
            } catch (exception: RlpException) {
                throw EvmTransactionException("Повреждённые байты транзакции", exception)
            }
        }

        private fun parse1559(payload: ByteArray): EvmTransaction {
            val list = (Rlp.decode(payload) as? RlpItem.Seq)
                ?: throw EvmTransactionException("EIP-1559: ожидается RLP-список")

            if (list.items.size != EIP1559_UNSIGNED_FIELDS) {
                throw EvmTransactionException(
                    "EIP-1559: ожидается неподписанная транзакция из 9 полей, получено ${list.items.size}"
                )
            }

            return EvmTransaction(
                type                 = Type.EIP1559,
                chainId              = list.integer(0),
                nonce                = list.integer(1),
                maxPriorityFeePerGas = list.integer(2),
                maxFeePerGas         = list.integer(3),
                gasLimit             = list.integer(4),
                gasPrice             = null,
                to                   = list.address(5),
                value                = list.integer(6),
                data                 = list.string(7),
                accessList           = list.items[8]
            )
        }

        private fun parseLegacy(raw: ByteArray, fallbackChainId: BigInteger?): EvmTransaction {
            val list = (Rlp.decode(raw) as? RlpItem.Seq)
                ?: throw EvmTransactionException("Legacy: ожидается RLP-список")

            val chainId = when (list.items.size) {
                LEGACY_FIELDS -> fallbackChainId
                LEGACY_EIP155_FIELDS -> {
                    val zeroFields = list.string(7).isEmpty() && list.string(8).isEmpty()
                    if (!zeroFields) {
                        throw EvmTransactionException("Legacy: транзакция уже подписана")
                    }
                    list.integer(6)
                }
                else -> throw EvmTransactionException(
                    "Legacy: ожидается 6 или 9 полей, получено ${list.items.size}"
                )
            }

            return EvmTransaction(
                type                 = Type.LEGACY,
                chainId              = chainId,
                nonce                = list.integer(0),
                gasPrice             = list.integer(1),
                gasLimit             = list.integer(2),
                to                   = list.address(3),
                value                = list.integer(4),
                data                 = list.string(5),
                maxPriorityFeePerGas = null,
                maxFeePerGas         = null,
                accessList           = null
            )
        }

        private fun RlpItem.Seq.string(index: Int): ByteArray =
            (items[index] as? RlpItem.Str)?.bytes
                ?: throw EvmTransactionException("Поле $index: ожидается строка RLP")

        private fun RlpItem.Seq.integer(index: Int): BigInteger = BigInteger(1, string(index))

        private fun RlpItem.Seq.address(index: Int): ByteArray? {
            val bytes = string(index)
            return when (bytes.size) {
                0 -> null
                20 -> bytes
                else -> throw EvmTransactionException("Поле $index: некорректная длина адреса")
            }
        }

    }

}
