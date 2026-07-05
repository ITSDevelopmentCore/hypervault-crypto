package its.development.hypervault.crypto.wallet

/**
 * Адрес EVM-аккаунта.
 *
 * Кейсы использования:
 * - вывод адреса из публичного ключа BIP-32 узла;
 * - отображение адреса с контрольной суммой EIP-55;
 * - сверка адреса из eth-sign-request с адресом кошелька.
 *
 * Адрес — последние 20 байт Keccak-256 от несжатого публичного
 * ключа без префикса 0x04. Адрес не секретен (публичная величина).
 */
object EvmAddress {

    private const val ADDRESS_LENGTH = 20
    private val HEX = "0123456789abcdef".toCharArray()

    /**
     * Выводит адрес из несжатого публичного ключа.
     *
     * @param publicKeyUncompressed - публичный ключ, 65 байт (0x04 || X || Y)
     * @return адрес, 20 байт
     */
    fun fromPublicKey(publicKeyUncompressed: ByteArray): ByteArray {
        require(publicKeyUncompressed.size == 65 && publicKeyUncompressed[0].toInt() == 4) {
            "Ожидается несжатый публичный ключ длиной 65 байт"
        }

        val hash = Keccak.hash256(publicKeyUncompressed.copyOfRange(1, 65))
        return hash.copyOfRange(hash.size - ADDRESS_LENGTH, hash.size)
    }

    /**
     * Форматирует адрес с контрольной суммой EIP-55.
     *
     * @param address - адрес, 20 байт
     * @return строка вида 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
     */
    fun toChecksumString(address: ByteArray): String {
        require(address.size == ADDRESS_LENGTH) { "Адрес EVM — 20 байт" }

        val lowercaseHex = CharArray(ADDRESS_LENGTH * 2)
        for (index in address.indices) {
            lowercaseHex[index * 2] = HEX[address[index].toInt() shr 4 and 0xF]
            lowercaseHex[index * 2 + 1] = HEX[address[index].toInt() and 0xF]
        }

        val hash = Keccak.hash256(String(lowercaseHex).toByteArray(Charsets.US_ASCII))

        return buildString(2 + ADDRESS_LENGTH * 2) {
            append("0x")
            for (index in lowercaseHex.indices) {
                val char = lowercaseHex[index]
                val hashNibble = hash[index / 2].toInt() shr (if (index % 2 == 0) 4 else 0) and 0xF
                append(if (char in 'a'..'f' && hashNibble >= 8) char.uppercaseChar() else char)
            }
        }
    }

}
