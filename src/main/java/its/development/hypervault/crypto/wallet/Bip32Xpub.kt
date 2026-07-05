package its.development.hypervault.crypto.wallet

/**
 * Сериализация расширенного публичного ключа BIP-32 (Base58Check).
 *
 * Кейсы использования:
 * - zpub аккаунта BIP-84 (SLIP-0132) для watch-кошелька BTC;
 * - xpub аккаунта BIP-86 (Taproot использует стандартные
 *   версионные байты BIP-32).
 *
 * Секреты не участвуют: сериализуется только публичная часть узла.
 */
object Bip32Xpub {

    /** Версионные байты xpub (BIP-32 mainnet public). */
    const val VERSION_XPUB = 0x0488B21E

    /** Версионные байты zpub (SLIP-0132, P2WPKH mainnet public). */
    const val VERSION_ZPUB = 0x04B24746

    /**
     * Сериализует публичную часть узла в xpub/zpub.
     *
     * @param node    - узел BIP-32 (обычно аккаунт m/84'/0'/0')
     * @param version - версионные байты ([VERSION_XPUB]/[VERSION_ZPUB])
     * @return строка Base58Check длиной 111 символов
     */
    fun encode(node: Bip32Node, version: Int): String {
        val payload = ByteArray(78)

        intBytes(version).copyInto(payload, 0)
        payload[4] = node.depth.toByte()
        intBytes(node.parentFingerprint).copyInto(payload, 5)
        intBytes(node.childNumber).copyInto(payload, 9)
        node.chainCode.copyInto(payload, 13)
        node.publicKeyCompressed().copyInto(payload, 45)

        return Base58.encodeCheck(payload)
    }

    private fun intBytes(value: Int): ByteArray = byteArrayOf(
        (value ushr 24).toByte(),
        (value ushr 16).toByte(),
        (value ushr 8).toByte(),
        value.toByte()
    )

}
