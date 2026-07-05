package its.development.hypervault.crypto.wallet

/**
 * Адрес Solana из публичного ключа Ed25519.
 *
 * Кейсы использования:
 * - адрес аккаунта для watch-кошелька (Phantom/Solflare).
 *
 * Адрес Solana — это Base58 самого публичного ключа, без хеша
 * и контрольной суммы.
 */
object SolAddress {

    /**
     * Собирает адрес из публичного ключа.
     *
     * @param publicKey - публичный ключ Ed25519, 32 байта
     * @return адрес Base58 (32-44 символа)
     */
    fun fromPublicKey(publicKey: ByteArray): String {
        require(publicKey.size == 32) { "Ожидается публичный ключ Ed25519 (32 байта)" }
        return Base58.encode(publicKey)
    }

}
