package its.development.hypervault.crypto.random

import java.security.SecureRandom

/**
 * Источник криптографической случайности (CSPRNG).
 *
 * Кейсы использования:
 * - генерация Secret Key, DEK, солей, nonce;
 * - подмена фиксированными байтами в known-answer тестах.
 *
 * Любая случайность в библиотеке обязана проходить через этот интерфейс.
 */
interface CryptoRandom {

    /**
     * Возвращает криптографически случайные байты.
     *
     * @param length - требуемое количество байтов
     * @return массив случайных байтов указанной длины
     */
    fun nextBytes(length: Int): ByteArray

}

/**
 * Системная реализация CSPRNG.
 *
 * Кейсы использования:
 * - единственный production-источник случайности приложения.
 *
 * Используется дефолтный SecureRandom: на Android это /dev/urandom
 * через BoringSSL — корректный неблокирующий CSPRNG. getInstanceStrong
 * не используется намеренно: он может блокироваться на энтропии.
 */
class SecureCryptoRandom : CryptoRandom {

    private val random = SecureRandom()

    override fun nextBytes(length: Int): ByteArray {
        require(length > 0) { "Длина должна быть положительной" }

        return ByteArray(length).also(random::nextBytes)
    }

}
