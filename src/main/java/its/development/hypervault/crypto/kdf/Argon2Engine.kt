package its.development.hypervault.crypto.kdf

import its.development.hypervault.crypto.memory.SecretBytes

/**
 * Параметры Argon2id.
 *
 * Кейсы использования:
 * - хранение параметров KDF в заголовке файла HV1;
 * - калибровка стоимости KDF под устройство (фаза 3);
 * - known-answer тесты с уменьшенными параметрами.
 *
 * Конструктор проверяет только корректность по спецификации Argon2.
 * Продуктовые минимумы (whitepaper §3: m >= 64 MiB, t >= 3) применяет
 * политика создания хранилища, а не этот класс: KAT-векторы и тесты
 * используют заведомо слабые параметры.
 *
 * @param memoryKib   - память в KiB
 * @param iterations  - число проходов
 * @param parallelism - число параллельных дорожек
 */
data class Argon2Params(
    val memoryKib  : Int,
    val iterations : Int,
    val parallelism: Int
) {

    init {
        require(parallelism >= 1) { "parallelism >= 1" }
        require(iterations >= 1) { "iterations >= 1" }
        require(memoryKib >= 8 * parallelism) { "memoryKib >= 8 * parallelism (RFC 9106)" }
    }

    companion object {

        /**
         * Продуктовый минимум памяти: 64 MiB (whitepaper §3).
         */
        const val PRODUCTION_MIN_MEMORY_KIB = 64 * 1024

        /**
         * Продуктовый минимум проходов (whitepaper §3).
         */
        const val PRODUCTION_MIN_ITERATIONS = 3

        /**
         * Продуктовое число дорожек (whitepaper §3).
         */
        const val PRODUCTION_PARALLELISM = 4

        /**
         * Стартовая точка калибровки под устройство (фаза 3).
         */
        val PRODUCTION_BASELINE = Argon2Params(
            memoryKib   = PRODUCTION_MIN_MEMORY_KIB,
            iterations  = PRODUCTION_MIN_ITERATIONS,
            parallelism = PRODUCTION_PARALLELISM
        )

    }

}

/**
 * Движок Argon2id.
 *
 * Кейсы использования:
 * - вывод MUK из мастер-пароля (whitepaper §2);
 * - изоляция реализации KDF: BouncyCastle на JVM, libsodium
 *   на Android (ADR-001), кросс-валидация на общих векторах.
 */
interface Argon2Engine {

    /**
     * Выводит ключ из пароля по Argon2id (RFC 9106, версия 0x13).
     *
     * @param password     - секрет, из которого выводится ключ
     * @param salt         - соль (не секретна, хранится в заголовке HV1)
     * @param params       - параметры стоимости KDF
     * @param outputLength - длина выводимого ключа в байтах
     * @return выведенный ключ как зануляемый секрет
     */
    fun deriveKey(
        password    : SecretBytes,
        salt        : ByteArray,
        params      : Argon2Params,
        outputLength: Int
    ): SecretBytes

}
