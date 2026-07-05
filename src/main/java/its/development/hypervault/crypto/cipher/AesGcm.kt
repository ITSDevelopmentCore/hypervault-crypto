package its.development.hypervault.crypto.cipher

import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.CryptoRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Ошибка аутентификации AEAD.
 *
 * Кейсы использования:
 * - неверный ключ (неверный пароль или Secret Key);
 * - подделанный шифртекст или AAD.
 *
 * Эти случаи криптографически неразличимы — вызывающий не должен
 * пытаться их различать.
 */
class AeadAuthenticationException(message: String) : Exception(message)

/**
 * Результат AEAD-шифрования.
 *
 * @param nonce      - одноразовое число (12 байт, не секретно)
 * @param ciphertext - шифртекст с аутентификационной меткой в конце
 */
class AesGcmBox(
    val nonce     : ByteArray,
    val ciphertext: ByteArray
)

/**
 * AES-256-GCM (NIST SP 800-38D).
 *
 * Кейсы использования:
 * - обёртка DEK ключом KEK (whitepaper §2);
 * - шифрование тела хранилища ключом DEK с заголовком как AAD.
 *
 * Реализация — системный JCA-провайдер: на Android это Conscrypt
 * с аппаратным AES (ADR-001). Nonce всегда генерируется заново
 * из CSPRNG — переиспользование пары (ключ, nonce) недопустимо.
 * Верифицирован known-answer тестом, сверенным с независимой
 * реализацией.
 */
object AesGcm {

    /**
     * Длина ключа в байтах (AES-256).
     */
    const val KEY_LENGTH = 32

    /**
     * Длина nonce в байтах (стандарт GCM).
     */
    const val NONCE_LENGTH = 12

    /**
     * Длина аутентификационной метки в байтах.
     */
    const val TAG_LENGTH = 16

    private const val TAG_LENGTH_BITS = TAG_LENGTH * 8
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val KEY_ALGORITHM = "AES"

    /**
     * Шифрует данные со свежим nonce и пломбой поверх AAD.
     *
     * @param key       - ключ AES-256
     * @param plaintext - открытые данные
     * @param aad       - открытые данные под пломбой (не шифруются)
     * @param random    - источник nonce
     * @return nonce и шифртекст с меткой
     */
    fun seal(
        key      : SecretBytes,
        plaintext: ByteArray,
        aad      : ByteArray,
        random   : CryptoRandom
    ): AesGcmBox {
        val nonce = random.nextBytes(NONCE_LENGTH)
        val cipher = initCipher(mode = Cipher.ENCRYPT_MODE, key = key, nonce = nonce, aad = aad)

        return AesGcmBox(
            nonce      = nonce,
            ciphertext = cipher.doFinal(plaintext)
        )
    }

    /**
     * Расшифровывает данные с проверкой пломбы.
     *
     * @param key - ключ AES-256
     * @param box - nonce и шифртекст с меткой
     * @param aad - открытые данные под пломбой
     * @return открытые данные
     * @throws AeadAuthenticationException при неверном ключе или подделке
     */
    fun open(
        key: SecretBytes,
        box: AesGcmBox,
        aad: ByteArray
    ): ByteArray {
        val cipher = initCipher(mode = Cipher.DECRYPT_MODE, key = key, nonce = box.nonce, aad = aad)

        return try {
            cipher.doFinal(box.ciphertext)
        } catch (exception: AEADBadTagException) {
            throw AeadAuthenticationException("Аутентификация AEAD не пройдена: неверный ключ или данные подделаны")
        }
    }

    /**
     * Шифрует данные с ЯВНЫМ nonce (без CSPRNG).
     *
     * Только для схем со структурно гарантированной уникальностью
     * nonce на ключ (чанк-схема вложений: prefix ‖ счётчик ‖ флаг).
     * Для одиночных сообщений использовать [seal].
     *
     * @param key       - ключ AES-256
     * @param plaintext - открытые данные
     * @param aad       - открытые данные под пломбой
     * @param nonce     - уникальный в пределах ключа nonce (12 байт)
     * @return шифртекст с меткой
     */
    internal fun sealWithNonce(
        key      : SecretBytes,
        plaintext: ByteArray,
        aad      : ByteArray,
        nonce    : ByteArray
    ): ByteArray {
        val cipher = initCipher(mode = Cipher.ENCRYPT_MODE, key = key, nonce = nonce, aad = aad)
        return cipher.doFinal(plaintext)
    }

    /**
     * Расшифровывает данные с ЯВНЫМ nonce.
     *
     * Парная операция к [sealWithNonce].
     *
     * @param key        - ключ AES-256
     * @param ciphertext - шифртекст с меткой
     * @param aad        - открытые данные под пломбой
     * @param nonce      - nonce, использованный при шифровании
     * @return открытые данные
     * @throws AeadAuthenticationException при неверном ключе или подделке
     */
    internal fun openWithNonce(
        key       : SecretBytes,
        ciphertext: ByteArray,
        aad       : ByteArray,
        nonce     : ByteArray
    ): ByteArray {
        val cipher = initCipher(mode = Cipher.DECRYPT_MODE, key = key, nonce = nonce, aad = aad)
        return try {
            cipher.doFinal(ciphertext)
        } catch (exception: AEADBadTagException) {
            throw AeadAuthenticationException("Аутентификация AEAD не пройдена: неверный ключ или данные подделаны")
        }
    }

    private fun initCipher(mode: Int, key: SecretBytes, nonce: ByteArray, aad: ByteArray): Cipher {
        require(key.size == KEY_LENGTH) { "Ключ AES-256 должен быть $KEY_LENGTH байт" }
        require(nonce.size == NONCE_LENGTH) { "Nonce должен быть $NONCE_LENGTH байт" }

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(mode, SecretKeySpec(key.bytes(), KEY_ALGORITHM), GCMParameterSpec(TAG_LENGTH_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher
    }

}
