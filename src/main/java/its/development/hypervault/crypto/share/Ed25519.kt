package its.development.hypervault.crypto.share

import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.CryptoRandom
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * Ed25519 подпись (RFC 8032) для аутентичности отправителя HVS1
 * (ADR-002, whitepaper §9).
 *
 * Кейсы использования:
 * - долговременная подписывающая пара личности отправителя;
 * - подпись содержимого конверта; проверка на стороне получателя.
 *
 * Реализация — примитив BouncyCastle. Приватный seed — [SecretBytes]
 * (актив S11). Подпись детерминирована (RFC 8032): одинаковое
 * сообщение даёт одинаковую подпись.
 */
object Ed25519 {

    /** Длина приватного seed в байтах. */
    const val SEED_LENGTH = 32

    /** Длина публичного ключа в байтах. */
    const val PUBLIC_KEY_LENGTH = 32

    /** Длина подписи в байтах. */
    const val SIGNATURE_LENGTH = 64

    /**
     * Пара ключей Ed25519.
     *
     * @param privateKey - приватный seed (секрет, актив S11)
     * @param publicKey  - публичный ключ (не секрет)
     */
    class KeyPair(
        val privateKey: SecretBytes,
        val publicKey : ByteArray
    )

    /**
     * Генерирует пару ключей из CSPRNG.
     *
     * @param random - источник случайности
     * @return пара ключей Ed25519
     */
    fun generateKeyPair(random: CryptoRandom): KeyPair {
        val seed = random.nextBytes(SEED_LENGTH)
        return KeyPair(privateKey = SecretBytes(seed), publicKey = publicKeyOf(seed))
    }

    /**
     * Возвращает публичный ключ по приватному seed.
     *
     * @param privateKey - приватный seed
     * @return публичный ключ (32 байта)
     */
    fun publicKeyOf(privateKey: SecretBytes): ByteArray = publicKeyOf(privateKey.bytes())

    /**
     * Подписывает сообщение.
     *
     * @param privateKey - приватный seed
     * @param message    - подписываемое сообщение
     * @return подпись (64 байта)
     */
    fun sign(privateKey: SecretBytes, message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(privateKey.bytes(), 0))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    /**
     * Проверяет подпись сообщения.
     *
     * @param publicKey - публичный ключ предполагаемого отправителя
     * @param message   - сообщение
     * @param signature - проверяемая подпись
     * @return true, если подпись верна; false при неверной подписи,
     *         неверной длине ключа/подписи или ошибке разбора
     */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_LENGTH || signature.size != SIGNATURE_LENGTH) return false

        return try {
            val verifier = Ed25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signature)
        } catch (exception: Exception) {
            false
        }
    }

    private fun publicKeyOf(seed: ByteArray): ByteArray {
        require(seed.size == SEED_LENGTH) { "Приватный seed Ed25519 должен быть $SEED_LENGTH байт" }
        return Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
    }

}
