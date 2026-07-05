package its.development.hypervault.crypto.share

import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.CryptoRandom
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters

/**
 * X25519 ECDH (RFC 7748) для шеринга HVS1 (ADR-002, whitepaper §9).
 *
 * Кейсы использования:
 * - долговременная пара ключей личности (шифрование к пользователю);
 * - эфемерная пара отправителя на каждый конверт;
 * - согласование общего секрета отправитель↔получатель.
 *
 * Реализация — примитив BouncyCastle (ADR-001/ADR-002), никакой
 * собственной математики. Приватный ключ — [SecretBytes] (актив S11):
 * BC хранит транзитную копию скаляра внутри своих параметров
 * (ограничение памяти §8.5, как и для остальных секретов).
 */
object X25519 {

    /** Длина приватного скаляра и публичной точки в байтах. */
    const val KEY_LENGTH = 32

    /**
     * Пара ключей X25519.
     *
     * @param privateKey - приватный скаляр (секрет, актив S11)
     * @param publicKey  - публичная точка (не секрет)
     */
    class KeyPair(
        val privateKey: SecretBytes,
        val publicKey : ByteArray
    )

    /**
     * Генерирует пару ключей из CSPRNG.
     *
     * @param random - источник случайности
     * @return пара ключей X25519
     */
    fun generateKeyPair(random: CryptoRandom): KeyPair {
        val scalar = random.nextBytes(KEY_LENGTH)
        return KeyPair(privateKey = SecretBytes(scalar), publicKey = publicKeyOf(scalar))
    }

    /**
     * Возвращает публичную точку по приватному скаляру.
     *
     * @param privateKey - приватный скаляр
     * @return публичная точка (32 байта)
     */
    fun publicKeyOf(privateKey: SecretBytes): ByteArray = publicKeyOf(privateKey.bytes())

    /**
     * Согласует общий секрет с публичной точкой второй стороны.
     *
     * @param privateKey    - свой приватный скаляр
     * @param peerPublicKey - публичная точка второй стороны (32 байта)
     * @return общий секрет 32 байта (владение переходит вызывающему)
     */
    fun agree(privateKey: SecretBytes, peerPublicKey: ByteArray): SecretBytes {
        require(peerPublicKey.size == KEY_LENGTH) { "Публичная точка X25519 должна быть $KEY_LENGTH байт" }

        val agreement = X25519Agreement()
        agreement.init(X25519PrivateKeyParameters(privateKey.bytes(), 0))
        val out = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(X25519PublicKeyParameters(peerPublicKey, 0), out, 0)
        return SecretBytes(out)
    }

    private fun publicKeyOf(scalar: ByteArray): ByteArray {
        require(scalar.size == KEY_LENGTH) { "Приватный скаляр X25519 должен быть $KEY_LENGTH байт" }
        return X25519PrivateKeyParameters(scalar, 0).generatePublicKey().encoded
    }

}
