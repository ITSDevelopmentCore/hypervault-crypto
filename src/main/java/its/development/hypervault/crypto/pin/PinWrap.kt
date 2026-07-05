package its.development.hypervault.crypto.pin

import its.development.hypervault.crypto.cipher.AesGcm
import its.development.hypervault.crypto.cipher.AesGcmBox
import its.development.hypervault.crypto.kdf.Argon2Engine
import its.development.hypervault.crypto.kdf.Argon2Params
import its.development.hypervault.crypto.kdf.Hkdf
import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.CryptoRandom

/**
 * PIN-обёртка DEK (whitepaper §5a).
 *
 * Кейсы использования:
 * - обёртка DEK ключом, выведенным из PIN и Keystore-секрета
 *   `pinGuard`, при включении PIN-разблокировки;
 * - развёртка DEK при вводе PIN.
 *
 * `wrapKey = HKDF(Argon2id(PIN, pinSalt) ‖ pinGuard)`. Argon2id
 * удорожает перебор PIN, `pinGuard` (хранится в аппаратном Keystore)
 * делает украденный файл-обёртку бесполезным без устройства. PIN —
 * удобный фактор, не корень доверия; корень — мастер-пароль.
 */
object PinWrap {

    private const val WRAP_KEY_LENGTH = 32
    private val WRAP_INFO = "hypervault/pin/v1".toByteArray(Charsets.US_ASCII)

    /**
     * Оборачивает DEK ключом, выведенным из PIN и pinGuard.
     *
     * @param engine   - движок Argon2id
     * @param pin       - PIN пользователя
     * @param pinSalt   - соль Argon2id для PIN
     * @param pinGuard  - секрет из аппаратного Keystore
     * @param params    - параметры Argon2id
     * @param dek       - оборачиваемый DEK
     * @param random    - источник nonce
     * @return обёрнутый DEK
     */
    fun wrap(
        engine  : Argon2Engine,
        pin     : SecretBytes,
        pinSalt : ByteArray,
        pinGuard: ByteArray,
        params  : Argon2Params,
        dek     : SecretBytes,
        random  : CryptoRandom
    ): AesGcmBox {
        return deriveWrapKey(engine, pin, pinSalt, pinGuard, params).use { wrapKey ->
            AesGcm.seal(key = wrapKey, plaintext = dek.bytes(), aad = ByteArray(0), random = random)
        }
    }

    /**
     * Развёртывает DEK. Неверный PIN даёт ошибку аутентификации AEAD.
     *
     * @param engine   - движок Argon2id
     * @param pin       - введённый PIN
     * @param pinSalt   - соль Argon2id для PIN
     * @param pinGuard  - секрет из аппаратного Keystore
     * @param params    - параметры Argon2id
     * @param box       - обёрнутый DEK
     * @return развёрнутый DEK
     * @throws its.development.hypervault.crypto.cipher.AeadAuthenticationException
     *         при неверном PIN
     */
    fun unwrap(
        engine  : Argon2Engine,
        pin     : SecretBytes,
        pinSalt : ByteArray,
        pinGuard: ByteArray,
        params  : Argon2Params,
        box     : AesGcmBox
    ): SecretBytes {
        return deriveWrapKey(engine, pin, pinSalt, pinGuard, params).use { wrapKey ->
            unwrapWithKey(wrapKey = wrapKey, box = box)
        }
    }

    /**
     * Развёртывает DEK уже выведенным ключом. Позволяет вызывающему
     * выполнить дорогой Argon2id один раз и открыть несколько обёрток
     * (normal- и duress-слот) за одинаковое время независимо от того,
     * какая из них подошла.
     *
     * @param wrapKey - ключ из [deriveWrapKey]
     * @param box      - обёрнутый DEK
     * @return развёрнутый DEK
     * @throws its.development.hypervault.crypto.cipher.AeadAuthenticationException
     *         при неверном PIN
     */
    fun unwrapWithKey(wrapKey: SecretBytes, box: AesGcmBox): SecretBytes {
        return SecretBytes(AesGcm.open(key = wrapKey, box = box, aad = ByteArray(0)))
    }

    /**
     * Выводит ключ обёртки: `HKDF(Argon2id(PIN, pinSalt) ‖ pinGuard)`.
     *
     * @param engine   - движок Argon2id
     * @param pin       - введённый PIN
     * @param pinSalt   - соль Argon2id для PIN
     * @param pinGuard  - секрет из аппаратного Keystore
     * @param params    - параметры Argon2id
     * @return ключ обёртки
     */
    fun deriveWrapKey(
        engine  : Argon2Engine,
        pin     : SecretBytes,
        pinSalt : ByteArray,
        pinGuard: ByteArray,
        params  : Argon2Params
    ): SecretBytes {
        return engine.deriveKey(
            password     = pin,
            salt         = pinSalt,
            params       = params,
            outputLength = WRAP_KEY_LENGTH
        ).use { pinKey ->
            val ikm = pinKey.bytes() + pinGuard
            try {
                SecretBytes(
                    Hkdf.derive(
                        ikm          = ikm,
                        salt         = pinSalt,
                        info         = WRAP_INFO,
                        outputLength = WRAP_KEY_LENGTH
                    )
                )
            } finally {
                ikm.fill(0)
            }
        }
    }

}
