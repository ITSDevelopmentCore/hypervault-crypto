package its.development.hypervault.crypto.keys

import its.development.hypervault.crypto.kdf.Argon2Engine
import its.development.hypervault.crypto.kdf.Argon2Params
import its.development.hypervault.crypto.kdf.Hkdf
import its.development.hypervault.crypto.memory.SecretBytes

/**
 * Иерархия ключей Hypervault (whitepaper §2).
 *
 * Кейсы использования:
 * - вывод MUK из мастер-пароля (Argon2id);
 * - смешивание MUK и Secret Key в KEK (HKDF);
 * - единственная точка, где определена связка пароль -> ключи.
 *
 * Схема:
 *   пароль --Argon2id--> MUK --HKDF(+Secret Key)--> KEK --AES-GCM--> DEK
 */
object KeyHierarchy {

    /**
     * Длина MUK в байтах.
     */
    const val MUK_LENGTH = 32

    /**
     * Длина KEK в байтах.
     */
    const val KEK_LENGTH = 32

    /**
     * Длина DEK в байтах.
     */
    const val DEK_LENGTH = 32

    /**
     * Длина Secret Key в байтах (128 бит, whitepaper §2).
     */
    const val SECRET_KEY_LENGTH = 16

    private val KEK_INFO = "hypervault/kek/v1".toByteArray(Charsets.US_ASCII)

    /**
     * Выводит MUK из мастер-пароля.
     *
     * @param engine   - движок Argon2id
     * @param password - мастер-пароль
     * @param kdfSalt  - соль Argon2id из заголовка HV1
     * @param params   - параметры стоимости KDF из заголовка HV1
     * @return MUK как зануляемый секрет
     */
    fun deriveMuk(
        engine  : Argon2Engine,
        password: SecretBytes,
        kdfSalt : ByteArray,
        params  : Argon2Params
    ): SecretBytes {
        return engine.deriveKey(
            password     = password,
            salt         = kdfSalt,
            params       = params,
            outputLength = MUK_LENGTH
        )
    }

    /**
     * Смешивает MUK и Secret Key в KEK.
     *
     * Оба входа влияют на каждый бит KEK: без точных байтов
     * Secret Key правильный KEK невычислим (инвариант I2).
     *
     * @param muk       - ключ, выведенный из мастер-пароля
     * @param secretKey - Secret Key устройства (128 бит)
     * @param hkdfSalt  - соль HKDF из заголовка HV1
     * @return KEK как зануляемый секрет
     */
    fun deriveKek(
        muk      : SecretBytes,
        secretKey: SecretBytes,
        hkdfSalt : ByteArray
    ): SecretBytes {
        require(secretKey.size == SECRET_KEY_LENGTH) { "Secret Key должен быть $SECRET_KEY_LENGTH байт" }

        val ikm = muk.bytes() + secretKey.bytes()
        try {
            return SecretBytes(
                Hkdf.derive(
                    ikm          = ikm,
                    salt         = hkdfSalt,
                    info         = KEK_INFO,
                    outputLength = KEK_LENGTH
                )
            )
        } finally {
            ikm.fill(0)
        }
    }

}
