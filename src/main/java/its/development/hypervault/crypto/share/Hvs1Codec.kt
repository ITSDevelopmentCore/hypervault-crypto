package its.development.hypervault.crypto.share

import its.development.hypervault.crypto.cipher.AesGcm
import its.development.hypervault.crypto.cipher.AesGcmBox
import its.development.hypervault.crypto.kdf.Hkdf
import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.CryptoRandom

/**
 * Конверт защищённого шеринга — формат HVS1 (ADR-002, whitepaper §9).
 *
 * Кейсы использования:
 * - запечатывание записи/файла адресату: читает только владелец
 *   приватного ключа X25519 получателя;
 * - подпись отправителя Ed25519 (аутентичность) под шифром
 *   (sign-then-encrypt: перехватчик не видит личности отправителя).
 *
 * Формат (whitepaper §9):
 * ```
 * inner = senderEdPub(32) ‖ signature(64) ‖ itemKind(1) ‖ item(rest)
 * конверт = MAGIC "HVS1"(4) ‖ версия u16 BE(2) ‖ ephemeralXPub(32)
 *           ‖ nonce(12) ‖ ciphertext(AES-256-GCM, AAD = заголовок)
 * key = HKDF-SHA-256(ss, salt = ephemeralXPub ‖ recipientXPub, info)
 * ss  = X25519(eph.priv, recipientXPub) = X25519(recipientXPriv, ephPub)
 * ```
 * Заголовок (magic ‖ версия ‖ ephemeralXPub) — AAD: подмена ломает
 * AEAD (I4). Тег GCM связывает и nonce. Конверт — шифртекст, идёт
 * через недоверенный канал (файл `.hvs`).
 */
object Hvs1Codec {

    /** Длина публичного ключа X25519 отправителя/получателя. */
    const val PUBLIC_KEY_LENGTH = X25519.KEY_LENGTH

    private val MAGIC = byteArrayOf('H'.code.toByte(), 'V'.code.toByte(), 'S'.code.toByte(), '1'.code.toByte())
    private const val VERSION = 1

    private val KEY_INFO = "hypervault/share/v1".toByteArray(Charsets.US_ASCII)
    private val SIG_CONTEXT = "hypervault/share/v1/sig".toByteArray(Charsets.US_ASCII)

    private const val VERSION_LENGTH = 2
    private val HEADER_LENGTH = MAGIC.size + VERSION_LENGTH + PUBLIC_KEY_LENGTH
    private const val KEY_LENGTH = AesGcm.KEY_LENGTH

    /**
     * Ошибка структуры конверта HVS1 (magic/версия/длина).
     *
     * Отличается от AeadAuthenticationException: последняя означает
     * «не вам либо подделано» (криптографически), эта — заведомо
     * не HVS1 или обрезанный конверт.
     */
    class HvsFormatException(message: String) : Exception(message)

    /**
     * Результат вскрытия конверта.
     *
     * @param senderPublicKey - публичный ключ Ed25519 отправителя
     *                          (сверяется вызывающим с контактами)
     * @param itemKind        - тип содержимого (задаётся отправителем)
     * @param item            - открытое содержимое (запись/файл)
     * @param signatureValid  - подпись отправителя прошла проверку
     */
    class Opened(
        val senderPublicKey: ByteArray,
        val itemKind       : Byte,
        val item           : ByteArray,
        val signatureValid : Boolean
    )

    /**
     * Запечатывает содержимое адресату.
     *
     * @param recipientPublicKey     - публичный ключ X25519 получателя
     * @param senderSigningKey       - приватный seed Ed25519 отправителя
     * @param senderSigningPublicKey - публичный ключ Ed25519 отправителя
     * @param itemKind               - тип содержимого
     * @param item                   - открытое содержимое
     * @param random                 - CSPRNG (эфемерная пара, nonce)
     * @return байты конверта HVS1 (шифртекст, не секрет)
     */
    fun seal(
        recipientPublicKey    : ByteArray,
        senderSigningKey      : SecretBytes,
        senderSigningPublicKey: ByteArray,
        itemKind              : Byte,
        item                  : ByteArray,
        random                : CryptoRandom
    ): ByteArray {
        require(recipientPublicKey.size == PUBLIC_KEY_LENGTH) { "recipientPublicKey должен быть $PUBLIC_KEY_LENGTH байт" }
        require(senderSigningPublicKey.size == Ed25519.PUBLIC_KEY_LENGTH) { "senderSigningPublicKey должен быть 32 байта" }

        val ephemeral = X25519.generateKeyPair(random)
        val header = MAGIC + versionBytes() + ephemeral.publicKey
        val key = deriveKey(ephemeral.privateKey, recipientPublicKey, ephemeral.publicKey)
        ephemeral.privateKey.wipe()

        try {
            val signature = Ed25519.sign(senderSigningKey, SIG_CONTEXT + byteArrayOf(itemKind) + item)
            val inner = senderSigningPublicKey + signature + byteArrayOf(itemKind) + item
            val box = AesGcm.seal(key = key, plaintext = inner, aad = header, random = random)
            return header + box.nonce + box.ciphertext
        } finally {
            key.wipe()
        }
    }

    /**
     * Вскрывает конверт приватным ключом получателя.
     *
     * @param recipientPrivateKey - приватный скаляр X25519 получателя
     * @param envelope            - байты конверта HVS1
     * @return содержимое, отправитель и результат проверки подписи
     * @throws HvsFormatException при неверном magic/версии/длине
     * @throws its.development.hypervault.crypto.cipher.AeadAuthenticationException
     *         если конверт не этому получателю либо подделан
     */
    fun open(recipientPrivateKey: SecretBytes, envelope: ByteArray): Opened {
        if (envelope.size < HEADER_LENGTH + AesGcm.NONCE_LENGTH + AesGcm.TAG_LENGTH) {
            throw HvsFormatException("Конверт HVS1 короче минимального")
        }
        if (!MAGIC.contentEquals(envelope.copyOfRange(0, MAGIC.size))) {
            throw HvsFormatException("Не конверт HVS1 (magic)")
        }
        val version = ((envelope[MAGIC.size].toInt() and 0xFF) shl 8) or (envelope[MAGIC.size + 1].toInt() and 0xFF)
        if (version != VERSION) {
            throw HvsFormatException("Неподдерживаемая версия HVS1: $version")
        }

        val ephemeralPublicKey = envelope.copyOfRange(HEADER_LENGTH - PUBLIC_KEY_LENGTH, HEADER_LENGTH)
        val header = envelope.copyOfRange(0, HEADER_LENGTH)
        val nonce = envelope.copyOfRange(HEADER_LENGTH, HEADER_LENGTH + AesGcm.NONCE_LENGTH)
        val ciphertext = envelope.copyOfRange(HEADER_LENGTH + AesGcm.NONCE_LENGTH, envelope.size)

        val recipientPublicKey = X25519.publicKeyOf(recipientPrivateKey)
        val key = deriveKey(recipientPrivateKey, ephemeralPublicKey, ephemeralPublicKey, recipientPublicKey)

        val inner = try {
            AesGcm.open(key = key, box = AesGcmBox(nonce = nonce, ciphertext = ciphertext), aad = header)
        } finally {
            key.wipe()
        }

        val senderPublicKey = inner.copyOfRange(0, Ed25519.PUBLIC_KEY_LENGTH)
        val sigStart = Ed25519.PUBLIC_KEY_LENGTH
        val signature = inner.copyOfRange(sigStart, sigStart + Ed25519.SIGNATURE_LENGTH)
        val kindOffset = sigStart + Ed25519.SIGNATURE_LENGTH
        if (inner.size < kindOffset + 1) throw HvsFormatException("Повреждённое содержимое конверта")
        val itemKind = inner[kindOffset]
        val item = inner.copyOfRange(kindOffset + 1, inner.size)

        val signatureValid = Ed25519.verify(
            publicKey = senderPublicKey,
            message   = SIG_CONTEXT + byteArrayOf(itemKind) + item,
            signature = signature
        )
        return Opened(
            senderPublicKey = senderPublicKey,
            itemKind        = itemKind,
            item            = item,
            signatureValid  = signatureValid
        )
    }

    /**
     * Выводит ключ конверта из ECDH-секрета.
     *
     * salt = ephemeralXPub ‖ recipientXPub — одинаков у обеих сторон.
     */
    private fun deriveKey(
        privateKey        : SecretBytes,
        peerPublicKey     : ByteArray,
        ephemeralPublicKey: ByteArray,
        recipientPublicKey: ByteArray = peerPublicKey
    ): SecretBytes {
        val shared = X25519.agree(privateKey, peerPublicKey)
        return try {
            SecretBytes(
                Hkdf.derive(
                    ikm          = shared.bytes(),
                    salt         = ephemeralPublicKey + recipientPublicKey,
                    info         = KEY_INFO,
                    outputLength = KEY_LENGTH
                )
            )
        } finally {
            shared.wipe()
        }
    }

    private fun versionBytes(): ByteArray =
        byteArrayOf((VERSION ushr 8).toByte(), VERSION.toByte())

}
