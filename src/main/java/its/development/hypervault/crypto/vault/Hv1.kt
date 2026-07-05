package its.development.hypervault.crypto.vault

import its.development.hypervault.crypto.cipher.AesGcm
import its.development.hypervault.crypto.cipher.AesGcmBox
import its.development.hypervault.crypto.kdf.Argon2Engine
import its.development.hypervault.crypto.kdf.Argon2Params
import its.development.hypervault.crypto.keys.KeyHierarchy
import its.development.hypervault.crypto.memory.SecretBytes
import its.development.hypervault.crypto.random.CryptoRandom
import java.nio.ByteBuffer

/**
 * Ошибка формата файла HV1.
 *
 * Кейсы использования:
 * - файл не является хранилищем HV1 (магия, версия, длина);
 * - неподдерживаемые идентификаторы KDF или шифра.
 */
class Hv1FormatException(message: String) : Exception(message)

/**
 * Заголовок файла HV1 (whitepaper §4).
 *
 * Хранится открытым текстом, но целиком находится под пломбой:
 * статичная часть — как AAD обёртки DEK, весь заголовок — как AAD
 * тела. Любая модификация обнаруживается (инвариант I4).
 *
 * @param argon2       - параметры стоимости Argon2id
 * @param kdfSalt      - соль Argon2id (32 байта)
 * @param hkdfSalt     - соль HKDF (32 байта)
 * @param writeCounter - счётчик перезаписей тела (контроль лимита nonce)
 * @param wrappedDek   - DEK, зашифрованный ключом KEK
 */
class Hv1Header(
    val argon2      : Argon2Params,
    val kdfSalt     : ByteArray,
    val hkdfSalt    : ByteArray,
    val writeCounter: Long,
    val wrappedDek  : AesGcmBox
)

/**
 * Результат открытия хранилища HV1.
 *
 * Кейсы использования:
 * - доступ к расшифрованному payload после разблокировки;
 * - повторное сохранение через [Hv1Codec.seal] без пересчёта Argon2id;
 * - гарантированное стирание секретов при блокировке (use-блок).
 *
 * @param header  - заголовок открытого файла
 * @param dek     - расшифрованный DEK
 * @param payload - расшифрованное содержимое хранилища
 */
class Hv1OpenedVault(
    val header : Hv1Header,
    val dek    : SecretBytes,
    val payload: ByteArray
) : AutoCloseable {

    /**
     * Стирает DEK и расшифрованный payload (инвариант I5).
     */
    override fun close() {
        dek.wipe()
        payload.fill(0)
    }

}

/**
 * Результат перезаписи тела хранилища.
 *
 * @param file   - байты файла HV1 с новым телом
 * @param header - заголовок с увеличенным счётчиком записей
 */
class Hv1SealResult(
    val file  : ByteArray,
    val header: Hv1Header
)

/**
 * Кодек файла хранилища HV1 (whitepaper §4-5).
 *
 * Кейсы использования:
 * - создание нового хранилища;
 * - открытие хранилища по паролю и Secret Key;
 * - перезапись тела без пересчёта KDF;
 * - смена мастер-пароля без перешифровки тела (re-wrap DEK).
 *
 * Кодек работает с байтами в памяти. Атомарная запись на диск,
 * калибровка параметров и политика их минимумов — ответственность
 * вызывающих слоёв (фазы 2-3).
 */
object Hv1Codec {

    private val MAGIC = byteArrayOf(0x48, 0x56, 0x4C, 0x54) // "HVLT"
    private const val VERSION = 1
    private const val KDF_ARGON2ID = 1
    private const val CIPHER_AES256_GCM = 1

    private const val SALT_LENGTH = 32
    private const val WRAPPED_DEK_LENGTH = KeyHierarchy.DEK_LENGTH + AesGcm.TAG_LENGTH

    /**
     * Длина статичной части заголовка: магия, версия, идентификаторы
     * и параметры KDF, соли, идентификатор шифра. AAD обёртки DEK.
     */
    private const val STATIC_HEADER_LENGTH = 4 + 2 + 1 + 4 + 4 + 4 + SALT_LENGTH + SALT_LENGTH + 1

    /**
     * Полная длина заголовка: статичная часть, счётчик записей,
     * nonce и шифртекст обёртки DEK. AAD тела.
     */
    private const val HEADER_LENGTH =
        STATIC_HEADER_LENGTH + 8 + AesGcm.NONCE_LENGTH + WRAPPED_DEK_LENGTH

    private const val MIN_FILE_LENGTH = HEADER_LENGTH + AesGcm.NONCE_LENGTH + AesGcm.TAG_LENGTH

    /**
     * Создаёт новое хранилище.
     *
     * Генерирует соли и DEK из CSPRNG, выводит KEK из пароля
     * и Secret Key, заворачивает DEK и шифрует payload.
     *
     * @param engine    - движок Argon2id
     * @param random    - источник случайности
     * @param password  - мастер-пароль
     * @param secretKey - Secret Key (128 бит)
     * @param params    - откалиброванные параметры Argon2id
     * @param payload   - сериализованное содержимое хранилища
     * @return байты файла HV1
     */
    fun create(
        engine   : Argon2Engine,
        random   : CryptoRandom,
        password : SecretBytes,
        secretKey: SecretBytes,
        params   : Argon2Params,
        payload  : ByteArray
    ): ByteArray {
        val kdfSalt = random.nextBytes(SALT_LENGTH)
        val hkdfSalt = random.nextBytes(SALT_LENGTH)

        return SecretBytes(random.nextBytes(KeyHierarchy.DEK_LENGTH)).use { dek ->
            deriveKek(engine, password, secretKey, kdfSalt, hkdfSalt, params).use { kek ->
                val staticHeader = encodeStaticHeader(
                    params   = params,
                    kdfSalt  = kdfSalt,
                    hkdfSalt = hkdfSalt
                )
                val wrappedDek = AesGcm.seal(
                    key       = kek,
                    plaintext = dek.bytes(),
                    aad       = staticHeader,
                    random    = random
                )
                val header = Hv1Header(
                    argon2       = params,
                    kdfSalt      = kdfSalt,
                    hkdfSalt     = hkdfSalt,
                    writeCounter = 0L,
                    wrappedDek   = wrappedDek
                )
                encodeFile(header = header, dek = dek, payload = payload, random = random)
            }
        }
    }

    /**
     * Открывает хранилище по паролю и Secret Key.
     *
     * @param engine    - движок Argon2id
     * @param file      - байты файла HV1
     * @param password  - мастер-пароль
     * @param secretKey - Secret Key (128 бит)
     * @return открытое хранилище с DEK и payload
     * @throws Hv1FormatException при повреждении структуры файла
     * @throws AeadAuthenticationException при неверном пароле,
     *         неверном Secret Key или подделке файла (неразличимы)
     */
    fun open(
        engine   : Argon2Engine,
        file     : ByteArray,
        password : SecretBytes,
        secretKey: SecretBytes
    ): Hv1OpenedVault {
        val header = decodeHeader(file)

        val dek = deriveKek(
            engine    = engine,
            password  = password,
            secretKey = secretKey,
            kdfSalt   = header.kdfSalt,
            hkdfSalt  = header.hkdfSalt,
            params    = header.argon2
        ).use { kek ->
            SecretBytes(
                AesGcm.open(
                    key = kek,
                    box = header.wrappedDek,
                    aad = encodeStaticHeader(header.argon2, header.kdfSalt, header.hkdfSalt)
                )
            )
        }

        val bodyBox = AesGcmBox(
            nonce      = file.copyOfRange(HEADER_LENGTH, HEADER_LENGTH + AesGcm.NONCE_LENGTH),
            ciphertext = file.copyOfRange(HEADER_LENGTH + AesGcm.NONCE_LENGTH, file.size)
        )
        val payload = try {
            AesGcm.open(
                key = dek,
                box = bodyBox,
                aad = file.copyOfRange(0, HEADER_LENGTH)
            )
        } catch (exception: Exception) {
            dek.wipe()
            throw exception
        }

        return Hv1OpenedVault(header = header, dek = dek, payload = payload)
    }

    /**
     * Открывает хранилище готовым DEK без вывода ключей из пароля.
     *
     * Используется биометрической разблокировкой: DEK приходит
     * из Keystore-обёртки (whitepaper §5), Argon2id не выполняется.
     *
     * @param file - байты файла HV1
     * @param dek  - расшифрованный DEK; переходит во владение
     *               результата, при ошибке зануляется
     * @return открытое хранилище
     * @throws Hv1FormatException при повреждении структуры файла
     * @throws AeadAuthenticationException при неверном или устаревшем DEK
     */
    fun openWithDek(file: ByteArray, dek: SecretBytes): Hv1OpenedVault {
        try {
            val header = decodeHeader(file)
            val bodyBox = AesGcmBox(
                nonce      = file.copyOfRange(HEADER_LENGTH, HEADER_LENGTH + AesGcm.NONCE_LENGTH),
                ciphertext = file.copyOfRange(HEADER_LENGTH + AesGcm.NONCE_LENGTH, file.size)
            )
            val payload = AesGcm.open(
                key = dek,
                box = bodyBox,
                aad = file.copyOfRange(0, HEADER_LENGTH)
            )
            return Hv1OpenedVault(header = header, dek = dek, payload = payload)
        } catch (exception: Exception) {
            dek.wipe()
            throw exception
        }
    }

    /**
     * Перезаписывает тело хранилища существующим DEK.
     *
     * Пересчёт Argon2id не требуется. Счётчик записей увеличивается,
     * тело шифруется свежим nonce.
     *
     * @param header  - заголовок открытого хранилища
     * @param dek     - расшифрованный DEK
     * @param payload - новое сериализованное содержимое
     * @param random  - источник случайности
     * @return байты файла HV1 и заголовок с увеличенным счётчиком
     *         для следующего [seal]
     */
    fun seal(
        header : Hv1Header,
        dek    : SecretBytes,
        payload: ByteArray,
        random : CryptoRandom
    ): Hv1SealResult {
        val nextHeader = Hv1Header(
            argon2       = header.argon2,
            kdfSalt      = header.kdfSalt,
            hkdfSalt     = header.hkdfSalt,
            writeCounter = header.writeCounter + 1,
            wrappedDek   = header.wrappedDek
        )
        return Hv1SealResult(
            file   = encodeFile(header = nextHeader, dek = dek, payload = payload, random = random),
            header = nextHeader
        )
    }

    /**
     * Меняет мастер-пароль без перешифровки тела.
     *
     * DEK разворачивается старым KEK и заворачивается новым
     * (envelope encryption, whitepaper §5). Соль Argon2id меняется:
     * старый пароль не должен оставлять пригодных следов.
     *
     * @param engine      - движок Argon2id
     * @param random      - источник случайности
     * @param file        - байты файла HV1
     * @param oldPassword - текущий мастер-пароль
     * @param newPassword - новый мастер-пароль
     * @param secretKey   - Secret Key (128 бит)
     * @param newParams   - параметры Argon2id для нового пароля
     * @return байты файла HV1 с новой обёрткой DEK
     */
    fun changePassword(
        engine     : Argon2Engine,
        random     : CryptoRandom,
        file       : ByteArray,
        oldPassword: SecretBytes,
        newPassword: SecretBytes,
        secretKey  : SecretBytes,
        newParams  : Argon2Params
    ): ByteArray {
        return open(engine, file, oldPassword, secretKey).use { vault ->
            create(
                engine    = engine,
                random    = random,
                password  = newPassword,
                secretKey = secretKey,
                params    = newParams,
                payload   = vault.payload
            )
        }
    }

    private fun deriveKek(
        engine   : Argon2Engine,
        password : SecretBytes,
        secretKey: SecretBytes,
        kdfSalt  : ByteArray,
        hkdfSalt : ByteArray,
        params   : Argon2Params
    ): SecretBytes {
        return KeyHierarchy.deriveMuk(engine, password, kdfSalt, params).use { muk ->
            KeyHierarchy.deriveKek(muk = muk, secretKey = secretKey, hkdfSalt = hkdfSalt)
        }
    }

    private fun encodeStaticHeader(
        params  : Argon2Params,
        kdfSalt : ByteArray,
        hkdfSalt: ByteArray
    ): ByteArray {
        val buffer = ByteBuffer.allocate(STATIC_HEADER_LENGTH)
        buffer.put(MAGIC)
        buffer.putShort(VERSION.toShort())
        buffer.put(KDF_ARGON2ID.toByte())
        buffer.putInt(params.memoryKib)
        buffer.putInt(params.iterations)
        buffer.putInt(params.parallelism)
        buffer.put(kdfSalt)
        buffer.put(hkdfSalt)
        buffer.put(CIPHER_AES256_GCM.toByte())
        return buffer.array()
    }

    private fun encodeHeader(header: Hv1Header): ByteArray {
        val buffer = ByteBuffer.allocate(HEADER_LENGTH)
        buffer.put(encodeStaticHeader(header.argon2, header.kdfSalt, header.hkdfSalt))
        buffer.putLong(header.writeCounter)
        buffer.put(header.wrappedDek.nonce)
        buffer.put(header.wrappedDek.ciphertext)
        return buffer.array()
    }

    private fun encodeFile(
        header : Hv1Header,
        dek    : SecretBytes,
        payload: ByteArray,
        random : CryptoRandom
    ): ByteArray {
        val headerBytes = encodeHeader(header)
        val body = AesGcm.seal(key = dek, plaintext = payload, aad = headerBytes, random = random)
        return headerBytes + body.nonce + body.ciphertext
    }

    private fun decodeHeader(file: ByteArray): Hv1Header {
        if (file.size < MIN_FILE_LENGTH) {
            throw Hv1FormatException("Файл короче минимального размера HV1")
        }

        val buffer = ByteBuffer.wrap(file, 0, HEADER_LENGTH)

        val magic = ByteArray(MAGIC.size).also(buffer::get)
        if (!magic.contentEquals(MAGIC)) {
            throw Hv1FormatException("Не файл HV1: неверная магия")
        }

        val version = buffer.short.toInt()
        if (version != VERSION) {
            throw Hv1FormatException("Неподдерживаемая версия HV1: $version")
        }

        val kdfId = buffer.get().toInt()
        if (kdfId != KDF_ARGON2ID) {
            throw Hv1FormatException("Неподдерживаемый KDF: $kdfId")
        }

        val params = try {
            Argon2Params(
                memoryKib   = buffer.int,
                iterations  = buffer.int,
                parallelism = buffer.int
            )
        } catch (exception: IllegalArgumentException) {
            throw Hv1FormatException("Некорректные параметры Argon2id в заголовке")
        }

        val kdfSalt = ByteArray(SALT_LENGTH).also(buffer::get)
        val hkdfSalt = ByteArray(SALT_LENGTH).also(buffer::get)

        val cipherId = buffer.get().toInt()
        if (cipherId != CIPHER_AES256_GCM) {
            throw Hv1FormatException("Неподдерживаемый шифр: $cipherId")
        }

        val writeCounter = buffer.long
        val dekNonce = ByteArray(AesGcm.NONCE_LENGTH).also(buffer::get)
        val dekCiphertext = ByteArray(WRAPPED_DEK_LENGTH).also(buffer::get)

        return Hv1Header(
            argon2       = params,
            kdfSalt      = kdfSalt,
            hkdfSalt     = hkdfSalt,
            writeCounter = writeCounter,
            wrappedDek   = AesGcmBox(nonce = dekNonce, ciphertext = dekCiphertext)
        )
    }

}
