package its.development.hypervault.crypto.wallet

import its.development.hypervault.crypto.memory.SecretBytes
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.KeyParameter

/**
 * BIP-39: мнемоника кошелька и вывод seed.
 *
 * Кейсы использования:
 * - генерация мнемоники из энтропии CSPRNG при создании кошелька;
 * - импорт и валидация мнемоники пользователя (контрольная сумма);
 * - вывод 64-байтового seed для BIP-32 деривации ключей.
 *
 * Только английский словарь (NFKD-нормализация не требуется: слова
 * ASCII). BIP-39 passphrase не поддерживается осознанно: защита
 * seed — обязанность хранилища (Argon2id + AES-GCM), а не второй
 * фразы, которую пользователь потеряет.
 *
 * Секретна последовательность слов, но не сами слова: возвращаемые
 * списки содержат ссылки на публичные константы словаря, копий
 * секретных строк в памяти не создаётся. Байтовое представление
 * мнемоники собирается без java.lang.String и зануляется.
 */
object Bip39 {

    private const val WORD_BITS = 11
    private const val SEED_LENGTH_BYTES = 64
    private const val PBKDF2_ITERATIONS = 2048
    private val SEED_SALT = "mnemonic".toByteArray(Charsets.US_ASCII)
    private val ENTROPY_LENGTHS_BYTES = setOf(16, 20, 24, 28, 32)

    /**
     * Преобразует энтропию в мнемонику.
     *
     * @param entropy - энтропия CSPRNG (16/20/24/28/32 байта);
     *                  остаётся во владении вызывающего
     * @return слова мнемоники (12/15/18/21/24 слова) — ссылки
     *         на публичные константы словаря
     */
    fun mnemonicFromEntropy(entropy: ByteArray): List<String> {
        require(entropy.size in ENTROPY_LENGTHS_BYTES) {
            "Энтропия BIP-39 должна быть 16/20/24/28/32 байта"
        }

        val checksumBits = entropy.size * 8 / 32
        val checksum = sha256(entropy)
        val totalBits = entropy.size * 8 + checksumBits

        val words = ArrayList<String>(totalBits / WORD_BITS)
        var index = 0
        var bitsCollected = 0

        for (bit in 0 until totalBits) {
            val source = if (bit < entropy.size * 8) entropy else checksum
            val sourceBit = if (bit < entropy.size * 8) bit else bit - entropy.size * 8
            val bitValue = source[sourceBit / 8].toInt() shr (7 - sourceBit % 8) and 1

            index = index shl 1 or bitValue
            bitsCollected++

            if (bitsCollected == WORD_BITS) {
                words.add(Bip39Words.LIST[index])
                index = 0
                bitsCollected = 0
            }
        }
        checksum.fill(0)
        return words
    }

    /**
     * Восстанавливает энтропию из мнемоники с проверкой контрольной суммы.
     *
     * @param words - слова мнемоники (12/15/18/21/24 слова)
     * @return энтропия; переходит во владение вызывающего (занулить)
     * @throws IllegalArgumentException при неизвестном слове, неверной
     *         длине или несовпадении контрольной суммы
     */
    fun entropyFromMnemonic(words: List<String>): ByteArray {
        require(words.size * WORD_BITS % 33 == 0 && words.size in 12..24) {
            "Мнемоника BIP-39 должна содержать 12/15/18/21/24 слова"
        }

        val entropyBits = words.size * WORD_BITS * 32 / 33
        val entropy = ByteArray(entropyBits / 8)
        var checksumActual = 0
        var bitPosition = 0

        for (word in words) {
            val wordIndex = Bip39Words.INDEX[word]
                ?: throw IllegalArgumentException("Слово вне словаря BIP-39")

            for (bit in WORD_BITS - 1 downTo 0) {
                val bitValue = wordIndex shr bit and 1

                if (bitPosition < entropyBits) {
                    if (bitValue == 1) {
                        entropy[bitPosition / 8] = (entropy[bitPosition / 8].toInt() or (1 shl (7 - bitPosition % 8))).toByte()
                    }
                } else {
                    checksumActual = checksumActual shl 1 or bitValue
                }
                bitPosition++
            }
        }

        val checksumBits = entropyBits / 32
        val checksum = sha256(entropy)
        val checksumExpected = checksum[0].toInt() and 0xFF shr (8 - checksumBits)
        checksum.fill(0)

        if (checksumActual != checksumExpected) {
            entropy.fill(0)
            throw IllegalArgumentException("Контрольная сумма мнемоники не совпадает")
        }
        return entropy
    }

    /**
     * Проверяет корректность мнемоники без выброса исключений.
     *
     * @param words - слова мнемоники
     * @return true, если мнемоника валидна по словарю и контрольной сумме
     */
    fun isValid(words: List<String>): Boolean = try {
        entropyFromMnemonic(words).fill(0)
        true
    } catch (_: IllegalArgumentException) {
        false
    }

    /**
     * Выводит seed кошелька из мнемоники (PBKDF2-HMAC-SHA512, 2048 итераций).
     *
     * Байтовое представление мнемоники собирается напрямую из слов
     * словаря (без java.lang.String) и зануляется после вывода.
     *
     * @param words      - слова мнемоники
     * @param passphrase - опциональная BIP-39 passphrase (UTF-8);
     *                     остаётся во владении вызывающего; в UI
     *                     Hypervault не используется — параметр нужен
     *                     для импорта чужих кошельков и тестовых векторов
     * @return seed длиной 64 байта во владении вызывающего
     */
    fun seedFromMnemonic(words: List<String>, passphrase: ByteArray = ByteArray(0)): SecretBytes {
        val mnemonicBytes = joinWords(words)

        val generator = PKCS5S2ParametersGenerator(SHA512Digest())
        generator.init(mnemonicBytes, SEED_SALT + passphrase, PBKDF2_ITERATIONS)
        val seed = (generator.generateDerivedParameters(SEED_LENGTH_BYTES * 8) as KeyParameter).key

        mnemonicBytes.fill(0)
        return SecretBytes(seed)
    }

    /**
     * Собирает UTF-8 представление мнемоники: слова через один пробел.
     *
     * @param words - слова мнемоники
     * @return байты мнемоники; вызывающий обязан занулить
     */
    private fun joinWords(words: List<String>): ByteArray {
        val length = words.sumOf { word -> word.length } + words.size - 1
        val bytes = ByteArray(length)
        var offset = 0

        for ((wordIndex, word) in words.withIndex()) {
            if (wordIndex > 0) bytes[offset++] = ' '.code.toByte()
            for (char in word) bytes[offset++] = char.code.toByte()
        }
        return bytes
    }

    private fun sha256(data: ByteArray): ByteArray {
        val digest = SHA256Digest()
        digest.update(data, 0, data.size)
        val hash = ByteArray(digest.digestSize)
        digest.doFinal(hash, 0)
        return hash
    }

}
