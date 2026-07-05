package its.development.hypervault.crypto.kdf

import its.development.hypervault.crypto.memory.SecretBytes
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/**
 * Реализация Argon2id на BouncyCastle.
 *
 * Кейсы использования:
 * - reference-реализация для JVM-тестов крипто-ядра (ADR-001);
 * - кросс-валидация production-движка libsodium (фаза 2).
 *
 * Верифицирована known-answer тестом, сверенным с эталонной
 * реализацией phc-winner-argon2.
 */
class BouncyCastleArgon2Engine : Argon2Engine {

    override fun deriveKey(
        password    : SecretBytes,
        salt        : ByteArray,
        params      : Argon2Params,
        outputLength: Int
    ): SecretBytes {
        require(outputLength >= 4) { "outputLength >= 4 (RFC 9106)" }

        val parameters = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(params.memoryKib)
            .withIterations(params.iterations)
            .withParallelism(params.parallelism)
            .withSalt(salt)
            .build()

        val generator = Argon2BytesGenerator()
        generator.init(parameters)

        val output = ByteArray(outputLength)
        generator.generateBytes(password.bytes(), output)
        return SecretBytes(output)
    }

}
