package its.development.hypervault.crypto.otp

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Алгоритм HMAC для TOTP.
 */
enum class TotpAlgorithm(val macName: String) {
    SHA1("HmacSHA1"),
    SHA256("HmacSHA256"),
    SHA512("HmacSHA512")
}

/**
 * Параметры TOTP (RFC 6238).
 *
 * @param algorithm  - алгоритм HMAC
 * @param digits     - число цифр кода
 * @param periodSecs - длина временного окна в секундах
 */
data class TotpParams(
    val algorithm : TotpAlgorithm = TotpAlgorithm.SHA1,
    val digits    : Int = 6,
    val periodSecs: Int = 30
)

/**
 * Результат вычисления TOTP.
 *
 * @param code             - текущий код с ведущими нулями
 * @param secondsRemaining - секунд до смены кода
 */
data class TotpCode(
    val code            : String,
    val secondsRemaining: Int
)

/**
 * Генератор кодов TOTP (RFC 6238).
 *
 * Кейсы использования:
 * - вычисление одноразового кода второго фактора для записи хранилища.
 *
 * Реализация — стандартный HMAC поверх счётчика временных окон
 * (RFC 4226/6238). Верифицирована known-answer тестами на официальных
 * векторах RFC 6238 Appendix B. TOTP-секрет — актив максимальной
 * критичности: хранится только внутри зашифрованного тела HV1.
 */
object TotpGenerator {

    /**
     * Вычисляет код TOTP на заданный момент времени.
     *
     * @param secret        - разделяемый секрет (сырые байты)
     * @param epochMillis   - текущее время, epoch millis
     * @param params        - параметры TOTP
     * @return текущий код и остаток окна
     */
    fun generate(secret: ByteArray, epochMillis: Long, params: TotpParams = TotpParams()): TotpCode {
        require(secret.isNotEmpty()) { "Секрет TOTP не должен быть пустым" }
        require(params.digits in 6..8) { "Число цифр TOTP должно быть 6-8" }
        require(params.periodSecs > 0) { "Период TOTP должен быть положительным" }

        val epochSeconds = epochMillis / 1000
        val counter = epochSeconds / params.periodSecs
        val code = hotp(secret = secret, counter = counter, params = params)
        val remaining = (params.periodSecs - (epochSeconds % params.periodSecs)).toInt()

        return TotpCode(code = code, secondsRemaining = remaining)
    }

    private fun hotp(secret: ByteArray, counter: Long, params: TotpParams): String {
        val message = ByteArray(8)
        var value = counter
        for (index in 7 downTo 0) {
            message[index] = (value and 0xFF).toByte()
            value = value shr 8
        }

        val mac = Mac.getInstance(params.algorithm.macName)
        mac.init(SecretKeySpec(secret, params.algorithm.macName))
        val hash = mac.doFinal(message)

        val offset = (hash[hash.size - 1].toInt() and 0x0F)
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
            ((hash[offset + 1].toInt() and 0xFF) shl 16) or
            ((hash[offset + 2].toInt() and 0xFF) shl 8) or
            (hash[offset + 3].toInt() and 0xFF)

        val modulo = binary % TEN.pow(params.digits)
        return modulo.toString().padStart(params.digits, '0')
    }

    private fun Int.pow(exponent: Int): Int {
        var result = 1
        repeat(exponent) { result *= this }
        return result
    }

    private const val TEN = 10
}
