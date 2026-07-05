package its.development.hypervault.crypto.wallet

import java.math.BigInteger
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.math.ec.ECAlgorithms
import org.bouncycastle.math.ec.ECPoint
import org.bouncycastle.util.BigIntegers

/**
 * Подпись ECDSA/secp256k1 для транзакций EVM.
 *
 * @param r     - компонент r, 32 байта
 * @param s     - компонент s (low-s), 32 байта
 * @param recId - recovery id (0 или 1) для восстановления публичного ключа
 */
class EvmSignature(
    val r    : ByteArray,
    val s    : ByteArray,
    val recId: Int
)

/**
 * Подписант ECDSA/secp256k1.
 *
 * Кейсы использования:
 * - подпись хеша транзакции EVM приватным ключом BIP-32 узла;
 * - восстановление публичного ключа из подписи (тесты и recId).
 *
 * Детерминированный nonce по RFC 6979 (HMacDSAKCalculator) — подпись
 * не зависит от качества RNG в момент подписи. s нормализуется
 * в low-s (требование EVM: s <= n/2).
 */
object EvmSigner {

    private val CURVE = CustomNamedCurves.getByName("secp256k1")
    private val DOMAIN = ECDomainParameters(CURVE.curve, CURVE.g, CURVE.n, CURVE.h)
    private val HALF_ORDER: BigInteger = CURVE.n.shiftRight(1)

    /**
     * Подписывает хеш транзакции.
     *
     * @param hash       - Keccak-256 хеш подписываемых байтов, 32 байта
     * @param privateKey - приватный ключ, 32 байта; остаётся во
     *                     владении вызывающего
     * @return подпись с recovery id
     */
    fun sign(hash: ByteArray, privateKey: ByteArray): EvmSignature {
        require(hash.size == 32) { "Хеш подписи — 32 байта" }
        require(privateKey.size == 32) { "Приватный ключ — 32 байта" }

        val key = BigInteger(1, privateKey)
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, ECPrivateKeyParameters(key, DOMAIN))

        val components = signer.generateSignature(hash)
        val r = components[0]
        var s = components[1]
        if (s > HALF_ORDER) s = CURVE.n.subtract(s)

        val expectedPoint = CURVE.g.multiply(key).normalize()
        val recId = (0..1).firstOrNull { candidate ->
            recoverPoint(hash, r, s, candidate)?.equals(expectedPoint) == true
        } ?: throw IllegalStateException("Не удалось определить recovery id подписи")

        return EvmSignature(
            r     = toBytes32(r),
            s     = toBytes32(s),
            recId = recId
        )
    }

    /**
     * Восстанавливает несжатый публичный ключ из подписи.
     *
     * @param hash      - хеш подписанных байтов, 32 байта
     * @param signature - подпись с recovery id
     * @return несжатый публичный ключ (65 байт) или null, если
     *         восстановление невозможно
     */
    fun recoverPublicKey(hash: ByteArray, signature: EvmSignature): ByteArray? {
        val point = recoverPoint(
            hash  = hash,
            r     = BigInteger(1, signature.r),
            s     = BigInteger(1, signature.s),
            recId = signature.recId
        )
        return point?.getEncoded(false)
    }

    private fun recoverPoint(hash: ByteArray, r: BigInteger, s: BigInteger, recId: Int): ECPoint? {
        val n = CURVE.n
        val prime = CURVE.curve.field.characteristic
        if (r >= prime) return null

        val rPoint = try {
            decompressPoint(r, recId and 1 == 1)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (!rPoint.multiply(n).isInfinity) return null

        val e = BigInteger(1, hash)
        val rInverse = r.modInverse(n)
        val point = ECAlgorithms.sumOfTwoMultiplies(
            CURVE.g, rInverse.multiply(e).negate().mod(n),
            rPoint, rInverse.multiply(s).mod(n)
        ).normalize()

        return if (point.isInfinity) null else point
    }

    private fun decompressPoint(x: BigInteger, yOdd: Boolean): ECPoint {
        val encoded = ByteArray(33)
        encoded[0] = if (yOdd) 3 else 2
        BigIntegers.asUnsignedByteArray(32, x).copyInto(encoded, 1)
        return CURVE.curve.decodePoint(encoded)
    }

    private fun toBytes32(value: BigInteger): ByteArray = BigIntegers.asUnsignedByteArray(32, value)

}
