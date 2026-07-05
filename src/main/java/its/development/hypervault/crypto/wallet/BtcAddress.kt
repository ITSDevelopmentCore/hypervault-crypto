package its.development.hypervault.crypto.wallet

import java.math.BigInteger
import org.bouncycastle.crypto.digests.RIPEMD160Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.math.ec.FixedPointCombMultiplier

/**
 * Адреса Bitcoin mainnet из публичного ключа.
 *
 * Кейсы использования:
 * - P2WPKH (Native SegWit, BIP-84): bc1q… из HASH160 сжатого ключа;
 * - P2TR (Taproot, BIP-86): bc1p… из output key после tweak BIP-341.
 *
 * Эллиптическая арифметика tweak — BouncyCastle secp256k1
 * (ADR-001: никакой новой математики в крипто-ядре). Работает
 * только с публичными ключами, зануление не требуется.
 */
object BtcAddress {

    private const val HRP = "bc"
    private val CURVE = CustomNamedCurves.getByName("secp256k1")
    private val TAP_TWEAK_TAG = "TapTweak".toByteArray(Charsets.US_ASCII)

    /**
     * Собирает адрес P2WPKH (SegWit v0).
     *
     * @param publicKeyCompressed - сжатый публичный ключ, 33 байта
     * @return адрес bc1q… (bech32)
     */
    fun p2wpkh(publicKeyCompressed: ByteArray): String {
        require(publicKeyCompressed.size == 33) { "Ожидается сжатый публичный ключ (33 байта)" }
        return Bech32.segwitAddress(HRP, 0, hash160(publicKeyCompressed))
    }

    /**
     * Собирает адрес P2TR (Taproot, SegWit v1) для key-path
     * расходования без скриптов (BIP-86).
     *
     * Internal key — x-only координата публичного ключа (BIP-340,
     * подразумевается чётный Y). Output key = P + t*G, где
     * t = tagged_hash("TapTweak", x(P)) (BIP-341 без merkle root).
     *
     * @param publicKeyCompressed - сжатый публичный ключ, 33 байта
     * @return адрес bc1p… (bech32m)
     */
    fun p2tr(publicKeyCompressed: ByteArray): String {
        require(publicKeyCompressed.size == 33) { "Ожидается сжатый публичный ключ (33 байта)" }
        val internalKey = publicKeyCompressed.copyOfRange(1, 33)
        return Bech32.segwitAddress(HRP, 1, taprootOutputKey(internalKey))
    }

    /**
     * Считает x-only output key по BIP-341.
     *
     * @param internalKey - x-only internal key, 32 байта
     * @return x-координата output key, 32 байта
     */
    fun taprootOutputKey(internalKey: ByteArray): ByteArray {
        require(internalKey.size == 32) { "Ожидается x-only ключ (32 байта)" }

        // lift_x (BIP-340): точка с данным X и чётным Y — ровно
        // семантика префикса 0x02 сжатой формы.
        val point = CURVE.curve.decodePoint(byteArrayOf(0x02) + internalKey)

        val tweak = BigInteger(1, taggedHash(TAP_TWEAK_TAG, internalKey))
        require(tweak < CURVE.n) { "Tweak BIP-341 вне порядка кривой" }

        val output = point.add(FixedPointCombMultiplier().multiply(CURVE.g, tweak)).normalize()
        require(!output.isInfinity) { "Output key BIP-341 — бесконечность" }
        return output.affineXCoord.encoded
    }

    /**
     * Tagged hash BIP-340: SHA256(SHA256(tag) || SHA256(tag) || msg).
     */
    private fun taggedHash(tag: ByteArray, message: ByteArray): ByteArray {
        val tagHash = sha256(tag)
        return sha256(tagHash + tagHash + message)
    }

    private fun sha256(data: ByteArray): ByteArray {
        val digest = SHA256Digest()
        digest.update(data, 0, data.size)
        val out = ByteArray(digest.digestSize)
        digest.doFinal(out, 0)
        return out
    }

    private fun hash160(data: ByteArray): ByteArray {
        val ripemd = RIPEMD160Digest()
        val sha = sha256(data)
        ripemd.update(sha, 0, sha.size)
        val out = ByteArray(ripemd.digestSize)
        ripemd.doFinal(out, 0)
        return out
    }

}
