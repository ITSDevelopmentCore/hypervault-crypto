package its.development.hypervault.crypto.wallet

import org.bouncycastle.crypto.digests.KeccakDigest

/**
 * Keccak-256 (оригинальный Keccak, не SHA-3).
 *
 * Кейсы использования:
 * - адрес EVM из публичного ключа;
 * - контрольная сумма адреса EIP-55;
 * - хеш подписываемой транзакции.
 *
 * Тонкая обёртка над BouncyCastle KeccakDigest (ADR-001: никакой
 * новой математики в крипто-ядре).
 */
object Keccak {

    /**
     * Вычисляет Keccak-256.
     *
     * @param data - входные данные
     * @return хеш длиной 32 байта
     */
    fun hash256(data: ByteArray): ByteArray {
        val digest = KeccakDigest(256)
        digest.update(data, 0, data.size)
        val out = ByteArray(32)
        digest.doFinal(out, 0)
        return out
    }

}
