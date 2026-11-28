package cn.ellerotta.ktcalls

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * the encryption of a call's signaling packets with its 256-byte shared key: msg_key is bytes 8 to 24 of
 * sha256(key[88 + x, 32] + plaintext), aes-256-ctr with the key and iv mtproto 2.0 derives from msg_key and
 * key[x], where x is 128 for signaling plus 8 for the callee's packets (the caller's for decryption)
 * see https://core.telegram.org/api/end-to-end/video-calls#encryption
 */
class SignalingCrypto(private val key: ByteArray, private val outgoing: Boolean) {
    init {
        require(key.size == KEY_SIZE) { "a call key is $KEY_SIZE bytes" }
    }

    /** msg_key followed by the ciphertext of [plain] */
    fun encrypt(plain: ByteArray): ByteArray {
        val x = (if (outgoing) 0 else 8) + SIGNALING
        val msgKey = sha256(key, 88 + x, 32, plain).copyOfRange(8, 24)
        return msgKey + ctr(plain, 0, plain.size, msgKey, x)
    }

    /** the plaintext of [packet], null when it is too short or long or its msg_key does not match */
    fun decrypt(packet: ByteArray): ByteArray? {
        if (packet.size < MIN_PACKET || packet.size > MAX_PACKET) return null
        val x = (if (outgoing) 8 else 0) + SIGNALING
        val msgKey = packet.copyOfRange(0, 16)
        val plain = ctr(packet, 16, packet.size - 16, msgKey, x)
        val expected = sha256(key, 88 + x, 32, plain).copyOfRange(8, 24)
        return plain.takeIf { MessageDigest.isEqual(expected, msgKey) }
    }

    private fun ctr(data: ByteArray, offset: Int, length: Int, msgKey: ByteArray, x: Int): ByteArray {
        val a = sha256(msgKey, 0, 16, key, x, 36)
        val b = sha256(key, 40 + x, 36, msgKey, 0, 16)
        val aesKey = a.copyOfRange(0, 8) + b.copyOfRange(8, 24) + a.copyOfRange(24, 32)
        val iv = b.copyOfRange(0, 4) + a.copyOfRange(8, 16) + b.copyOfRange(24, 28)
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(data, offset, length)
    }

    private fun sha256(first: ByteArray, from: Int, length: Int, rest: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").run {
            update(first, from, length)
            update(rest)
            digest()
        }

    private fun sha256(first: ByteArray, firstFrom: Int, firstLength: Int, second: ByteArray, secondFrom: Int, secondLength: Int): ByteArray =
        MessageDigest.getInstance("SHA-256").run {
            update(first, firstFrom, firstLength)
            update(second, secondFrom, secondLength)
            digest()
        }

    companion object {
        const val KEY_SIZE = 256
        private const val SIGNALING = 128
        private const val MIN_PACKET = 21
        private const val MAX_PACKET = 128 * 1024
    }
}
