package cn.ellerotta.ktcalls.stun

import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.CRC32
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** one attribute of a stun message: its type and raw value */
class StunAttribute(val type: Int, val value: ByteArray)

/**
 * a stun message (rfc 5389) with the turn (rfc 5766) and ice (rfc 8445) attributes this engine uses. [encode] adds
 * message-integrity with a key and a fingerprint when asked; [parse] keeps the raw bytes so [verifyIntegrity] can check
 * the message as it came
 */
class StunMessage(
    val method: Int,
    val cls: Int,
    val transactionId: ByteArray = newTransactionId(),
    val attributes: List<StunAttribute> = emptyList(),
) {
    private var raw: ByteArray? = null

    val isRequest get() = cls == REQUEST
    val isIndication get() = cls == INDICATION
    val isSuccess get() = cls == SUCCESS
    val isError get() = cls == ERROR

    fun attribute(type: Int): ByteArray? = attributes.firstOrNull { it.type == type }?.value
    fun has(type: Int): Boolean = attributes.any { it.type == type }
    fun string(type: Int): String? = attribute(type)?.toString(Charsets.UTF_8)
    fun int(type: Int): Int? = attribute(type)?.takeIf { it.size >= 4 }?.let { ByteBuffer.wrap(it).int }
    fun long(type: Int): Long? = attribute(type)?.takeIf { it.size >= 8 }?.let { ByteBuffer.wrap(it).long }

    /** an xor-mapped, xor-peer or xor-relayed address attribute */
    fun xorAddress(type: Int): InetSocketAddress? = attribute(type)?.let { decodeXorAddress(it, transactionId) }

    /** the error code of an error response, 0 without one */
    val errorCode: Int get() = attribute(ERROR_CODE)?.takeIf { it.size >= 4 }?.let { (it[2].toInt() and 0x07) * 100 + (it[3].toInt() and 0xff) } ?: 0

    fun encode(integrityKey: ByteArray? = null, fingerprint: Boolean = false, padding: Byte = 0): ByteArray {
        val body = java.io.ByteArrayOutputStream()
        for (attribute in attributes) writeAttribute(body, attribute.type, attribute.value, padding)
        var bytes = header(body.size()) + body.toByteArray()
        if (integrityKey != null) {
            val withLength = bytes.copyOf().also { setLength(it, bytes.size - 20 + 24) }
            bytes = header(bytes.size - 20 + 24) + body.toByteArray() + attributeBytes(MESSAGE_INTEGRITY, hmac(integrityKey, withLength))
        }
        if (fingerprint) {
            val total = bytes.size - 20 + 8
            setLength(bytes, total)
            val crc = CRC32().apply { update(bytes) }.value.toInt() xor FINGERPRINT_XOR
            bytes += attributeBytes(FINGERPRINT, ByteBuffer.allocate(4).putInt(crc).array())
        }
        return bytes
    }

    /** whether the message-integrity of the message as it came matches [key]; false without one */
    fun verifyIntegrity(key: ByteArray): Boolean {
        val bytes = raw ?: return false
        val at = attributeOffset(bytes, MESSAGE_INTEGRITY) ?: return false
        if (at + 24 > bytes.size) return false
        val covered = bytes.copyOf(at).also { setLength(it, at - 20 + 24) }
        return MessageDigest.isEqual(hmac(key, covered), bytes.copyOfRange(at + 4, at + 24))
    }

    private fun header(length: Int): ByteArray = ByteBuffer.allocate(20)
        .putShort(typeOf(method, cls).toShort())
        .putShort(length.toShort())
        .putInt(MAGIC_COOKIE)
        .put(transactionId)
        .array()

    fun withAttribute(type: Int, value: ByteArray) = StunMessage(method, cls, transactionId, attributes + StunAttribute(type, value))

    companion object {
        const val MAGIC_COOKIE = 0x2112A442
        private const val FINGERPRINT_XOR = 0x5354554e

        const val REQUEST = 0x000
        const val INDICATION = 0x010
        const val SUCCESS = 0x100
        const val ERROR = 0x110

        const val BINDING = 0x001
        const val ALLOCATE = 0x003
        const val REFRESH = 0x004
        const val SEND = 0x006
        const val DATA_INDICATION = 0x007
        const val CREATE_PERMISSION = 0x008
        const val CHANNEL_BIND = 0x009

        const val MAPPED_ADDRESS = 0x0001
        const val USERNAME = 0x0006
        const val MESSAGE_INTEGRITY = 0x0008
        const val ERROR_CODE = 0x0009
        const val CHANNEL_NUMBER = 0x000C
        const val LIFETIME = 0x000D
        const val XOR_PEER_ADDRESS = 0x0012
        const val DATA = 0x0013
        const val REALM = 0x0014
        const val NONCE = 0x0015
        const val XOR_RELAYED_ADDRESS = 0x0016
        const val REQUESTED_TRANSPORT = 0x0019
        const val XOR_MAPPED_ADDRESS = 0x0020
        const val PRIORITY = 0x0024
        const val USE_CANDIDATE = 0x0025
        const val SOFTWARE = 0x8022
        const val FINGERPRINT = 0x8028
        const val ICE_CONTROLLED = 0x8029
        const val ICE_CONTROLLING = 0x802A

        private val random = SecureRandom()

        fun newTransactionId(): ByteArray = ByteArray(12).also(random::nextBytes)

        /** whether [bytes] look like a stun message: the first two bits zero and the magic cookie (rfc 7983) */
        fun isStun(bytes: ByteArray): Boolean =
            bytes.size >= 20 && (bytes[0].toInt() and 0xc0) == 0 && ByteBuffer.wrap(bytes, 4, 4).int == MAGIC_COOKIE

        fun parse(bytes: ByteArray): StunMessage? {
            if (!isStun(bytes)) return null
            val buffer = ByteBuffer.wrap(bytes)
            val type = buffer.getShort(0).toInt() and 0xffff
            val length = buffer.getShort(2).toInt() and 0xffff
            if (length % 4 != 0 || 20 + length > bytes.size) return null
            val attributes = ArrayList<StunAttribute>()
            var at = 20
            while (at + 4 <= 20 + length) {
                val attributeType = buffer.getShort(at).toInt() and 0xffff
                val attributeLength = buffer.getShort(at + 2).toInt() and 0xffff
                if (at + 4 + attributeLength > 20 + length) return null
                attributes += StunAttribute(attributeType, bytes.copyOfRange(at + 4, at + 4 + attributeLength))
                at += 4 + (attributeLength + 3) / 4 * 4
            }
            val method = (type and 0x000f) or ((type and 0x00e0) shr 1) or ((type and 0x3e00) shr 2)
            val cls = type and 0x0110
            return StunMessage(method, cls, bytes.copyOfRange(8, 20), attributes).also { it.raw = bytes.copyOf(20 + length) }
        }

        /** whether the fingerprint of [bytes] is there and right */
        fun verifyFingerprint(bytes: ByteArray): Boolean {
            val at = attributeOffset(bytes, FINGERPRINT) ?: return false
            if (at + 8 > bytes.size) return false
            val covered = bytes.copyOf(at).also { setLength(it, at - 20 + 8) }
            val crc = CRC32().apply { update(covered) }.value.toInt() xor FINGERPRINT_XOR
            return crc == ByteBuffer.wrap(bytes, at + 4, 4).int
        }

        /** the long-term credential key of rfc 5389 15.4: md5(username:realm:password) */
        fun longTermKey(username: String, realm: String, password: String): ByteArray =
            MessageDigest.getInstance("MD5").digest("$username:$realm:$password".toByteArray(Charsets.UTF_8))

        fun typeOf(method: Int, cls: Int): Int = (method and 0x000f) or ((method and 0x0070) shl 1) or ((method and 0x0f80) shl 2) or cls

        fun encodeXorAddress(address: InetSocketAddress, transactionId: ByteArray): ByteArray {
            val ip = address.address.address
            val out = ByteBuffer.allocate(4 + ip.size)
            out.put(0).put(if (ip.size == 4) 1 else 2).putShort((address.port xor (MAGIC_COOKIE ushr 16)).toShort())
            val mask = ByteBuffer.allocate(16).putInt(MAGIC_COOKIE).put(transactionId).array()
            for (i in ip.indices) out.put((ip[i].toInt() xor mask[i].toInt()).toByte())
            return out.array()
        }

        fun decodeXorAddress(value: ByteArray, transactionId: ByteArray): InetSocketAddress? {
            if (value.size < 8) return null
            val size = when (value[1].toInt()) {
                1 -> 4
                2 -> 16
                else -> return null
            }
            if (value.size < 4 + size) return null
            val port = (((value[2].toInt() and 0xff) shl 8) or (value[3].toInt() and 0xff)) xor (MAGIC_COOKIE ushr 16)
            val mask = ByteBuffer.allocate(16).putInt(MAGIC_COOKIE).put(transactionId).array()
            val ip = ByteArray(size) { (value[4 + it].toInt() xor mask[it].toInt()).toByte() }
            return InetSocketAddress(InetAddress.getByAddress(ip), port and 0xffff)
        }

        fun errorCodeValue(code: Int, reason: String): ByteArray =
            byteArrayOf(0, 0, (code / 100).toByte(), (code % 100).toByte()) + reason.toByteArray(Charsets.UTF_8)

        fun intValue(value: Int): ByteArray = ByteBuffer.allocate(4).putInt(value).array()
        fun longValue(value: Long): ByteArray = ByteBuffer.allocate(8).putLong(value).array()

        private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(key, "HmacSHA1")) }.doFinal(data)

        private fun setLength(bytes: ByteArray, length: Int) {
            bytes[2] = (length shr 8).toByte()
            bytes[3] = length.toByte()
        }

        private fun attributeOffset(bytes: ByteArray, type: Int): Int? {
            val buffer = ByteBuffer.wrap(bytes)
            val length = buffer.getShort(2).toInt() and 0xffff
            var at = 20
            while (at + 4 <= minOf(bytes.size, 20 + length)) {
                if ((buffer.getShort(at).toInt() and 0xffff) == type) return at
                at += 4 + ((buffer.getShort(at + 2).toInt() and 0xffff) + 3) / 4 * 4
            }
            return null
        }

        private fun attributeBytes(type: Int, value: ByteArray): ByteArray =
            java.io.ByteArrayOutputStream().also { writeAttribute(it, type, value, 0) }.toByteArray()

        private fun writeAttribute(out: java.io.ByteArrayOutputStream, type: Int, value: ByteArray, padding: Byte) {
            out.write(type shr 8)
            out.write(type)
            out.write(value.size shr 8)
            out.write(value.size)
            out.write(value)
            repeat((4 - value.size % 4) % 4) { out.write(padding.toInt()) }
        }
    }
}
