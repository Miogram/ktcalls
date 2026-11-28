package cn.ellerotta.ktcalls.srtp

import java.nio.ByteBuffer
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/** the two srtp protection profiles webrtc offers over dtls (rfc 5764, rfc 7714), with their dtls `use_srtp` ids */
enum class SrtpProfile(val id: Int, val keyLength: Int, val saltLength: Int, val tagLength: Int) {
    AES_CM_128_HMAC_SHA1_80(0x0001, 16, 14, 10),
    AEAD_AES_128_GCM(0x0007, 16, 12, 16);

    /** the bytes of dtls keying material for both directions: client key, server key, client salt, server salt */
    val keyingMaterialLength: Int get() = 2 * (keyLength + saltLength)

    companion object {
        fun of(id: Int): SrtpProfile? = entries.firstOrNull { it.id == id }
    }
}

/** the session keys of one direction for srtp or srtcp (rfc 3711 4.3) */
class SrtpKeys(val encryption: ByteArray, val salt: ByteArray, val auth: ByteArray)

/**
 * one direction of srtp and srtcp under [profile] (rfc 3711, rfc 7714): [protectRtp]/[protectRtcp] for what we send,
 * [unprotectRtp]/[unprotectRtcp] for what we receive, with the rollover counter of each ssrc and a 64 packet replay
 * window. not thread safe
 */
class SrtpContext(private val profile: SrtpProfile, private val rtpKeys: SrtpKeys, private val rtcpKeys: SrtpKeys) {
    private class Stream {
        var roc = 0L
        var highestSeq = -1
        var replayTop = -1L
        var replayMask = 0L
        var rtcpIndex = 1
        var rtcpReplayTop = -1L
        var rtcpReplayMask = 0L
    }

    private val streams = HashMap<Int, Stream>()
    private val gcm = profile == SrtpProfile.AEAD_AES_128_GCM
    private val rtpCipher = Cipher.getInstance(if (gcm) "AES/GCM/NoPadding" else "AES/CTR/NoPadding")
    private val rtcpCipher = Cipher.getInstance(if (gcm) "AES/GCM/NoPadding" else "AES/CTR/NoPadding")
    private val rtpKey = SecretKeySpec(rtpKeys.encryption, "AES")
    private val rtcpKey = SecretKeySpec(rtcpKeys.encryption, "AES")
    private val rtpMac = if (gcm) null else Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(rtpKeys.auth, "HmacSHA1")) }
    private val rtcpMac = if (gcm) null else Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(rtcpKeys.auth, "HmacSHA1")) }

    private fun stream(ssrc: Int) = streams.getOrPut(ssrc) { Stream() }

    /** the srtp packet of the rtp [packet], null when it is not rtp */
    fun protectRtp(packet: ByteArray): ByteArray? {
        val header = rtpHeaderLength(packet) ?: return null
        val ssrc = ByteBuffer.wrap(packet, 8, 4).int
        val seq = ((packet[2].toInt() and 0xff) shl 8) or (packet[3].toInt() and 0xff)
        val stream = stream(ssrc)
        // our own sequence numbers only go forward: a wrap moves the rollover counter
        if (stream.highestSeq >= 0 && seq < stream.highestSeq && stream.highestSeq - seq > 0x8000) stream.roc += 1
        stream.highestSeq = seq
        val index = (stream.roc shl 16) or seq.toLong()
        return if (gcm) {
            val iv = gcmIv(rtpKeys.salt, ssrc, stream.roc.toInt(), seq)
            rtpCipher.init(Cipher.ENCRYPT_MODE, rtpKey, GCMParameterSpec(128, iv))
            rtpCipher.updateAAD(packet, 0, header)
            val sealed = rtpCipher.doFinal(packet, header, packet.size - header)
            packet.copyOf(header) + sealed
        } else {
            val out = packet.copyOf(packet.size + profile.tagLength)
            ctr(rtpCipher, rtpKey, cmIv(rtpKeys.salt, ssrc, index), out, header, packet.size - header)
            val mac = rtpMac!!
            mac.update(out, 0, packet.size)
            mac.update(ByteBuffer.allocate(4).putInt(stream.roc.toInt()).array())
            System.arraycopy(mac.doFinal(), 0, out, packet.size, profile.tagLength)
            out
        }
    }

    /** the rtp packet in the srtp [packet], null when it fails authentication, is a replay or is not srtp */
    fun unprotectRtp(packet: ByteArray): ByteArray? {
        val header = rtpHeaderLength(packet) ?: return null
        if (packet.size < header + profile.tagLength) return null
        val ssrc = ByteBuffer.wrap(packet, 8, 4).int
        val seq = ((packet[2].toInt() and 0xff) shl 8) or (packet[3].toInt() and 0xff)
        val stream = stream(ssrc)
        val roc = estimateRoc(stream, seq)
        val index = (roc shl 16) or seq.toLong()
        if (!replayFresh(stream.replayTop, stream.replayMask, index)) return null
        val plain = if (gcm) {
            val iv = gcmIv(rtpKeys.salt, ssrc, roc.toInt(), seq)
            try {
                rtpCipher.init(Cipher.DECRYPT_MODE, rtpKey, GCMParameterSpec(128, iv))
                rtpCipher.updateAAD(packet, 0, header)
                packet.copyOf(header) + rtpCipher.doFinal(packet, header, packet.size - header)
            } catch (_: java.security.GeneralSecurityException) {
                return null
            }
        } else {
            val end = packet.size - profile.tagLength
            val mac = rtpMac!!
            mac.update(packet, 0, end)
            mac.update(ByteBuffer.allocate(4).putInt(roc.toInt()).array())
            if (!tagMatches(mac.doFinal(), packet, end)) return null
            val out = packet.copyOf(end)
            ctr(rtpCipher, rtpKey, cmIv(rtpKeys.salt, ssrc, index), out, header, end - header)
            out
        }
        if (stream.highestSeq < 0 || index > ((stream.roc shl 16) or stream.highestSeq.toLong())) {
            stream.roc = roc
            stream.highestSeq = seq
        }
        val (top, mask) = replayAdd(stream.replayTop, stream.replayMask, index)
        stream.replayTop = top
        stream.replayMask = mask
        return plain
    }

    /** the srtcp packet of the rtcp [packet], encrypted, with the next srtcp index of its sender ssrc */
    fun protectRtcp(packet: ByteArray): ByteArray? {
        if (packet.size < 8) return null
        val ssrc = ByteBuffer.wrap(packet, 4, 4).int
        val stream = stream(ssrc)
        val index = stream.rtcpIndex
        stream.rtcpIndex = (index + 1) and 0x7fffffff
        val word = ByteBuffer.allocate(4).putInt(index or E_FLAG).array()
        return if (gcm) {
            rtcpCipher.init(Cipher.ENCRYPT_MODE, rtcpKey, GCMParameterSpec(128, gcmRtcpIv(rtcpKeys.salt, ssrc, index)))
            rtcpCipher.updateAAD(packet, 0, 8)
            rtcpCipher.updateAAD(word)
            packet.copyOf(8) + rtcpCipher.doFinal(packet, 8, packet.size - 8) + word
        } else {
            val out = packet.copyOf(packet.size + 4 + profile.tagLength)
            ctr(rtcpCipher, rtcpKey, cmIv(rtcpKeys.salt, ssrc, index.toLong()), out, 8, packet.size - 8)
            System.arraycopy(word, 0, out, packet.size, 4)
            val mac = rtcpMac!!
            mac.update(out, 0, packet.size + 4)
            System.arraycopy(mac.doFinal(), 0, out, packet.size + 4, profile.tagLength)
            out
        }
    }

    /** the rtcp packet in the srtcp [packet], null when it fails authentication or is a replay */
    fun unprotectRtcp(packet: ByteArray): ByteArray? {
        val tag = if (gcm) 0 else profile.tagLength
        if (packet.size < 8 + 4 + (if (gcm) 16 else tag)) return null
        val wordAt = packet.size - tag - 4
        val word = ByteBuffer.wrap(packet, wordAt, 4).int
        val index = word and 0x7fffffff
        val encrypted = word and E_FLAG != 0
        val ssrc = ByteBuffer.wrap(packet, 4, 4).int
        val stream = stream(ssrc)
        if (!replayFresh(stream.rtcpReplayTop, stream.rtcpReplayMask, index.toLong())) return null
        val plain = if (gcm) {
            try {
                rtcpCipher.init(Cipher.DECRYPT_MODE, rtcpKey, GCMParameterSpec(128, gcmRtcpIv(rtcpKeys.salt, ssrc, index)))
                if (encrypted) {
                    rtcpCipher.updateAAD(packet, 0, 8)
                    rtcpCipher.updateAAD(packet, wordAt, 4)
                    packet.copyOf(8) + rtcpCipher.doFinal(packet, 8, wordAt - 8)
                } else {
                    val body = wordAt - 16
                    rtcpCipher.updateAAD(packet, 0, body)
                    rtcpCipher.updateAAD(packet, wordAt, 4)
                    rtcpCipher.doFinal(packet, body, 16)
                    packet.copyOf(body)
                }
            } catch (_: java.security.GeneralSecurityException) {
                return null
            }
        } else {
            val mac = rtcpMac!!
            mac.update(packet, 0, wordAt + 4)
            if (!tagMatches(mac.doFinal(), packet, wordAt + 4)) return null
            val out = packet.copyOf(wordAt)
            if (encrypted) ctr(rtcpCipher, rtcpKey, cmIv(rtcpKeys.salt, ssrc, index.toLong()), out, 8, wordAt - 8)
            out
        }
        val (top, mask) = replayAdd(stream.rtcpReplayTop, stream.rtcpReplayMask, index.toLong())
        stream.rtcpReplayTop = top
        stream.rtcpReplayMask = mask
        return plain
    }

    private fun tagMatches(full: ByteArray, packet: ByteArray, at: Int): Boolean {
        var diff = 0
        for (i in 0 until profile.tagLength) diff = diff or (full[i].toInt() xor packet[at + i].toInt())
        return diff == 0
    }

    // rfc 3711 appendix a: the rollover counter that puts seq closest to the highest one seen
    private fun estimateRoc(stream: Stream, seq: Int): Long {
        if (stream.highestSeq < 0) return stream.roc
        val s = stream.highestSeq
        return if (s < 0x8000) {
            if (seq - s > 0x8000 && stream.roc > 0) stream.roc - 1 else stream.roc
        } else {
            if (s - 0x8000 > seq) stream.roc + 1 else stream.roc
        }
    }

    private fun replayFresh(top: Long, mask: Long, index: Long): Boolean {
        if (top < 0 || index > top) return true
        val behind = top - index
        if (behind >= REPLAY_WINDOW) return false
        return mask and (1L shl behind.toInt()) == 0L
    }

    private fun replayAdd(top: Long, mask: Long, index: Long): Pair<Long, Long> {
        if (top < 0) return index to 1L
        if (index > top) {
            val shift = index - top
            val shifted = if (shift >= REPLAY_WINDOW) 0L else mask shl shift.toInt()
            return index to (shifted or 1L)
        }
        return top to (mask or (1L shl (top - index).toInt()))
    }

    companion object {
        private const val E_FLAG = 1 shl 31
        private const val REPLAY_WINDOW = 64
        private const val LABEL_RTP_ENCRYPTION = 0
        private const val LABEL_RTP_AUTH = 1
        private const val LABEL_RTP_SALT = 2
        private const val LABEL_RTCP_ENCRYPTION = 3
        private const val LABEL_RTCP_AUTH = 4
        private const val LABEL_RTCP_SALT = 5
        private const val AUTH_KEY_LENGTH = 20

        /** the context of one direction from its master key and salt, through the aes-cm prf of rfc 3711 4.3.3 */
        fun fromMaster(profile: SrtpProfile, masterKey: ByteArray, masterSalt: ByteArray): SrtpContext {
            fun keys(encryption: Int, auth: Int, salt: Int) = SrtpKeys(
                derive(masterKey, masterSalt, encryption, profile.keyLength),
                derive(masterKey, masterSalt, salt, profile.saltLength),
                if (profile == SrtpProfile.AEAD_AES_128_GCM) ByteArray(0) else derive(masterKey, masterSalt, auth, AUTH_KEY_LENGTH),
            )
            return SrtpContext(
                profile,
                keys(LABEL_RTP_ENCRYPTION, LABEL_RTP_AUTH, LABEL_RTP_SALT),
                keys(LABEL_RTCP_ENCRYPTION, LABEL_RTCP_AUTH, LABEL_RTCP_SALT),
            )
        }

        /**
         * the sending and receiving contexts from dtls keying material laid out as rfc 5764 4.2 says: client key, server
         * key, client salt, server salt; the dtls client sends with the client's
         */
        fun fromKeyingMaterial(profile: SrtpProfile, material: ByteArray, dtlsClient: Boolean): Pair<SrtpContext, SrtpContext> {
            val k = profile.keyLength
            val s = profile.saltLength
            val clientKey = material.copyOfRange(0, k)
            val serverKey = material.copyOfRange(k, 2 * k)
            val clientSalt = material.copyOfRange(2 * k, 2 * k + s)
            val serverSalt = material.copyOfRange(2 * k + s, 2 * k + 2 * s)
            val client = fromMaster(profile, clientKey, clientSalt)
            val server = fromMaster(profile, serverKey, serverSalt)
            return if (dtlsClient) client to server else server to client
        }

        // the 96 or 112 bit salt sits at the left of the counter block, the label xors byte 7; index div kdr is 0
        internal fun derive(masterKey: ByteArray, masterSalt: ByteArray, label: Int, length: Int): ByteArray {
            val iv = ByteArray(16)
            System.arraycopy(masterSalt, 0, iv, 0, masterSalt.size)
            iv[7] = (iv[7].toInt() xor label).toByte()
            val out = ByteArray(length)
            val cipher = Cipher.getInstance("AES/CTR/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(masterKey, "AES"), IvParameterSpec(iv))
            return cipher.doFinal(out)
        }

        internal fun cmIv(salt: ByteArray, ssrc: Int, index: Long): ByteArray {
            val iv = ByteArray(16)
            System.arraycopy(salt, 0, iv, 0, 14)
            for (i in 0 until 4) iv[4 + i] = (iv[4 + i].toInt() xor (ssrc ushr (24 - 8 * i))).toByte()
            for (i in 0 until 6) iv[8 + i] = (iv[8 + i].toInt() xor (index ushr (40 - 8 * i)).toInt()).toByte()
            return iv
        }

        private fun gcmIv(salt: ByteArray, ssrc: Int, roc: Int, seq: Int): ByteArray {
            val iv = ByteBuffer.allocate(12).putShort(0).putInt(ssrc).putInt(roc).putShort(seq.toShort()).array()
            for (i in 0 until 12) iv[i] = (iv[i].toInt() xor salt[i].toInt()).toByte()
            return iv
        }

        private fun gcmRtcpIv(salt: ByteArray, ssrc: Int, index: Int): ByteArray {
            val iv = ByteBuffer.allocate(12).putShort(0).putInt(ssrc).putShort(0).putInt(index and 0x7fffffff).array()
            for (i in 0 until 12) iv[i] = (iv[i].toInt() xor salt[i].toInt()).toByte()
            return iv
        }

        private fun ctr(cipher: Cipher, key: SecretKeySpec, iv: ByteArray, data: ByteArray, offset: Int, length: Int) {
            cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(iv))
            cipher.doFinal(data, offset, length, data, offset)
        }

        /** the length of the rtp header of [packet] with its csrcs and extension, null when it is not rtp version 2 */
        internal fun rtpHeaderLength(packet: ByteArray): Int? {
            if (packet.size < 12 || (packet[0].toInt() and 0xc0) != 0x80) return null
            var length = 12 + 4 * (packet[0].toInt() and 0x0f)
            if (packet[0].toInt() and 0x10 != 0) {
                if (packet.size < length + 4) return null
                val words = ((packet[length + 2].toInt() and 0xff) shl 8) or (packet[length + 3].toInt() and 0xff)
                length += 4 + 4 * words
            }
            return if (length <= packet.size) length else null
        }
    }
}
