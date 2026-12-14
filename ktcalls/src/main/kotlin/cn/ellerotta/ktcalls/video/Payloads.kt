package cn.ellerotta.ktcalls.video

import java.io.ByteArrayOutputStream

/** how a codec's frames go into rtp payloads and come back out of them */
internal interface PayloadFormat {
    /** the rtp payloads of [frame], each at most [max] bytes; the last one ends the frame */
    fun packetize(frame: EncodedFrame, max: Int): List<ByteArray>

    /** whether [payload] is certainly the first one of a key frame, one a receiver can start from */
    fun startsKeyFrame(payload: ByteArray): Boolean

    /** whether the frame of [payloads] is a key frame */
    fun isKeyFrame(payloads: List<ByteArray>): Boolean

    /** the frame of [payloads], in order and all there; null when they do not make one */
    fun depacketize(payloads: List<ByteArray>): ByteArray?

    companion object {
        fun of(codec: VideoCodec): PayloadFormat = when (codec) {
            VideoCodec.H264 -> H264Payload()
            VideoCodec.VP8 -> Vp8Payload()
        }
    }
}

/**
 * h.264 in rtp (rfc 6184) in packetization mode 1: a nal unit that fits goes alone, a larger one in fu-a fragments;
 * single nal units, stap-a and fu-a are read back into annex b. a key frame starts with its sequence parameter set
 */
internal class H264Payload : PayloadFormat {
    override fun packetize(frame: EncodedFrame, max: Int): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        for (nal in nalUnits(frame.data)) {
            if (nal.isEmpty()) continue
            if (nal.size <= max) {
                out += nal
                continue
            }
            val header = nal[0].toInt() and 0xff
            val indicator = (header and 0xe0) or FU_A
            val type = header and 0x1f
            var at = 1
            while (at < nal.size) {
                val size = minOf(max - 2, nal.size - at)
                val start = at == 1
                val end = at + size == nal.size
                val fu = ByteArray(2 + size)
                fu[0] = indicator.toByte()
                fu[1] = (type or (if (start) 0x80 else 0) or (if (end) 0x40 else 0)).toByte()
                System.arraycopy(nal, at, fu, 2, size)
                out += fu
                at += size
            }
        }
        return out
    }

    override fun startsKeyFrame(payload: ByteArray): Boolean {
        if (payload.isEmpty()) return false
        return when (val type = payload[0].toInt() and 0x1f) {
            STAP_A -> payload.size > 3 && (payload[3].toInt() and 0x1f) == SPS
            else -> type == SPS
        }
    }

    override fun isKeyFrame(payloads: List<ByteArray>): Boolean = payloads.any { payload ->
        if (payload.isEmpty()) return@any false
        when (val type = payload[0].toInt() and 0x1f) {
            FU_A -> payload.size > 1 && (payload[1].toInt() and 0x1f) == IDR
            STAP_A -> stapUnits(payload).any { (it[0].toInt() and 0x1f) == IDR }
            else -> type == IDR
        }
    }

    override fun depacketize(payloads: List<ByteArray>): ByteArray? {
        val out = ByteArrayOutputStream()
        var fragment = false
        for (payload in payloads) {
            if (payload.isEmpty()) continue
            when (val type = payload[0].toInt() and 0x1f) {
                in 1..23 -> {
                    out.write(START_CODE)
                    out.write(payload)
                }
                STAP_A -> stapUnits(payload).forEach {
                    out.write(START_CODE)
                    out.write(it)
                }
                FU_A -> {
                    if (payload.size < 2) return null
                    val fu = payload[1].toInt() and 0xff
                    if (fu and 0x80 != 0) {
                        out.write(START_CODE)
                        out.write((payload[0].toInt() and 0xe0) or (fu and 0x1f))
                        fragment = true
                    } else if (!fragment) {
                        return null
                    }
                    out.write(payload, 2, payload.size - 2)
                    if (fu and 0x40 != 0) fragment = false
                }
                else -> Unit
            }
        }
        return out.toByteArray().takeIf { it.isNotEmpty() }
    }

    companion object {
        const val IDR = 5
        const val SPS = 7
        const val PPS = 8
        const val STAP_A = 24
        const val FU_A = 28
        private val START_CODE = byteArrayOf(0, 0, 0, 1)

        /** the nal units of an annex b stream, without their start codes */
        fun nalUnits(annexB: ByteArray): List<ByteArray> {
            val starts = ArrayList<Pair<Int, Int>>()
            var i = 0
            while (i + 2 < annexB.size) {
                if (annexB[i].toInt() == 0 && annexB[i + 1].toInt() == 0 && annexB[i + 2].toInt() == 1) {
                    starts += i to i + 3
                    i += 3
                } else {
                    i += 1
                }
            }
            if (starts.isEmpty()) return listOf(annexB)
            return starts.mapIndexed { n, (_, from) ->
                var to = if (n + 1 < starts.size) starts[n + 1].first else annexB.size
                // a four byte start code leaves a zero at the end of the unit before it
                while (n + 1 < starts.size && to > from && annexB[to - 1].toInt() == 0) to -= 1
                annexB.copyOfRange(from, to)
            }
        }

        /** whether an annex b frame carries its sequence parameter set */
        fun hasSps(annexB: ByteArray): Boolean = nalUnits(annexB).any { it.isNotEmpty() && (it[0].toInt() and 0x1f) == SPS }

        private fun stapUnits(payload: ByteArray): List<ByteArray> {
            val out = ArrayList<ByteArray>()
            var at = 1
            while (at + 2 <= payload.size) {
                val size = ((payload[at].toInt() and 0xff) shl 8) or (payload[at + 1].toInt() and 0xff)
                at += 2
                if (size == 0 || at + size > payload.size) break
                out += payload.copyOfRange(at, at + size)
                at += size
            }
            return out
        }
    }
}

/**
 * vp8 in rtp (rfc 7741): our descriptor carries a 15 bit picture id, the first packet of a frame has the start bit;
 * a peer's descriptor is read with all its optional fields. a key frame has the inverse key frame bit of its first
 * payload byte clear
 */
internal class Vp8Payload : PayloadFormat {
    private var pictureId = (Math.random() * 0x7fff).toInt()

    override fun packetize(frame: EncodedFrame, max: Int): List<ByteArray> {
        val id = pictureId
        pictureId = (pictureId + 1) and 0x7fff
        val chunk = max - DESCRIPTOR
        val out = ArrayList<ByteArray>()
        var at = 0
        while (at < frame.data.size || out.isEmpty()) {
            val size = minOf(chunk, frame.data.size - at)
            val packet = ByteArray(DESCRIPTOR + size)
            packet[0] = (0x80 or (if (at == 0) 0x10 else 0)).toByte()
            packet[1] = 0x80.toByte()
            packet[2] = (0x80 or (id ushr 8)).toByte()
            packet[3] = id.toByte()
            System.arraycopy(frame.data, at, packet, DESCRIPTOR, size)
            out += packet
            at += size
        }
        return out
    }

    override fun startsKeyFrame(payload: ByteArray): Boolean {
        val offset = descriptorSize(payload) ?: return false
        val first = payload[0].toInt()
        return first and 0x10 != 0 && first and 0x07 == 0 && offset < payload.size && payload[offset].toInt() and 0x01 == 0
    }

    override fun isKeyFrame(payloads: List<ByteArray>): Boolean = payloads.firstOrNull()?.let(::startsKeyFrame) == true

    override fun depacketize(payloads: List<ByteArray>): ByteArray? {
        val out = ByteArrayOutputStream()
        for (payload in payloads) {
            val offset = descriptorSize(payload) ?: return null
            out.write(payload, offset, payload.size - offset)
        }
        return out.toByteArray().takeIf { it.isNotEmpty() }
    }

    companion object {
        private const val DESCRIPTOR = 4

        /** the size of a payload's vp8 descriptor, null when it is cut short */
        fun descriptorSize(payload: ByteArray): Int? {
            if (payload.isEmpty()) return null
            var at = 1
            if (payload[0].toInt() and 0x80 != 0) {
                if (payload.size < 2) return null
                val x = payload[1].toInt()
                at = 2
                if (x and 0x80 != 0) {
                    if (payload.size <= at) return null
                    at += if (payload[at].toInt() and 0x80 != 0) 2 else 1
                }
                if (x and 0x40 != 0) at += 1
                if (x and 0x30 != 0) at += 1
            }
            return at.takeIf { it <= payload.size }
        }
    }
}
