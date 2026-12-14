package cn.ellerotta.ktcalls.rtp

import java.nio.ByteBuffer

/** an rtp packet (rfc 3550 5.1) with its one-byte header [extensions] (rfc 8285 4.2); csrcs and padding are dropped when parsing */
class RtpPacket(
    val payloadType: Int,
    val sequence: Int,
    val timestamp: Long,
    val ssrc: Int,
    val payload: ByteArray,
    val marker: Boolean = false,
    val extensions: List<RtpExtension> = emptyList(),
) {
    fun extension(id: Int): RtpExtension? = extensions.firstOrNull { it.id == id }

    fun encode(): ByteArray {
        val words = (extensions.sumOf { 1 + it.data.size } + 3) / 4
        val header = if (extensions.isEmpty()) 12 else 16 + 4 * words
        val buffer = ByteBuffer.allocate(header + payload.size)
            .put((if (extensions.isEmpty()) 0x80 else 0x90).toByte())
            .put(((if (marker) 0x80 else 0) or (payloadType and 0x7f)).toByte())
            .putShort(sequence.toShort())
            .putInt(timestamp.toInt())
            .putInt(ssrc)
        if (extensions.isNotEmpty()) {
            buffer.putShort(ONE_BYTE_PROFILE.toShort()).putShort(words.toShort())
            extensions.forEach { buffer.put(((it.id shl 4) or (it.data.size - 1)).toByte()).put(it.data) }
            // zeros up to the next 32 bit word
            buffer.position(header)
        }
        return buffer.put(payload).array()
    }

    companion object {
        /** the profile of a block of one-byte header extensions */
        const val ONE_BYTE_PROFILE = 0xbede

        /** the rtp packet in [bytes], null when it is not rtp version 2 or is cut short; two-byte header extensions are dropped */
        fun parse(bytes: ByteArray): RtpPacket? {
            if (bytes.size < 12 || (bytes[0].toInt() and 0xc0) != 0x80) return null
            val first = bytes[0].toInt()
            var offset = 12 + 4 * (first and 0x0f)
            var extensions = emptyList<RtpExtension>()
            if (first and 0x10 != 0) {
                if (bytes.size < offset + 4) return null
                val start = offset + 4
                val profile = u16(bytes, offset)
                offset = start + 4 * u16(bytes, offset + 2)
                if (profile == ONE_BYTE_PROFILE && offset <= bytes.size) extensions = oneByteElements(bytes, start, offset)
            }
            var end = bytes.size
            if (first and 0x20 != 0) {
                val padding = bytes[end - 1].toInt() and 0xff
                if (padding == 0) return null
                end -= padding
            }
            if (offset > end) return null
            val buffer = ByteBuffer.wrap(bytes)
            return RtpPacket(
                payloadType = bytes[1].toInt() and 0x7f,
                sequence = u16(bytes, 2),
                timestamp = buffer.getInt(4).toLong() and 0xffffffffL,
                ssrc = buffer.getInt(8),
                payload = bytes.copyOfRange(offset, end),
                marker = bytes[1].toInt() and 0x80 != 0,
                extensions = extensions,
            )
        }

        // id 0 is a padding byte, id 15 ends the block
        private fun oneByteElements(bytes: ByteArray, from: Int, to: Int): List<RtpExtension> {
            val out = ArrayList<RtpExtension>()
            var at = from
            while (at < to) {
                val head = bytes[at].toInt() and 0xff
                if (head == 0) {
                    at += 1
                    continue
                }
                val id = head ushr 4
                val length = (head and 0x0f) + 1
                if (id == 15 || at + 1 + length > to) break
                out += RtpExtension(id, bytes.copyOfRange(at + 1, at + 1 + length))
                at += 1 + length
            }
            return out
        }

        /** whether a packet demultiplexed as rtp or rtcp (rfc 7983) is rtcp: payload types 192 to 223 (rfc 5761 4) */
        fun isRtcp(bytes: ByteArray): Boolean = bytes.size >= 2 && (bytes[1].toInt() and 0xff) in 192..223

        internal fun u16(bytes: ByteArray, at: Int) = ((bytes[at].toInt() and 0xff) shl 8) or (bytes[at + 1].toInt() and 0xff)
    }
}

/** a one-byte header extension element (rfc 8285 4.2): an [id] of 1 to 14 and 1 to 16 bytes of [data] */
class RtpExtension(val id: Int, val data: ByteArray) {
    init {
        require(id in 1..14 && data.size in 1..16) { "not a one-byte header extension" }
    }
}

/** the audio level of rfc 6464: the [level] in -dbov from 0 to 127 (127 is silence) and the voice activity bit */
data class AudioLevel(val level: Int, val voice: Boolean) {
    fun extension(id: Int = ID) = RtpExtension(id, byteArrayOf(((if (voice) 0x80 else 0) or level.coerceIn(0, 127)).toByte()))

    companion object {
        /** the id telegram's group calls give `urn:ietf:params:rtp-hdrext:ssrc-audio-level` */
        const val ID = 1

        fun of(packet: RtpPacket, id: Int = ID): AudioLevel? {
            val value = packet.extension(id)?.data?.get(0)?.toInt() ?: return null
            return AudioLevel(value and 0x7f, value and 0x80 != 0)
        }
    }
}

/** a report block of an rtcp sender or receiver report (rfc 3550 6.4.1) */
data class ReportBlock(
    val ssrc: Int,
    val fractionLost: Int,
    val cumulativeLost: Int,
    val highestSequence: Long,
    val jitter: Long,
    val lastSr: Long,
    val delaySinceLastSr: Long,
)

/**
 * the parts of a compound rtcp packet this engine reads: sender report times, the report blocks about us and the video
 * feedback (rfc 4585 generic nacks and picture loss, rfc 5104 full intra requests)
 */
sealed interface RtcpPacket {
    data class SenderReport(val ssrc: Int, val ntp: Long, val rtpTimestamp: Long, val packets: Long, val octets: Long, val blocks: List<ReportBlock>) : RtcpPacket
    data class ReceiverReport(val ssrc: Int, val blocks: List<ReportBlock>) : RtcpPacket
    data class Bye(val ssrcs: List<Int>) : RtcpPacket

    /** the [sequences] of [media]'s packets the sender of the nack misses */
    data class Nack(val sender: Int, val media: Int, val sequences: List<Int>) : RtcpPacket

    /** a key frame asked of [media]: a picture loss indication, or a full intra request naming it */
    data class KeyFrameRequest(val sender: Int, val media: Int) : RtcpPacket

    companion object {
        private const val SR = 200
        private const val RR = 201
        private const val SDES = 202
        private const val BYE = 203
        private const val RTPFB = 205
        private const val PSFB = 206
        private const val FMT_NACK = 1
        private const val FMT_PLI = 1
        private const val FMT_FIR = 4

        /** the reports, byes and video feedback of a compound packet; other kinds are skipped */
        fun parse(bytes: ByteArray): List<RtcpPacket> {
            val out = ArrayList<RtcpPacket>()
            val buffer = ByteBuffer.wrap(bytes)
            var at = 0
            while (at + 4 <= bytes.size) {
                if ((bytes[at].toInt() and 0xc0) != 0x80) break
                val count = bytes[at].toInt() and 0x1f
                val type = bytes[at + 1].toInt() and 0xff
                val length = 4 * (RtpPacket.u16(bytes, at + 2) + 1)
                if (at + length > bytes.size) break
                fun blocks(from: Int): List<ReportBlock> = (0 until count).mapNotNull { i ->
                    val b = from + 24 * i
                    if (b + 24 > at + length) return@mapNotNull null
                    val lostWord = buffer.getInt(b + 4)
                    ReportBlock(
                        ssrc = buffer.getInt(b),
                        fractionLost = lostWord ushr 24,
                        cumulativeLost = (lostWord shl 8) shr 8,
                        highestSequence = buffer.getInt(b + 8).toLong() and 0xffffffffL,
                        jitter = buffer.getInt(b + 12).toLong() and 0xffffffffL,
                        lastSr = buffer.getInt(b + 16).toLong() and 0xffffffffL,
                        delaySinceLastSr = buffer.getInt(b + 20).toLong() and 0xffffffffL,
                    )
                }
                when (type) {
                    SR -> if (length >= 28) out += SenderReport(
                        ssrc = buffer.getInt(at + 4),
                        ntp = buffer.getLong(at + 8),
                        rtpTimestamp = buffer.getInt(at + 16).toLong() and 0xffffffffL,
                        packets = buffer.getInt(at + 20).toLong() and 0xffffffffL,
                        octets = buffer.getInt(at + 24).toLong() and 0xffffffffL,
                        blocks = blocks(at + 28),
                    )
                    RR -> if (length >= 8) out += ReceiverReport(buffer.getInt(at + 4), blocks(at + 8))
                    BYE -> out += Bye((0 until count).filter { at + 4 + 4 * it + 4 <= at + length }.map { buffer.getInt(at + 4 + 4 * it) })
                    RTPFB -> if (count == FMT_NACK && length >= 16) {
                        val sequences = ArrayList<Int>()
                        var fci = at + 12
                        while (fci + 4 <= at + length) {
                            val pid = RtpPacket.u16(bytes, fci)
                            val blp = RtpPacket.u16(bytes, fci + 2)
                            sequences += pid
                            for (bit in 0 until 16) if (blp and (1 shl bit) != 0) sequences += (pid + bit + 1) and 0xffff
                            fci += 4
                        }
                        out += Nack(buffer.getInt(at + 4), buffer.getInt(at + 8), sequences)
                    }
                    PSFB -> when {
                        count == FMT_PLI && length >= 12 -> out += KeyFrameRequest(buffer.getInt(at + 4), buffer.getInt(at + 8))
                        count == FMT_FIR && length >= 20 -> {
                            var fci = at + 12
                            while (fci + 8 <= at + length) {
                                out += KeyFrameRequest(buffer.getInt(at + 4), buffer.getInt(fci))
                                fci += 8
                            }
                        }
                    }
                }
                at += length
            }
            return out
        }

        /**
         * a compound packet of a sender report (when [sent] has packets) or a receiver report from [ssrc], with the
         * [block] about the peer when there is one, and an sdes cname (rfc 3550 6.1)
         */
        fun compound(ssrc: Int, cname: String, sent: SenderInfo?, block: ReportBlock?): ByteArray {
            val blocks = listOfNotNull(block)
            val report = if (sent != null) {
                ByteBuffer.allocate(28 + 24 * blocks.size)
                    .put((0x80 or blocks.size).toByte()).put(SR.toByte()).putShort((6 + 6 * blocks.size).toShort())
                    .putInt(ssrc).putLong(sent.ntp).putInt(sent.rtpTimestamp.toInt()).putInt(sent.packets.toInt()).putInt(sent.octets.toInt())
            } else {
                ByteBuffer.allocate(8 + 24 * blocks.size)
                    .put((0x80 or blocks.size).toByte()).put(RR.toByte()).putShort((1 + 6 * blocks.size).toShort())
                    .putInt(ssrc)
            }
            for (b in blocks) {
                report.putInt(b.ssrc)
                report.putInt((b.fractionLost shl 24) or (b.cumulativeLost and 0xffffff))
                report.putInt(b.highestSequence.toInt()).putInt(b.jitter.toInt()).putInt(b.lastSr.toInt()).putInt(b.delaySinceLastSr.toInt())
            }
            val name = cname.toByteArray(Charsets.UTF_8)
            // ssrc, cname item (type, length, text), a terminating zero, padded to 32 bits
            val chunk = 4 + 2 + name.size + 1
            val padded = (chunk + 3) / 4 * 4
            val sdes = ByteBuffer.allocate(4 + padded)
                .put(0x81.toByte()).put(SDES.toByte()).putShort((padded / 4).toShort())
                .putInt(ssrc).put(1).put(name.size.toByte()).put(name)
            return report.array() + sdes.array()
        }

        /** a reduced-size generic nack (rfc 4585 6.2.1, rfc 5506) from [sender] for [media]'s [sequences], as few pid and bitmask pairs as they fit in */
        fun nack(sender: Int, media: Int, sequences: List<Int>): ByteArray {
            val pairs = ArrayList<Pair<Int, Int>>()
            for (seq in sequences.distinct().sortedBy { (it - sequences[0]) and 0xffff }) {
                val last = pairs.lastOrNull()
                val offset = if (last == null) -1 else ((seq - last.first) and 0xffff) - 1
                if (last != null && offset in 0 until 16) pairs[pairs.size - 1] = last.first to (last.second or (1 shl offset)) else pairs += seq to 0
            }
            val buffer = ByteBuffer.allocate(12 + 4 * pairs.size)
                .put((0x80 or FMT_NACK).toByte()).put(RTPFB.toByte()).putShort((2 + pairs.size).toShort())
                .putInt(sender).putInt(media)
            pairs.forEach { (pid, blp) -> buffer.putShort(pid.toShort()).putShort(blp.toShort()) }
            return buffer.array()
        }

        /** a reduced-size picture loss indication (rfc 4585 6.3.1) from [sender] for [media] */
        fun pli(sender: Int, media: Int): ByteArray = ByteBuffer.allocate(12)
            .put((0x80 or FMT_PLI).toByte()).put(PSFB.toByte()).putShort(2)
            .putInt(sender).putInt(media)
            .array()
    }
}

/** what a sender report says of our sending: the wall clock as ntp, the matching rtp time and the counts */
class SenderInfo(val ntp: Long, val rtpTimestamp: Long, val packets: Long, val octets: Long)

/**
 * the receiving side's statistics of one ssrc for receiver reports (rfc 3550 a.3, a.8): the extended highest sequence,
 * losses, interarrival jitter in timestamp units, and the last sender report for the round trip
 */
class ReceiveStatistics(private val clockRate: Int) {
    private var started = false
    private var baseSeq = 0L
    private var maxSeq = 0
    private var cycles = 0L
    private var received = 0L
    private var expectedPrior = 0L
    private var receivedPrior = 0L
    private var lastTransit = 0L
    private var jitter = 0.0
    private var lastSrNtp = 0L
    private var lastSrAtMs = 0L
    var ssrc = 0
        private set

    fun onPacket(packet: RtpPacket, arrivalMs: Long) {
        if (!started || packet.ssrc != ssrc) {
            started = true
            ssrc = packet.ssrc
            baseSeq = packet.sequence.toLong()
            maxSeq = packet.sequence
            cycles = 0
            received = 0
            expectedPrior = 0
            receivedPrior = 0
            jitter = 0.0
            lastTransit = arrivalMs * clockRate / 1000 - packet.timestamp
        }
        val delta = (packet.sequence - maxSeq) and 0xffff
        if (delta in 1 until 0x8000) {
            if (packet.sequence < maxSeq) cycles += 0x10000
            maxSeq = packet.sequence
        }
        received += 1
        val transit = arrivalMs * clockRate / 1000 - packet.timestamp
        val d = kotlin.math.abs(transit - lastTransit)
        lastTransit = transit
        jitter += (d - jitter) / 16.0
    }

    /** the extended highest sequence and the packets received so far, for loss over any interval */
    fun progress(): Pair<Long, Long> = (cycles + maxSeq) to received

    fun onSenderReport(ntp: Long, nowMs: Long) {
        lastSrNtp = ntp
        lastSrAtMs = nowMs
    }

    /** the block about this ssrc for our next report, null before a packet came */
    fun reportBlock(nowMs: Long): ReportBlock? {
        if (!started) return null
        val extendedMax = cycles + maxSeq
        val expected = extendedMax - baseSeq + 1
        val lost = (expected - received).coerceIn(-0x800000, 0x7fffff)
        val expectedInterval = expected - expectedPrior
        val receivedInterval = received - receivedPrior
        expectedPrior = expected
        receivedPrior = received
        val lostInterval = expectedInterval - receivedInterval
        val fraction = if (expectedInterval <= 0 || lostInterval <= 0) 0 else ((lostInterval shl 8) / expectedInterval).toInt().coerceAtMost(255)
        val lsr = (lastSrNtp ushr 16) and 0xffffffffL
        val dlsr = if (lastSrNtp == 0L) 0L else (nowMs - lastSrAtMs) * 65536 / 1000
        return ReportBlock(ssrc, fraction, lost.toInt(), extendedMax and 0xffffffffL, jitter.toLong(), lsr, dlsr)
    }

    companion object {
        /** the round trip in ms from a report block about us (rfc 3550 6.4.1), null without a sender report in it */
        fun roundTripMs(block: ReportBlock, nowNtp: Long): Long? {
            if (block.lastSr == 0L) return null
            val now = (nowNtp ushr 16) and 0xffffffffL
            val rtt = (now - block.lastSr - block.delaySinceLastSr) and 0xffffffffL
            return if (rtt > 0x7fffffffL) null else rtt * 1000 / 65536
        }

        private const val NTP_EPOCH_OFFSET_MS = 2_208_988_800_000L

        /** the 64 bit ntp time of a unix time in ms */
        fun ntpOf(unixMs: Long): Long {
            val ms = unixMs + NTP_EPOCH_OFFSET_MS
            val seconds = ms / 1000
            val fraction = (ms % 1000 shl 32) / 1000
            return (seconds shl 32) or fraction
        }
    }
}
