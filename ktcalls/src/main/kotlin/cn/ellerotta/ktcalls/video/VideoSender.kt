package cn.ellerotta.ktcalls.video

import cn.ellerotta.ktcalls.net.EventLoop
import cn.ellerotta.ktcalls.rtp.RtpExtension
import cn.ellerotta.ktcalls.rtp.RtpPacket
import java.util.ArrayDeque

/**
 * our video stream in rtp on [ssrc]: each frame in packets of at most [MAX_PAYLOAD] bytes (the marker on its last, the
 * video orientation there too when negotiated), paced at 2.5 times the bitrate so a key frame does not
 * leave in one burst; the last [HISTORY] packets kept [HISTORY_MS] ms for the peer's nacks, resent on the same ssrc as
 * webrtc does without rtx. [send] takes a plain rtp packet and says whether it went. the call's thread only
 */
internal class VideoSender(
    private val loop: EventLoop,
    val ssrc: Int,
    private val send: (ByteArray) -> Boolean,
    initialSequence: Int,
    private val timestampOffset: Long,
    private val onOverflow: () -> Unit,
) {
    private class Sent(val sequence: Int, val bytes: ByteArray, var sentAt: Long)

    private var sequence = initialSequence and 0xffff
    private var format: PayloadFormat? = null
    private var codec: VideoCodec? = null
    private var payloadType = 0
    private var orientationId: Int? = null
    private val history = arrayOfNulls<Sent>(HISTORY)
    private val queue = ArrayDeque<Sent>()
    private var budget = 0L
    private var lastDrain = 0L
    private var draining = false

    /** the pacing's rate, the encoder's bitrate */
    var bitrate = START_BITRATE

    var packetsSent = 0L
        private set
    var octetsSent = 0L
        private set
    var resent = 0L
        private set

    /** the rtp time of the last frame sent, for sender reports */
    var lastTimestamp = 0L
        private set

    /** the codec and payload type frames go out with, and the orientation extension's id when negotiated */
    fun configure(codec: VideoCodec, payloadType: Int, orientationId: Int?) {
        if (codec != this.codec) format = PayloadFormat.of(codec)
        this.codec = codec
        this.payloadType = payloadType
        this.orientationId = orientationId
    }

    /** the rtp time of [timeUs] on the call's clock */
    fun timestampOf(timeUs: Long): Long = (timeUs * 9 / 100 + timestampOffset) and 0xffffffffL

    fun sendFrame(frame: EncodedFrame) {
        val format = format ?: return
        val timestamp = timestampOf(frame.timeUs)
        lastTimestamp = timestamp
        val payloads = format.packetize(frame, MAX_PAYLOAD)
        // a queue that cannot drain means the bitrate is far over the path: start again from a key frame
        if (queue.size > MAX_QUEUE) {
            queue.clear()
            onOverflow()
        }
        payloads.forEachIndexed { index, payload ->
            val last = index == payloads.size - 1
            val extensions = if (last) listOfNotNull(orientationId?.let { RtpExtension(it, byteArrayOf(VideoOrientation.encode(frame.rotation))) }) else emptyList()
            val packet = RtpPacket(payloadType, sequence, timestamp, ssrc, payload, marker = last, extensions = extensions)
            val sent = Sent(sequence, packet.encode(), NOT_SENT)
            history[sequence % HISTORY] = sent
            sequence = (sequence + 1) and 0xffff
            queue += sent
        }
        drain()
    }

    /** the packets the peer misses, again, unless one went less than a round of nacks ago */
    fun resend(sequences: List<Int>) {
        val now = loop.now()
        for (seq in sequences) {
            val sent = history[seq % HISTORY]?.takeIf { it.sequence == seq && it.sentAt != NOT_SENT } ?: continue
            if (now - sent.sentAt > HISTORY_MS || now - sent.sentAt < MIN_RESEND_GAP) continue
            sent.sentAt = now
            if (send(sent.bytes)) resent += 1
        }
    }

    private fun drain() {
        val now = loop.now()
        if (!draining) {
            budget = maxOf(budget, BURST)
        } else {
            budget = minOf(budget + (now - lastDrain) * bitrate * 5 / 2 / 8000, BURST)
        }
        lastDrain = now
        while (queue.isNotEmpty() && budget > 0) {
            val next = queue.poll()
            next.sentAt = now
            budget -= next.bytes.size
            if (send(next.bytes)) {
                packetsSent += 1
                octetsSent += next.bytes.size - HEADER
            }
        }
        draining = queue.isNotEmpty()
        if (draining) loop.schedule(PACE_MS) { drain() }
    }

    companion object {
        /** rtp payload bytes per packet: room left for the header, srtp's tag and a turn channel in a 1280 byte path */
        const val MAX_PAYLOAD = 1_100
        const val START_BITRATE = 500_000
        const val MIN_BITRATE = 150_000

        /** the most our camera sends, tgcalls' cap of a call's video */
        const val MAX_BITRATE = 1_200 * 1024
        private const val HEADER = 12
        private const val NOT_SENT = Long.MIN_VALUE
        private const val HISTORY = 1_024
        private const val HISTORY_MS = 1_000L
        private const val MIN_RESEND_GAP = 50L
        private const val PACE_MS = 5L
        private const val BURST = 16_000L
        private const val MAX_QUEUE = 600
    }
}
