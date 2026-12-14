package cn.ellerotta.ktcalls.video

import cn.ellerotta.ktcalls.rtp.RtpPacket
import java.util.TreeMap

/** a whole frame of the peer's video, ready for its decoder, with the codec and the rotation its last packet carried */
internal class ReceivedFrame(val codec: VideoCodec, val frame: EncodedFrame)

/**
 * the peer's video stream from its rtp packets: frames put together in order (all of a timestamp's packets from the one
 * after the previous frame to the one with the marker), padding passed over, gaps asked for again with nacks every
 * [NACK_INTERVAL] ms up to [NACK_TRIES] times and given up after [GIVE_UP] ms; a frame that cannot follow (a gap given
 * up, a new stream, too much missing) waits for a key frame, asked for at once and again every [KEY_FRAME_INTERVAL] ms.
 * a complete key frame further on is taken at once. [codecOf] names the codec of a payload type, [orientationIds] the
 * extension ids of the video orientation. not thread safe: the call's thread only
 */
internal class VideoReceiver(
    private val codecOf: (Int) -> VideoCodec?,
    private val orientationIds: () -> Set<Int>,
    private val onFrame: (ReceivedFrame) -> Unit,
    private val sendNack: (media: Int, sequences: List<Int>) -> Unit,
    private val requestKeyFrame: (media: Int) -> Unit,
) {
    private class Stored(val payload: ByteArray, val timestamp: Long, val marker: Boolean, val codec: VideoCodec, val rotation: Int?)

    private class Missing(val since: Long) {
        var sentAt = NEVER
        var tries = 0
    }

    private val formats = HashMap<VideoCodec, PayloadFormat>()
    private val packets = TreeMap<Long, Stored>()
    private val padding = HashSet<Long>()
    private val missing = TreeMap<Long, Missing>()
    private var ssrc: Int? = null
    private var highest = -1L
    private var lastEnd = -1L
    private var awaitingKey = true
    private var lastKeyRequest = Long.MIN_VALUE
    private var rotation = 0

    /** the stream's ssrc, null before its first packet */
    val media: Int? get() = ssrc

    var framesOut = 0L
        private set
    var nacksSent = 0L
        private set
    var keyFramesAsked = 0L
        private set

    fun onPacket(packet: RtpPacket, now: Long) {
        val codec = codecOf(packet.payloadType) ?: return
        if (packet.ssrc != ssrc) {
            reset()
            ssrc = packet.ssrc
        }
        val seq = extend(packet.sequence)
        if (seq <= lastEnd || packets.containsKey(seq) || seq in padding) return
        missing.remove(seq)
        if (highest < 0) {
            highest = seq
        } else if (seq > highest) {
            if (seq - highest - 1 > MAX_MISSING) return startOver(now)
            for (gap in highest + 1 until seq) missing[gap] = Missing(now)
            highest = seq
        }
        if (packet.payload.isEmpty()) {
            padding += seq
        } else {
            val ids = orientationIds()
            val turn = packet.extensions.firstOrNull { it.id in ids }?.let { VideoOrientation.decode(it.data) }
            packets[seq] = Stored(packet.payload, packet.timestamp, packet.marker, codec, turn)
        }
        if (packets.size > MAX_PACKETS) return startOver(now)
        deliver(now)
        if (awaitingKey) askForKey(now)
        sendNacks(now)
    }

    /** the nacks and key frame requests due by [now], and the gaps that waited too long given up */
    fun tick(now: Long) {
        if (ssrc == null) return
        val given = missing.filterValues { now - it.since > GIVE_UP || it.tries >= NACK_TRIES && now - it.sentAt > NACK_INTERVAL }.keys
        if (given.isNotEmpty()) {
            given.forEach { missing.remove(it) }
            if (given.any { it > lastEnd }) awaitingKey = true
        }
        deliver(now)
        if (awaitingKey) askForKey(now)
        sendNacks(now)
    }

    /** a new stream or a decoder that lost its place: wait for a key frame and ask for it */
    fun needKeyFrame(now: Long) {
        awaitingKey = true
        askForKey(now)
    }

    fun reset() {
        packets.clear()
        padding.clear()
        missing.clear()
        ssrc = null
        highest = -1
        lastEnd = -1
        awaitingKey = true
        lastKeyRequest = Long.MIN_VALUE
    }

    private fun startOver(now: Long) {
        val media = ssrc
        reset()
        ssrc = media
        askForKey(now)
    }

    private fun askForKey(now: Long) {
        val media = ssrc ?: return
        if (lastKeyRequest != Long.MIN_VALUE && now - lastKeyRequest < KEY_FRAME_INTERVAL) return
        lastKeyRequest = now
        keyFramesAsked += 1
        requestKeyFrame(media)
    }

    private fun sendNacks(now: Long) {
        val media = ssrc ?: return
        val due = missing.filter { (seq, miss) -> seq > lastEnd && miss.tries < NACK_TRIES && now - miss.sentAt >= NACK_INTERVAL }
        if (due.isEmpty()) return
        due.values.forEach {
            it.sentAt = now
            it.tries += 1
        }
        nacksSent += 1
        sendNack(media, due.keys.map { (it and 0xffff).toInt() })
    }

    private fun deliver(now: Long) {
        while (true) {
            if (awaitingKey) {
                val start = packets.entries.firstOrNull { (seq, stored) -> format(stored.codec).startsKeyFrame(stored.payload) && end(seq) != null } ?: return
                drop(start.key - 1)
                awaitingKey = false
                lastKeyRequest = Long.MIN_VALUE
            }
            var next = lastEnd + 1
            while (next in padding) {
                padding.remove(next)
                lastEnd = next
                next += 1
            }
            val end = if (packets.containsKey(next)) end(next) else null
            if (end == null) {
                // a whole key frame further on: the frames before it are not waited for
                val later = packets.tailMap(next, false).entries.firstOrNull { (seq, stored) -> format(stored.codec).startsKeyFrame(stored.payload) && end(seq) != null } ?: return
                drop(later.key - 1)
                continue
            }
            val parts = (next..end).map { packets.getValue(it) }
            val first = parts[0]
            val format = format(first.codec)
            val payloads = parts.map { it.payload }
            parts.last().rotation?.let { rotation = it }
            drop(end)
            val data = format.depacketize(payloads)
            if (data == null) {
                needKeyFrame(now)
                continue
            }
            framesOut += 1
            onFrame(ReceivedFrame(first.codec, EncodedFrame(data, format.isKeyFrame(payloads), first.timestamp * 1000 / 90, rotation)))
        }
    }

    // the sequence of the last packet of the frame starting at [start] when all of it is here
    private fun end(start: Long): Long? {
        val timestamp = packets[start]?.timestamp ?: return null
        var seq = start
        while (true) {
            val stored = packets[seq] ?: return null
            if (stored.timestamp != timestamp) return if (seq > start) seq - 1 else null
            if (stored.marker) return seq
            seq += 1
        }
    }

    // forgets everything up to [seq], which counts as done
    private fun drop(seq: Long) {
        packets.headMap(seq, true).clear()
        missing.headMap(seq, true).clear()
        padding.removeIf { it <= seq }
        lastEnd = maxOf(lastEnd, seq)
    }

    private fun extend(sequence: Int): Long {
        if (highest < 0) return sequence.toLong() + ROLL
        val base = highest and 0xffff.inv().toLong()
        var candidate = base or sequence.toLong()
        if (candidate < highest - 0x8000) candidate += 0x10000 else if (candidate > highest + 0x8000) candidate -= 0x10000
        return candidate
    }

    private fun format(codec: VideoCodec) = formats.getOrPut(codec) { PayloadFormat.of(codec) }

    companion object {
        const val NACK_INTERVAL = 100L
        const val NACK_TRIES = 10
        const val GIVE_UP = 1_000L
        const val KEY_FRAME_INTERVAL = 1_000L
        private const val MAX_MISSING = 1_000
        private const val MAX_PACKETS = 3_000
        private const val NEVER = Long.MIN_VALUE / 4

        // extended sequences start a cycle in, so a stream that begins near the wrap never goes negative
        private const val ROLL = 0x10000L
    }
}
