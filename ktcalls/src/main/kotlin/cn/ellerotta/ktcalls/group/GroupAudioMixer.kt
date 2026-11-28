package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.audio.AudioFormat
import cn.ellerotta.ktcalls.audio.Concealer
import cn.ellerotta.ktcalls.audio.OpusCodecs
import cn.ellerotta.ktcalls.audio.OpusDecoder
import cn.ellerotta.ktcalls.audio.OpusPacket
import cn.ellerotta.ktcalls.rtp.AudioLevel
import cn.ellerotta.ktcalls.rtp.JitterBuffer
import cn.ellerotta.ktcalls.rtp.RtpPacket
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.log10
import kotlin.math.sqrt

/**
 * the incoming audio of a group call: a jitter buffer, an opus decoder and a concealer per ssrc, made on its first
 * packet and freed after [RELEASE_AFTER] without one, mixed into one frame with each participant's gain. [receive],
 * [setSources], [takeLevels], [sweep] and [release] run on the call's loop, [mix] on the playout thread
 */
internal class GroupAudioMixer(private val codecs: OpusCodecs, private val onUnknownSource: (Long) -> Unit) {
    private class Stream(val decoder: OpusDecoder?) {
        val jitter = JitterBuffer(AudioFormat.SAMPLE_RATE, durationOf = OpusPacket::samples)
        val concealer = Concealer()
        var pending = ShortArray(0)
        var pendingAt = 0
        var released = false
        var lastPacketAt = 0L
        var level = -1f
        var voice = false
    }

    private val streams = ConcurrentHashMap<Long, Stream>()
    @Volatile private var gains = emptyMap<Long, Float>()
    private val reported = HashSet<Long>()

    /** the ssrcs with a stream now */
    val active: Set<Long> get() = streams.keys.toSet()

    /** the participants' ssrcs with their gain, 1 for 100 % up to 2 */
    fun setSources(sources: Map<Long, Float>) {
        gains = sources.mapValues { it.value.coerceIn(0f, MAX_GAIN) }
    }

    fun receive(packet: RtpPacket, now: Long) {
        val ssrc = packet.ssrc.toLong() and 0xffffffffL
        val stream = streams.getOrPut(ssrc) {
            if (ssrc !in gains && reported.add(ssrc)) onUnknownSource(ssrc)
            Stream(runCatching { codecs.decoder() }.getOrNull())
        }
        stream.lastPacketAt = now
        stream.jitter.put(packet, now)
        AudioLevel.of(packet)?.let { level ->
            // tgcalls' mapping: 0 dbov is 1, 127 (silence) is 0
            stream.level = maxOf(stream.level, 1f - level.level / 127f)
            stream.voice = stream.voice || level.voice
        }
    }

    /** the highest level and whether there was voice per ssrc since the last call, for ssrcs that sent a level */
    fun takeLevels(): List<GroupCall.Level> = streams.mapNotNull { (ssrc, stream) ->
        if (stream.level < 0f) return@mapNotNull null
        GroupCall.Level(ssrc, stream.level, stream.voice).also {
            stream.level = -1f
            stream.voice = false
        }
    }

    /** frees the streams silent for [RELEASE_AFTER] */
    fun sweep(now: Long) {
        streams.entries.filter { now - it.value.lastPacketAt >= RELEASE_AFTER }.forEach { (ssrc, stream) ->
            streams.remove(ssrc)
            free(stream)
        }
    }

    /** the next 20 ms of every stream, each with its gain, summed with saturation */
    fun mix(now: Long): ShortArray {
        val gains = gains
        val sum = IntArray(AudioFormat.FRAME_SAMPLES)
        for ((ssrc, stream) in streams) {
            val gain = gains[ssrc] ?: 1f
            synchronized(stream) {
                if (stream.released) return@synchronized
                if (stream.pendingAt >= stream.pending.size) {
                    stream.pending = next(stream, now)
                    stream.pendingAt = 0
                }
                val pending = stream.pending
                val count = minOf(AudioFormat.FRAME_SAMPLES, pending.size - stream.pendingAt)
                for (i in 0 until count) sum[i] += (pending[stream.pendingAt + i] * gain).toInt()
                stream.pendingAt += AudioFormat.FRAME_SAMPLES
            }
        }
        return ShortArray(sum.size) { sum[it].coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt()).toShort() }
    }

    fun release() {
        streams.values.forEach(::free)
        streams.clear()
    }

    // a decoded packet, a concealed frame or silence; a packet of 40 ms or more plays over several frames
    private fun next(stream: Stream, now: Long): ShortArray = when (val next = stream.jitter.poll(now)) {
        is JitterBuffer.Playout.Packet -> {
            val pcm = runCatching { stream.decoder?.decode(next.payload) }.getOrNull() ?: ShortArray(0)
            if (pcm.isEmpty()) stream.concealer.conceal() else stream.concealer.decoded(pcm)
        }
        JitterBuffer.Playout.Conceal -> stream.concealer.conceal()
        JitterBuffer.Playout.Silence -> ShortArray(AudioFormat.FRAME_SAMPLES)
    }

    private fun free(stream: Stream) {
        synchronized(stream) {
            if (stream.released) return
            stream.released = true
            runCatching { stream.decoder?.release() }
        }
    }

    companion object {
        const val RELEASE_AFTER = 5_000L
        private const val MAX_GAIN = 2f
        private const val VOICE_LEVEL = 45
        private const val VOICE_HOLD = 10

        /** the level of a frame in -dbov from its rms (rfc 6464), 0 at full scale and 127 for silence */
        fun dbov(pcm: ShortArray): Int {
            if (pcm.isEmpty()) return 127
            var energy = 0.0
            for (sample in pcm) energy += sample.toDouble() * sample
            val rms = sqrt(energy / pcm.size)
            if (rms < 1.0) return 127
            return (-20 * log10(rms / 32767)).toInt().coerceIn(0, 127)
        }
    }

    /** a plain energy voice detector: a frame above -45 dbov is voice, and the 200 ms after it too */
    class VoiceDetector {
        private var hold = 0

        fun voice(dbov: Int): Boolean {
            if (dbov <= VOICE_LEVEL) hold = VOICE_HOLD else if (hold > 0) hold -= 1
            return hold > 0
        }
    }
}
