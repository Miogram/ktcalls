package cn.ellerotta.ktcalls.audio

/** the call's sound format: 48 khz mono 16 bit pcm in frames of 20 ms */
object AudioFormat {
    const val SAMPLE_RATE = 48_000
    const val FRAME_SAMPLES = 960
}

/** an opus encoder; [encode] takes 20 ms of pcm and gives the packets ready by then (none while the codec fills up) */
interface OpusEncoder {
    fun encode(pcm: ShortArray): List<ByteArray>
    fun release()
}

/** an opus decoder; [decode] gives the pcm of one packet, empty when the codec has nothing */
interface OpusDecoder {
    fun decode(packet: ByteArray): ShortArray
    fun release()
}

/** where a call's opus codecs come from: the platform's on a device, a fake in jvm tests */
interface OpusCodecs {
    fun encoder(bitrate: Int): OpusEncoder
    fun decoder(): OpusDecoder
}

/**
 * the microphone and the speaker of a call: [start] calls [capture] with each 20 ms frame recorded (on the capture
 * thread) and asks [playout] for each 20 ms frame to play (on the playout thread), until [stop]
 */
interface AudioDevice {
    fun start(capture: (ShortArray) -> Unit, playout: () -> ShortArray)
    fun stop()
}

/**
 * the concealment of a lost frame when the decoder has none of its own: the last frame again, fading by half each
 * time, silence after three
 */
class Concealer {
    private var last = ShortArray(AudioFormat.FRAME_SAMPLES)
    private var run = 0

    fun decoded(pcm: ShortArray): ShortArray {
        if (pcm.isNotEmpty()) last = pcm
        run = 0
        return pcm
    }

    fun conceal(): ShortArray {
        run += 1
        if (run > MAX_RUN) return ShortArray(AudioFormat.FRAME_SAMPLES)
        val shift = run
        return ShortArray(last.size) { (last[it].toInt() shr shift).toShort() }
    }

    private companion object {
        const val MAX_RUN = 3
    }
}
