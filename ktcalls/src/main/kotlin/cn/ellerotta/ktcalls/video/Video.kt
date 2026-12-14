package cn.ellerotta.ktcalls.video

/** a video codec this engine negotiates, by its sdp name; both run on a 90 khz rtp clock */
enum class VideoCodec(val sdpName: String) {
    H264("H264"),
    VP8("VP8"),
    ;

    companion object {
        const val CLOCK_RATE = 90_000

        fun of(name: String): VideoCodec? = entries.firstOrNull { it.sdpName.equals(name, ignoreCase = true) }
    }
}

/** whether a side's camera sends (tgcalls' media state `videoState`): off, on, or on but paused (the app in the background) */
enum class VideoState(val json: String) {
    Inactive("inactive"),
    Active("active"),
    Suspended("suspended"),
    ;

    companion object {
        fun of(json: String?): VideoState = entries.firstOrNull { it.json == json } ?: Inactive
    }
}

/**
 * one encoded picture: [data] as the codec writes it (h.264 in annex b, a vp8 frame), whether it is a key frame, its
 * capture time in µs on the call's clock and the clockwise [rotation] in degrees that shows it upright
 */
class EncodedFrame(val data: ByteArray, val keyFrame: Boolean, val timeUs: Long, val rotation: Int = 0)

/** a video encoder fed by the camera; its frames go to the callback it was made with, on any thread */
interface VideoEncoder {
    fun requestKeyFrame()
    fun setBitrate(bps: Int)
    fun release()
}

/** a video decoder; [decode] takes whole frames in order, the first a key frame */
interface VideoDecoder {
    interface Listener {
        /** the decoded picture's size, once known and on every change; any thread */
        fun onSize(width: Int, height: Int)

        /** the decoder lost its place (an error, or no surface to draw on) and needs a key frame; any thread */
        fun onKeyFrameNeeded()
    }

    fun decode(frame: EncodedFrame)
    fun release()
}

/** where a call's video codecs come from: the platform's on a device, fakes in jvm tests */
interface VideoCodecs {
    /** an encoder of [codec] starting at [bitrate] that hands each frame to [onFrame]; null when the device has none */
    fun encoder(codec: VideoCodec, bitrate: Int, onFrame: (EncodedFrame) -> Unit): VideoEncoder?

    /** a decoder of [codec]; null when the device has none */
    fun decoder(codec: VideoCodec, listener: VideoDecoder.Listener): VideoDecoder?

    /** no video at all: a voice-only engine */
    object None : VideoCodecs {
        override fun encoder(codec: VideoCodec, bitrate: Int, onFrame: (EncodedFrame) -> Unit): VideoEncoder? = null

        override fun decoder(codec: VideoCodec, listener: VideoDecoder.Listener): VideoDecoder? = null
    }
}

/** the coordination of video orientation (3gpp ts 26.114 7.4.5, `urn:3gpp:video-orientation`): one byte, the rotation in its low two bits */
object VideoOrientation {
    const val URI = "urn:3gpp:video-orientation"

    fun encode(rotation: Int): Byte = ((((rotation % 360) + 360) % 360) / 90 and 0x03).toByte()

    fun decode(data: ByteArray): Int = if (data.isEmpty()) 0 else (data[0].toInt() and 0x03) * 90
}
