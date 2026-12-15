package cn.ellerotta.ktcalls.android

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.view.Surface
import cn.ellerotta.ktcalls.video.EncodedFrame
import cn.ellerotta.ktcalls.video.H264Payload
import cn.ellerotta.ktcalls.video.VideoCodec
import cn.ellerotta.ktcalls.video.VideoCodecs
import cn.ellerotta.ktcalls.video.VideoDecoder
import cn.ellerotta.ktcalls.video.VideoEncoder
import java.util.ArrayDeque

/**
 * a call's video on the platform's codecs (`MediaCodec`, asynchronous, each on a thread of its own): the encoder takes
 * the camera's frames through the [input] the app sets, the decoder draws onto the surface the app gives
 * ([setSurface]) and waits for a key frame without one. hardware codecs first; a software one (the platform's own vp8)
 * encodes at a smaller size. with [repeatFrameUs] the encoder sends its last frame again after that long without a new one
 * (a shared screen that stands still)
 */
internal class AndroidVideoCodecs(private val repeatFrameUs: Long = 0) : VideoCodecs {
    private val lock = Any()
    private var surface: Surface? = null
    private val decoders = ArrayList<Decoder>()
    private val encoders = ArrayList<Encoder>()

    /** the camera's frames, null while it is off; encoders move to a new one */
    var input: VideoInput? = null
        set(value) {
            val moved = synchronized(lock) {
                field = value
                encoders.toList()
            }
            moved.forEach { it.moveTo(value) }
        }

    fun setSurface(surface: Surface?) {
        val current = synchronized(lock) {
            this.surface = surface
            decoders.toList()
        }
        current.forEach { it.setSurface(surface) }
    }

    fun release() {
        val all = synchronized(lock) { (encoders + decoders).also { encoders.clear(); decoders.clear() } }
        all.forEach {
            when (it) {
                is Encoder -> it.release()
                is Decoder -> it.release()
            }
        }
    }

    override fun encoder(codec: VideoCodec, bitrate: Int, onFrame: (EncodedFrame) -> Unit): VideoEncoder? {
        val info = codecInfo(mimeOf(codec), encoder = true) ?: return null
        val encoder = Encoder(codec, info, bitrate, onFrame)
        synchronized(lock) { encoders += encoder }
        encoder.moveTo(synchronized(lock) { input })
        return encoder
    }

    override fun decoder(codec: VideoCodec, listener: VideoDecoder.Listener): VideoDecoder? {
        val info = codecInfo(mimeOf(codec), encoder = false) ?: return null
        val decoder = Decoder(codec, info, listener)
        synchronized(lock) { decoders += decoder }
        decoder.setSurface(synchronized(lock) { surface })
        return decoder
    }

    private inner class Encoder(private val codec: VideoCodec, private val info: MediaCodecInfo, bitrate: Int, private val onFrame: (EncodedFrame) -> Unit) : VideoEncoder {
        private val thread = HandlerThread("ktcalls-video-encoder").apply { start() }
        private val handler = Handler(thread.looper)
        private var media: MediaCodec? = null
        private var inputSurface: Surface? = null
        private var attached: VideoInput? = null
        private var config: ByteArray? = null
        private var bitrate = bitrate
        private var size: Pair<Int, Int>? = null
        @Volatile private var released = false

        // a codec of the input's aspect, as large as the encoder does in real time
        fun moveTo(input: VideoInput?) = handler.post {
            if (released) return@post
            attached?.detach()
            attached = input
            if (input == null) return@post
            val wanted = sizeFor(input.width, input.height, info, mimeOf(codec))
            if (media == null || wanted != size) start(wanted)
            inputSurface?.let { input.attach(it, wanted.first, wanted.second) }
        }

        private fun start(wanted: Pair<Int, Int>) {
            stopCodec()
            val mime = mimeOf(codec)
            val format = MediaFormat.createVideoFormat(mime, wanted.first, wanted.second)
            format.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
            format.setInteger(MediaFormat.KEY_BIT_RATE, bitrate)
            format.setInteger(MediaFormat.KEY_FRAME_RATE, FPS)
            format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, KEY_FRAME_SECONDS)
            format.setInteger(MediaFormat.KEY_PRIORITY, 0)
            if (repeatFrameUs > 0) format.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, repeatFrameUs)
            val capabilities = info.getCapabilitiesForType(mime)
            if (capabilities.encoderCapabilities?.isBitrateModeSupported(MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR) == true) {
                format.setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR)
            }
            if (codec == VideoCodec.H264) {
                val profiles = capabilities.profileLevels.map { it.profile }
                val profile = if (MediaCodecInfo.CodecProfileLevel.AVCProfileConstrainedBaseline in profiles) {
                    MediaCodecInfo.CodecProfileLevel.AVCProfileConstrainedBaseline
                } else {
                    MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline
                }
                format.setInteger(MediaFormat.KEY_PROFILE, profile)
                format.setInteger(MediaFormat.KEY_PREPEND_HEADER_TO_SYNC_FRAMES, 1)
            }
            val created = MediaCodec.createByCodecName(info.name)
            created.setCallback(callback, handler)
            created.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            inputSurface = created.createInputSurface()
            created.start()
            media = created
            size = wanted
        }

        private val callback = object : MediaCodec.Callback() {
            override fun onInputBufferAvailable(codec: MediaCodec, index: Int) = Unit

            override fun onOutputBufferAvailable(codec: MediaCodec, index: Int, info: MediaCodec.BufferInfo) {
                if (codec !== media) return
                val buffer = codec.getOutputBuffer(index)
                val bytes = if (buffer != null && info.size > 0) {
                    buffer.position(info.offset)
                    ByteArray(info.size).also { buffer.get(it) }
                } else {
                    null
                }
                codec.releaseOutputBuffer(index, false)
                if (bytes == null || released) return
                if (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0) {
                    config = bytes
                    return
                }
                val key = info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME != 0
                // a key frame some encoders send without the parameter sets they gave once as codec config
                val data = if (key && this@Encoder.codec == VideoCodec.H264 && !H264Payload.hasSps(bytes)) (config ?: ByteArray(0)) + bytes else bytes
                onFrame(EncodedFrame(data, key, info.presentationTimeUs, attached?.frameRotation ?: 0))
            }

            override fun onError(codec: MediaCodec, e: MediaCodec.CodecException) {
                if (codec !== media || released) return
                // a new codec, its first frame a key frame
                val input = attached
                size = null
                moveTo(input)
            }

            override fun onOutputFormatChanged(codec: MediaCodec, format: MediaFormat) = Unit
        }

        override fun requestKeyFrame() {
            handler.post { runCatching { media?.setParameters(Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0) }) } }
        }

        override fun setBitrate(bps: Int) {
            handler.post {
                bitrate = bps
                runCatching { media?.setParameters(Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, bps) }) }
            }
        }

        override fun release() {
            released = true
            synchronized(lock) { encoders -= this }
            handler.post {
                attached?.detach()
                attached = null
                stopCodec()
                thread.quitSafely()
            }
        }

        private fun stopCodec() {
            attached?.detach()
            media?.let { runCatching { it.stop() }; it.release() }
            media = null
            inputSurface?.release()
            inputSurface = null
            size = null
        }
    }

    private inner class Decoder(private val codec: VideoCodec, private val info: MediaCodecInfo, private val listener: VideoDecoder.Listener) : VideoDecoder {
        private val thread = HandlerThread("ktcalls-video-decoder").apply { start() }
        private val handler = Handler(thread.looper)
        private var media: MediaCodec? = null
        private var surface: Surface? = null
        private val frames = ArrayDeque<EncodedFrame>()
        private val free = ArrayDeque<Int>()
        private var awaitingKey = true
        private var size: Pair<Int, Int>? = null
        @Volatile private var released = false

        fun setSurface(next: Surface?) = handler.post {
            if (released) return@post
            surface = next
            val current = media
            if (current == null) {
                // frames dropped while nothing showed them: the next one to decode must be a key frame, asked for now
                if (next != null && awaitingKey) listener.onKeyFrameNeeded()
                return@post
            }
            if (next != null && runCatching { current.setOutputSurface(next) }.isSuccess) return@post
            // without a surface, or one the codec cannot move to: a new codec from the next key frame
            stopCodec()
            if (next != null) listener.onKeyFrameNeeded()
        }

        override fun decode(frame: EncodedFrame) {
            handler.post {
                if (released) return@post
                if (surface == null) {
                    awaitingKey = true
                    return@post
                }
                if (awaitingKey && !frame.keyFrame) return@post listener.onKeyFrameNeeded()
                if (media == null && !startCodec()) return@post
                awaitingKey = false
                frames += frame
                if (frames.size > MAX_QUEUED) {
                    frames.clear()
                    awaitingKey = true
                    listener.onKeyFrameNeeded()
                    return@post
                }
                feed()
            }
        }

        private fun startCodec(): Boolean {
            val target = surface ?: return false
            return runCatching {
                val format = MediaFormat.createVideoFormat(mimeOf(codec), DEFAULT_WIDTH, DEFAULT_HEIGHT)
                format.setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                format.setInteger(MediaFormat.KEY_PRIORITY, 0)
                val created = MediaCodec.createByCodecName(info.name)
                created.setCallback(callback, handler)
                created.configure(format, target, null, 0)
                created.start()
                media = created
            }.isSuccess
        }

        private fun feed() {
            val current = media ?: return
            while (frames.isNotEmpty() && free.isNotEmpty()) {
                val index = free.poll()!!
                val frame = frames.poll()!!
                val buffer = current.getInputBuffer(index) ?: continue
                buffer.clear()
                if (frame.data.size > buffer.capacity()) {
                    current.queueInputBuffer(index, 0, 0, frame.timeUs, 0)
                    awaitingKey = true
                    listener.onKeyFrameNeeded()
                    continue
                }
                buffer.put(frame.data)
                current.queueInputBuffer(index, 0, frame.data.size, frame.timeUs, if (frame.keyFrame) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0)
            }
        }

        private val callback = object : MediaCodec.Callback() {
            override fun onInputBufferAvailable(codec: MediaCodec, index: Int) {
                if (codec !== media) return
                free += index
                feed()
            }

            override fun onOutputBufferAvailable(codec: MediaCodec, index: Int, info: MediaCodec.BufferInfo) {
                if (codec !== media) return
                codec.releaseOutputBuffer(index, info.size > 0)
            }

            override fun onOutputFormatChanged(codec: MediaCodec, format: MediaFormat) {
                if (codec !== media) return
                val width = if (format.containsKey("crop-right")) format.getInteger("crop-right") - format.getInteger("crop-left") + 1 else format.getInteger(MediaFormat.KEY_WIDTH)
                val height = if (format.containsKey("crop-bottom")) format.getInteger("crop-bottom") - format.getInteger("crop-top") + 1 else format.getInteger(MediaFormat.KEY_HEIGHT)
                if (size == width to height) return
                size = width to height
                listener.onSize(width, height)
            }

            override fun onError(codec: MediaCodec, e: MediaCodec.CodecException) {
                if (codec !== media) return
                stopCodec()
                listener.onKeyFrameNeeded()
            }
        }

        private fun stopCodec() {
            media?.let { runCatching { it.stop() }; it.release() }
            media = null
            frames.clear()
            free.clear()
            awaitingKey = true
        }

        override fun release() {
            released = true
            synchronized(lock) { decoders -= this }
            handler.post {
                stopCodec()
                thread.quitSafely()
            }
        }
    }

    private companion object {
        const val FPS = 30
        const val KEY_FRAME_SECONDS = 20
        const val MAX_QUEUED = 30
        const val DEFAULT_WIDTH = 1280
        const val DEFAULT_HEIGHT = 720

        // the largest side a hardware encoder makes, and a software one
        const val HARDWARE_SIDE = 1280
        const val SOFTWARE_SIDE = 640

        fun mimeOf(codec: VideoCodec) = when (codec) {
            VideoCodec.H264 -> MediaFormat.MIMETYPE_VIDEO_AVC
            VideoCodec.VP8 -> MediaFormat.MIMETYPE_VIDEO_VP8
        }

        /** the platform's codec of [mime], a hardware one first */
        fun codecInfo(mime: String, encoder: Boolean): MediaCodecInfo? = MediaCodecList(MediaCodecList.REGULAR_CODECS).codecInfos
            .filter { it.isEncoder == encoder && !it.isAlias && it.supportedTypes.any { type -> type.equals(mime, ignoreCase = true) } }
            .sortedByDescending { it.isHardwareAccelerated }
            .firstOrNull()

        /** the capture size scaled down to what [info] encodes in real time, in even numbers */
        fun sizeFor(width: Int, height: Int, info: MediaCodecInfo, mime: String): Pair<Int, Int> {
            val side = if (info.isHardwareAccelerated) HARDWARE_SIDE else SOFTWARE_SIDE
            val scale = minOf(1.0, side.toDouble() / maxOf(width, height))
            var w = (width * scale).toInt() and 1.inv()
            var h = (height * scale).toInt() and 1.inv()
            val video = info.getCapabilitiesForType(mime).videoCapabilities
            while (video != null && !video.isSizeSupported(w, h) && w > 160) {
                w = (w * 3 / 4) and 1.inv()
                h = (h * 3 / 4) and 1.inv()
            }
            return w to h
        }
    }
}
