package cn.ellerotta.ktcalls.android

import android.media.MediaCodec
import android.media.MediaFormat
import cn.ellerotta.ktcalls.audio.AudioFormat
import cn.ellerotta.ktcalls.audio.OpusCodecs
import cn.ellerotta.ktcalls.audio.OpusDecoder
import cn.ellerotta.ktcalls.audio.OpusEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * opus through the platform's codecs (`MediaCodec` "audio/opus": android's own libopus, decoder and encoder since
 * android 10), synchronous, one 20 ms frame at a time. the encoder's codec config output (its opus head) is skipped;
 * the decoder is given an opus head for one channel without pre-skip, so each packet decodes to its own frame
 */
class MediaCodecOpus : OpusCodecs {
    override fun encoder(bitrate: Int): OpusEncoder = Encoder(bitrate)

    override fun decoder(): OpusDecoder = Decoder()

    private class Encoder(bitrate: Int) : OpusEncoder {
        private val codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
        private val info = MediaCodec.BufferInfo()
        private var pts = 0L

        init {
            val format = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, AudioFormat.SAMPLE_RATE, 1)
            format.setInteger(MediaFormat.KEY_BIT_RATE, bitrate)
            format.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, AudioFormat.FRAME_SAMPLES * 2 * 4)
            codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            codec.start()
        }

        override fun encode(pcm: ShortArray): List<ByteArray> {
            val index = codec.dequeueInputBuffer(TIMEOUT_US)
            if (index >= 0) {
                val input = codec.getInputBuffer(index)!!
                input.clear()
                input.order(ByteOrder.LITTLE_ENDIAN).asShortBuffer().put(pcm)
                codec.queueInputBuffer(index, 0, pcm.size * 2, pts, 0)
                pts += pcm.size * 1_000_000L / AudioFormat.SAMPLE_RATE
            }
            val out = ArrayList<ByteArray>()
            while (true) {
                val outIndex = codec.dequeueOutputBuffer(info, 0)
                if (outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) continue
                if (outIndex < 0) break
                val buffer = codec.getOutputBuffer(outIndex)
                if (buffer != null && info.size > 0 && info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG == 0) {
                    buffer.position(info.offset)
                    out += ByteArray(info.size).also { buffer.get(it) }
                }
                codec.releaseOutputBuffer(outIndex, false)
            }
            return out
        }

        override fun release() {
            runCatching { codec.stop() }
            codec.release()
        }
    }

    private class Decoder : OpusDecoder {
        private val codec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
        private val info = MediaCodec.BufferInfo()
        private var pts = 0L

        init {
            val format = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, AudioFormat.SAMPLE_RATE, 1)
            format.setByteBuffer("csd-0", ByteBuffer.wrap(opusHead()))
            format.setByteBuffer("csd-1", nanos(0))
            format.setByteBuffer("csd-2", nanos(SEEK_PREROLL_NS))
            codec.configure(format, null, null, 0)
            codec.start()
        }

        override fun decode(packet: ByteArray): ShortArray {
            val index = codec.dequeueInputBuffer(TIMEOUT_US)
            if (index < 0) return ShortArray(0)
            val input = codec.getInputBuffer(index)!!
            input.clear()
            input.put(packet)
            codec.queueInputBuffer(index, 0, packet.size, pts, 0)
            pts += 20_000
            // the format change before the first frame is no frame: the frame follows it
            var outIndex = codec.dequeueOutputBuffer(info, TIMEOUT_US)
            while (outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) outIndex = codec.dequeueOutputBuffer(info, TIMEOUT_US)
            if (outIndex < 0) return ShortArray(0)
            val buffer = codec.getOutputBuffer(outIndex)
            val pcm = if (buffer != null && info.size > 0) {
                buffer.position(info.offset)
                buffer.limit(info.offset + info.size)
                val shorts = buffer.order(ByteOrder.LITTLE_ENDIAN).asShortBuffer()
                ShortArray(shorts.remaining()).also { shorts.get(it) }
            } else {
                ShortArray(0)
            }
            codec.releaseOutputBuffer(outIndex, false)
            return pcm
        }

        override fun release() {
            runCatching { codec.stop() }
            codec.release()
        }

        // rfc 7845 5.1: version 1, one channel, no pre-skip, 48 khz, no gain, mapping family 0
        private fun opusHead(): ByteArray = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN)
            .put("OpusHead".toByteArray()).put(1).put(1).putShort(0).putInt(AudioFormat.SAMPLE_RATE).putShort(0).put(0)
            .array()

        private fun nanos(value: Long): ByteBuffer = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).apply { flip() }
    }

    private companion object {
        const val TIMEOUT_US = 10_000L
        const val SEEK_PREROLL_NS = 80_000_000L
    }
}
