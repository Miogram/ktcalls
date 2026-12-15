package cn.ellerotta.ktcalls.stream

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaDataSource
import android.media.MediaExtractor
import android.media.MediaFormat
import android.os.Build
import android.os.Process
import android.view.Surface
import cn.ellerotta.ktcalls.audio.OpusPacket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.TreeMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * plays a live stream's downloaded parts in timestamp order on one decoding thread: the platform's `MediaExtractor`
 * over the part's bytes, `MediaCodec` for its first audio track, one media `AudioTrack`. the channels of an ogg part
 * are participants, so they are mixed to mono; a unified part keeps mono or stereo. an ogg part the extractor cannot
 * open (multichannel opus) is read with [OggOpus] and fed to an "audio/opus" decoder. with a surface
 * ([setVideoSurface]) the video of the unified parts and of stream mode's video parts ([enqueueVideo]) shows on it by
 * the sound's clock ([StreamVideo]). only the parsers ([BroadcastPart], [OggOpus]) and the clock ([StreamClock]) are
 * unit tested on the jvm; demuxing, decoding and playback were not run here
 */
class StreamPlayer(private val context: Context, private val listener: Listener) {
    /** what the player tells, from its own thread; [onError] comes once for a run of parts that could not be played */
    interface Listener {
        fun onPlaying(playing: Boolean)
        fun onError(reason: String)

        /** the video's size as it shows, turned as it was filmed; again whenever it changes */
        fun onVideoSize(width: Int, height: Int) {}
    }

    private class Part(val timestampMs: Long, val data: ByteArray, val unified: Boolean)

    private interface Samples {
        val timeUs: Long

        /** puts the next sample into [buffer] and gives its size, -1 at the end */
        fun read(buffer: ByteBuffer): Int
    }

    private val lock = ReentrantLock()
    private val changed = lock.newCondition()
    private val queue = TreeMap<Long, Part>()
    private var newestMs = Long.MIN_VALUE
    private var takenMs = Long.MIN_VALUE
    @Volatile private var running = true
    @Volatile private var track: AudioTrack? = null
    @Volatile private var writtenFrames = 0L
    @Volatile private var partMs = SEGMENT_MS
    @Volatile private var currentLeftMs = 0L
    private var partFrames = 0L
    private var playing = false
    private var failing = false
    private val clock = StreamClock()
    @Volatile private var currentPartMs = 0L
    private val video = StreamVideo(::heardMs, { width, height -> listener.onVideoSize(width, height) }, { listener.onError(it) })
    private val thread = Thread(::loop, "ktcalls-stream").apply { start() }

    /** a downloaded part: [unified] true for an rtmp part (header + container), false for a stream-mode "ogg" audio part */
    fun enqueue(timestampMs: Long, data: ByteArray, unified: Boolean) {
        lock.withLock {
            if (!running || timestampMs <= takenMs) return
            queue[timestampMs] = Part(timestampMs, data, unified)
            newestMs = maxOf(newestMs, timestampMs)
            while (queue.firstKey() < newestMs - MAX_LAG_MS) queue.pollFirstEntry()
            changed.signal()
        }
        if (unified) video.enqueue(timestampMs, data)
    }

    /** where the video shows, null for none: without one no video is decoded */
    fun setVideoSurface(surface: Surface?) = video.setSurface(surface)

    /** stream mode's video part of one channel at [timestampMs] (header + container), shown with the sound of that time */
    fun enqueueVideo(timestampMs: Long, data: ByteArray) = video.enqueue(timestampMs, data)

    /**
     * audio queued and not yet played: the parts waiting (each as long as the last one played), the rest of the
     * current part and what the track holds
     */
    val bufferedMs: Long
        get() {
            val queued = lock.withLock { if (queue.isEmpty()) 0L else queue.lastKey() - queue.firstKey() + partMs }
            val t = track ?: return queued + currentLeftMs
            return queued + currentLeftMs + maxOf(0, pendingFrames()) * 1000L / t.sampleRate
        }

    fun stop() {
        lock.withLock {
            running = false
            queue.clear()
            changed.signalAll()
        }
        video.stop()
        if (Thread.currentThread() !== thread) thread.join(STOP_WAIT_MS)
    }

    private fun loop() {
        Process.setThreadPriority(Process.THREAD_PRIORITY_AUDIO)
        try {
            while (running) {
                val part = lock.withLock {
                    if (queue.isEmpty()) {
                        changed.await(POLL_MS, TimeUnit.MILLISECONDS)
                        null
                    } else {
                        queue.pollFirstEntry()!!.value.also { takenMs = it.timestampMs }
                    }
                }
                if (part != null) {
                    play(part)
                } else if (playing && pendingFrames() <= 0) {
                    setPlaying(false)
                }
            }
        } finally {
            track?.let { runCatching { it.stop() }; it.release() }
            track = null
        }
    }

    private fun play(part: Part) {
        partFrames = 0
        currentPartMs = part.timestampMs
        currentLeftMs = partMs
        val failure = try {
            decode(part)
        } catch (e: Exception) {
            e.toString()
        }
        currentLeftMs = 0
        if (failure == null) {
            failing = false
            val rate = track?.sampleRate ?: 0
            if (partFrames > 0 && rate > 0) partMs = partFrames * 1000 / rate
        } else if (running) {
            if (!failing) listener.onError("part ${part.timestampMs}: $failure")
            failing = true
        }
    }

    /** null when the part was played, else why not */
    private fun decode(part: Part): String? {
        if (part.unified) {
            val broadcast = BroadcastPart.parse(part.data) ?: return "no unified part header"
            return extract(broadcast.media, mixToMono = false)
        }
        val failure = extract(part.data, mixToMono = true) ?: return null
        // once some of it played, trying again would repeat that audio
        if (partFrames > 0) return failure
        return decodeOgg(part.data)
    }

    private fun extract(bytes: ByteArray, mixToMono: Boolean): String? {
        val extractor = MediaExtractor()
        try {
            extractor.setDataSource(BytesSource(bytes))
            val index = (0 until extractor.trackCount).firstOrNull {
                extractor.getTrackFormat(it).getString(MediaFormat.KEY_MIME)?.startsWith("audio/") == true
            } ?: return "no audio track"
            extractor.selectTrack(index)
            val samples = object : Samples {
                override var timeUs = 0L

                override fun read(buffer: ByteBuffer): Int {
                    val size = extractor.readSampleData(buffer, 0)
                    if (size < 0) return -1
                    timeUs = extractor.sampleTime
                    extractor.advance()
                    return size
                }
            }
            return runCodec(extractor.getTrackFormat(index), mixToMono, samples)
        } catch (e: Exception) {
            return e.toString()
        } finally {
            extractor.release()
        }
    }

    private fun decodeOgg(data: ByteArray): String? {
        val ogg = OggOpus.parse(data) ?: return "not an ogg opus stream"
        if (ogg.packets.isEmpty()) return "no opus packets"
        val head = ogg.head.bytes.copyOf()
        // android's opus decoder knows mapping families 0 and 1; discrete channels are read as family 1, which only
        // names speaker positions, and every channel is mixed to mono anyway
        if (ogg.head.mappingFamily > 1 && ogg.head.channels <= 8) head[18] = 1
        val format = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, OPUS_RATE, ogg.head.channels)
        format.setByteBuffer("csd-0", ByteBuffer.wrap(head))
        format.setByteBuffer("csd-1", nanos(0))
        format.setByteBuffer("csd-2", nanos(0))
        format.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, ogg.packets.maxOf { it.size })
        val samples = object : Samples {
            private var next = 0
            private var position = 0L
            override var timeUs = 0L

            override fun read(buffer: ByteBuffer): Int {
                val packet = ogg.packets.getOrNull(next++) ?: return -1
                buffer.put(packet)
                timeUs = position * 1_000_000 / OPUS_RATE
                position += OpusPacket.samples(packet)
                return packet.size
            }
        }
        return try {
            runCodec(format, mixToMono = true, samples)
        } catch (e: Exception) {
            e.toString()
        }
    }

    private fun runCodec(format: MediaFormat, mixToMono: Boolean, samples: Samples): String? {
        val codec = MediaCodec.createDecoderByType(format.getString(MediaFormat.KEY_MIME)!!)
        try {
            codec.configure(format, null, null, 0)
            codec.start()
            var rate = format.getInteger(MediaFormat.KEY_SAMPLE_RATE)
            var channels = format.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
            var float = false
            val info = MediaCodec.BufferInfo()
            var inputDone = false
            var idle = 0
            while (running) {
                if (!inputDone) {
                    val index = codec.dequeueInputBuffer(TIMEOUT_US)
                    if (index >= 0) {
                        val input = codec.getInputBuffer(index)!!
                        input.clear()
                        val size = samples.read(input)
                        if (size < 0) {
                            codec.queueInputBuffer(index, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
                            inputDone = true
                        } else {
                            codec.queueInputBuffer(index, 0, size, samples.timeUs, 0)
                        }
                    }
                }
                val out = codec.dequeueOutputBuffer(info, TIMEOUT_US)
                if (out == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                    val output = codec.outputFormat
                    rate = output.getInteger(MediaFormat.KEY_SAMPLE_RATE)
                    channels = output.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
                    float = output.containsKey(MediaFormat.KEY_PCM_ENCODING) &&
                        output.getInteger(MediaFormat.KEY_PCM_ENCODING) == AudioFormat.ENCODING_PCM_FLOAT
                } else if (out >= 0) {
                    idle = 0
                    val buffer = codec.getOutputBuffer(out)
                    if (buffer != null && info.size > 0) {
                        buffer.position(info.offset)
                        buffer.limit(info.offset + info.size)
                        output(pcm(buffer, float), rate, channels, mixToMono)
                    }
                    codec.releaseOutputBuffer(out, false)
                    if (info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0) return null
                } else if (inputDone && ++idle > MAX_IDLE) {
                    return "decoder stalled"
                }
            }
            return null
        } finally {
            runCatching { codec.stop() }
            codec.release()
        }
    }

    private fun pcm(buffer: ByteBuffer, float: Boolean): ShortArray {
        buffer.order(ByteOrder.LITTLE_ENDIAN)
        if (float) {
            val floats = buffer.asFloatBuffer()
            return ShortArray(floats.remaining()) { (floats.get(it) * 32767f).toInt().coerceIn(-32768, 32767).toShort() }
        }
        val shorts = buffer.asShortBuffer()
        return ShortArray(shorts.remaining()).also { shorts.get(it) }
    }

    private fun output(pcm: ShortArray, rate: Int, channels: Int, mixToMono: Boolean) {
        val outChannels = if (mixToMono || channels > 2) 1 else channels
        val samples = if (outChannels == channels) pcm else mix(pcm, channels)
        val t = trackFor(rate, outChannels)
        if (partFrames == 0L) clock.mark(writtenFrames, currentPartMs)
        var offset = 0
        while (running && offset < samples.size) {
            val written = t.write(samples, offset, samples.size - offset, AudioTrack.WRITE_NON_BLOCKING)
            check(written >= 0) { "audio track write $written" }
            offset += written
            // the track is full: it plays out while this waits, which paces decoding
            if (written == 0) Thread.sleep(WRITE_WAIT_MS)
        }
        val frames = offset / outChannels
        writtenFrames += frames
        partFrames += frames
        currentLeftMs = maxOf(0L, currentLeftMs - frames * 1000L / rate)
        if (frames > 0) setPlaying(true)
    }

    // each channel is a voice of its own, so they add up
    private fun mix(pcm: ShortArray, channels: Int): ShortArray = ShortArray(pcm.size / channels) { frame ->
        var sum = 0
        for (c in 0 until channels) sum += pcm[frame * channels + c]
        sum.coerceIn(-32768, 32767).toShort()
    }

    /** the track for [rate] and [channels], made anew (after the old one played out) when either changes */
    private fun trackFor(rate: Int, channels: Int): AudioTrack {
        track?.let { current ->
            if (current.sampleRate == rate && current.channelCount == channels) return current
            val leftMs = maxOf(0, pendingFrames()) * 1000L / current.sampleRate
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(leftMs + 100)
            while (running && pendingFrames() > 0 && System.nanoTime() < deadline) Thread.sleep(WRITE_WAIT_MS)
            runCatching { current.stop() }
            current.release()
            track = null
        }
        val mask = if (channels == 1) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
        val minimum = AudioTrack.getMinBufferSize(rate, mask, AudioFormat.ENCODING_PCM_16BIT)
        val builder = AudioTrack.Builder()
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                    .build(),
            )
            .setAudioFormat(
                AudioFormat.Builder()
                    .setSampleRate(rate)
                    .setChannelMask(mask)
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .build(),
            )
            .setTransferMode(AudioTrack.MODE_STREAM)
            .setBufferSizeInBytes(maxOf(minimum, rate * channels * 2 * TRACK_BUFFER_MS / 1000))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) builder.setContext(context)
        val created = builder.build()
        if (created.state != AudioTrack.STATE_INITIALIZED) {
            created.release()
            error("no audio track for $rate hz, $channels channels")
        }
        created.play()
        clock.reset()
        writtenFrames = 0
        track = created
        return created
    }

    /** the stream time heard now, null before any sound */
    private fun heardMs(): Long? {
        val t = track ?: return null
        val head = runCatching { t.playbackHeadPosition }.getOrNull() ?: return null
        return clock.at(head.toLong() and 0xffffffffL, t.sampleRate)
    }

    private fun pendingFrames(): Int {
        val t = track ?: return 0
        return writtenFrames.toInt() - runCatching { t.playbackHeadPosition }.getOrDefault(0)
    }

    private fun setPlaying(value: Boolean) {
        if (playing == value) return
        playing = value
        listener.onPlaying(value)
    }

    private fun nanos(value: Long): ByteBuffer = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).apply { flip() }

    private companion object {
        const val SEGMENT_MS = 1000L
        const val MAX_LAG_MS = 10_000L
        const val POLL_MS = 50L
        const val STOP_WAIT_MS = 1000L
        const val TIMEOUT_US = 10_000L
        const val WRITE_WAIT_MS = 10L
        const val MAX_IDLE = 100
        const val TRACK_BUFFER_MS = 500
        const val OPUS_RATE = 48_000
    }
}

/** a part's bytes for the platform's extractor */
internal class BytesSource(private val bytes: ByteArray) : MediaDataSource() {
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        if (position >= bytes.size) return -1
        val count = minOf(size.toLong(), bytes.size - position).toInt()
        System.arraycopy(bytes, position.toInt(), buffer, offset, count)
        return count
    }

    override fun getSize(): Long = bytes.size.toLong()

    override fun close() {}
}
