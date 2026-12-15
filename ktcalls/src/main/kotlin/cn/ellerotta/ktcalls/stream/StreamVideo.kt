package cn.ellerotta.ktcalls.stream

import android.media.MediaCodec
import android.media.MediaExtractor
import android.media.MediaFormat
import android.view.Surface
import java.util.TreeMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * a live stream's video on a surface: broadcast parts ([BroadcastPart]: an rtmp stream's unified part, or stream mode's
 * part of one video channel) in timestamp order on a thread of its own, made only once a surface is there. each part's
 * container goes through the platform's `MediaExtractor` and one `MediaCodec` decoder, kept across parts while the
 * format holds, its frames timed in the stream's time (the part's timestamp plus the sample's time in it) and shown
 * when [heardMs], the sound's clock, reaches them, dropped when far behind it ([FrameStep]). without sound yet the
 * first frame shows at once and the rest follow the wall clock from it. the part's rotation turns the picture on the
 * surface ([MediaFormat.KEY_ROTATION]) and the size told ([onSize]) is the turned one
 */
internal class StreamVideo(
    private val heardMs: () -> Long?,
    private val onSize: (width: Int, height: Int) -> Unit,
    private val onError: (String) -> Unit,
) {
    private class Decoder(val codec: MediaCodec, val mime: String, val width: Int, val height: Int, val rotation: Int, val surface: Surface) {
        fun fits(mime: String, width: Int, height: Int, rotation: Int, surface: Surface) =
            this.mime == mime && this.width == width && this.height == height && this.rotation == rotation && this.surface === surface

        fun release() {
            runCatching { codec.stop() }
            runCatching { codec.release() }
        }
    }

    private val lock = ReentrantLock()
    private val changed = lock.newCondition()
    private val queue = TreeMap<Long, ByteArray>()
    private var newestMs = Long.MIN_VALUE
    private var takenMs = Long.MIN_VALUE
    @Volatile private var running = true
    @Volatile private var surface: Surface? = null
    private var thread: Thread? = null
    private var decoder: Decoder? = null
    private var failing = false
    private val info = MediaCodec.BufferInfo()
    private var toldWidth = 0
    private var toldHeight = 0

    // the wall clock's stand-in for the sound while there is none: a frame's stream time at a moment
    private var freeMs = Long.MIN_VALUE
    private var freeAtNanos = 0L

    fun setSurface(surface: Surface?) {
        lock.withLock {
            if (!running) return
            this.surface = surface
            // what came for the old surface is not shown on the new one late
            if (surface == null) queue.clear()
            if (surface != null && thread == null) thread = Thread(::loop, "ktcalls-stream-video").apply { start() }
            changed.signalAll()
        }
    }

    fun enqueue(timestampMs: Long, data: ByteArray) {
        lock.withLock {
            if (!running || surface == null || timestampMs <= takenMs) return
            queue[timestampMs] = data
            newestMs = maxOf(newestMs, timestampMs)
            while (queue.firstKey() < newestMs - MAX_LAG_MS) queue.pollFirstEntry()
            changed.signal()
        }
    }

    fun stop() {
        val running = lock.withLock {
            this.running = false
            queue.clear()
            changed.signalAll()
            thread
        }
        if (running != null && Thread.currentThread() !== running) running.join(STOP_WAIT_MS)
    }

    private fun loop() {
        try {
            while (running) {
                val next = lock.withLock {
                    val target = surface
                    if (target == null || queue.isEmpty()) {
                        changed.await(POLL_MS, TimeUnit.MILLISECONDS)
                        null
                    } else {
                        queue.pollFirstEntry()!!.let { (time, data) ->
                            takenMs = time
                            Triple(time, data, target)
                        }
                    }
                }
                if (next == null) {
                    // the last part's frames still in the decoder show while the next part is on its way
                    decoder?.let { if (it.surface !== surface) dropDecoder() else drain(it, wait = false) }
                    continue
                }
                val (time, data, target) = next
                val failure = try {
                    play(time, data, target)
                } catch (e: Exception) {
                    dropDecoder()
                    e.toString()
                }
                if (failure == null) {
                    failing = false
                } else if (running) {
                    if (!failing) onError("video part $time: $failure")
                    failing = true
                }
            }
        } finally {
            dropDecoder()
        }
    }

    /** null when the part's frames went to the decoder, else why not */
    private fun play(timestampMs: Long, data: ByteArray, target: Surface): String? {
        val part = BroadcastPart.parse(data) ?: return "no broadcast part header"
        val extractor = MediaExtractor()
        try {
            extractor.setDataSource(BytesSource(part.media))
            val index = (0 until extractor.trackCount).firstOrNull {
                extractor.getTrackFormat(it).getString(MediaFormat.KEY_MIME)?.startsWith("video/") == true
            } ?: return "no video track"
            extractor.selectTrack(index)
            val format = extractor.getTrackFormat(index)
            val mime = format.getString(MediaFormat.KEY_MIME)!!
            val width = format.getInteger(MediaFormat.KEY_WIDTH)
            val height = format.getInteger(MediaFormat.KEY_HEIGHT)
            val rotation = part.event.rotation.takeIf { it == 90 || it == 180 || it == 270 } ?: 0
            val current = decoder?.takeIf { it.fits(mime, width, height, rotation, target) } ?: run {
                dropDecoder()
                format.setInteger(MediaFormat.KEY_ROTATION, rotation)
                val codec = MediaCodec.createDecoderByType(mime)
                try {
                    codec.configure(format, target, null, 0)
                    codec.start()
                } catch (e: Exception) {
                    codec.release()
                    throw e
                }
                Decoder(codec, mime, width, height, rotation, target).also { decoder = it }
            }
            tellSize(if (rotation == 90 || rotation == 270) height else width, if (rotation == 90 || rotation == 270) width else height)
            var firstUs = Long.MIN_VALUE
            while (running && surface === target) {
                val sampleUs = extractor.sampleTime
                if (sampleUs < 0) return null
                val input = current.codec.dequeueInputBuffer(TIMEOUT_US)
                if (input >= 0) {
                    val buffer = current.codec.getInputBuffer(input)!!
                    buffer.clear()
                    val size = extractor.readSampleData(buffer, 0).coerceAtLeast(0)
                    if (firstUs == Long.MIN_VALUE) firstUs = sampleUs
                    // the stream's own time, so the decoder's frames run on across parts
                    current.codec.queueInputBuffer(input, 0, size, timestampMs * 1000 + (sampleUs - firstUs), 0)
                    extractor.advance()
                }
                drain(current, wait = false)
            }
            return null
        } finally {
            extractor.release()
        }
    }

    /** shows or drops the decoder's next frame when its time comes; with [wait] it waits a little for one */
    private fun drain(current: Decoder, wait: Boolean) {
        while (running && surface === current.surface) {
            val out = current.codec.dequeueOutputBuffer(info, if (wait) TIMEOUT_US else 0)
            if (out < 0) return
            if (info.size <= 0) {
                current.codec.releaseOutputBuffer(out, false)
                continue
            }
            val frameMs = info.presentationTimeUs / 1000
            while (true) {
                if (!running || surface !== current.surface) {
                    current.codec.releaseOutputBuffer(out, false)
                    return
                }
                when (val step = FrameStep.of(frameMs, clockMs(frameMs))) {
                    FrameStep.Show -> {
                        current.codec.releaseOutputBuffer(out, true)
                        break
                    }
                    FrameStep.Drop -> {
                        current.codec.releaseOutputBuffer(out, false)
                        break
                    }
                    is FrameStep.Wait -> Thread.sleep(step.ms)
                }
            }
        }
    }

    // the sound's time; without sound the wall clock from the first frame seen
    private fun clockMs(frameMs: Long): Long {
        heardMs()?.let {
            freeMs = Long.MIN_VALUE
            return it
        }
        val now = System.nanoTime()
        if (freeMs == Long.MIN_VALUE) {
            freeMs = frameMs
            freeAtNanos = now
        }
        return freeMs + TimeUnit.NANOSECONDS.toMillis(now - freeAtNanos)
    }

    private fun tellSize(width: Int, height: Int) {
        if (width == toldWidth && height == toldHeight) return
        toldWidth = width
        toldHeight = height
        onSize(width, height)
    }

    private fun dropDecoder() {
        decoder?.release()
        decoder = null
    }

    private companion object {
        const val MAX_LAG_MS = 10_000L
        const val POLL_MS = 20L
        const val STOP_WAIT_MS = 1000L
        const val TIMEOUT_US = 10_000L
    }
}
