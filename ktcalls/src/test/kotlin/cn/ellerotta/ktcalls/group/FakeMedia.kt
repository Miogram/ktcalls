package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.audio.AudioDevice
import cn.ellerotta.ktcalls.audio.AudioFormat
import cn.ellerotta.ktcalls.audio.OpusCodecs
import cn.ellerotta.ktcalls.audio.OpusDecoder
import cn.ellerotta.ktcalls.audio.OpusEncoder
import cn.ellerotta.ktcalls.video.EncodedFrame
import cn.ellerotta.ktcalls.video.VideoCodec
import cn.ellerotta.ktcalls.video.VideoDecoder
import cn.ellerotta.ktcalls.video.VideoEncoder
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** a 20 ms celt toc byte and the 16 bit [value]: what [MarkerCodecs] makes of a frame of it */
fun marker(value: Int) = byteArrayOf(0xf8.toByte(), (value shr 8).toByte(), value.toByte())

/** the value of a [marker] payload */
fun markerOf(payload: ByteArray): Int = (((payload[1].toInt() and 0xff) shl 8) or (payload[2].toInt() and 0xff)).toShort().toInt()

/** a codec that keeps the frame's first sample, counting what it made and freed */
class MarkerCodecs : OpusCodecs {
    val encoders = AtomicInteger()
    val encodersReleased = AtomicInteger()
    val decoders = AtomicInteger()
    val decodersReleased = AtomicInteger()

    override fun encoder(bitrate: Int): OpusEncoder {
        encoders.incrementAndGet()
        return object : OpusEncoder {
            override fun encode(pcm: ShortArray) = listOf(marker(pcm[0].toInt()))
            override fun release() {
                encodersReleased.incrementAndGet()
            }
        }
    }

    override fun decoder(): OpusDecoder {
        decoders.incrementAndGet()
        return object : OpusDecoder {
            override fun decode(packet: ByteArray): ShortArray {
                val value = markerOf(packet).toShort()
                return ShortArray(AudioFormat.FRAME_SAMPLES) { value }
            }

            override fun release() {
                decodersReleased.incrementAndGet()
            }
        }
    }
}

/** a microphone that says [level] in every sample, and a speaker that writes down the first sample it plays, every 20 ms */
class FakeAudio(private val level: Short = 8000) : AudioDevice {
    val played: MutableList<Int> = Collections.synchronizedList(ArrayList())
    @Volatile var stopped = false
        private set
    private var timer: ScheduledExecutorService? = null

    override fun start(capture: (ShortArray) -> Unit, playout: () -> ShortArray) {
        timer = Executors.newSingleThreadScheduledExecutor { Thread(it, "fake-audio").apply { isDaemon = true } }.also {
            it.scheduleAtFixedRate({
                capture(ShortArray(AudioFormat.FRAME_SAMPLES) { level })
                played += playout()[0].toInt()
            }, 0, 20, TimeUnit.MILLISECONDS)
        }
    }

    override fun stop() {
        stopped = true
        timer?.shutdownNow()
    }
}

/**
 * a group call's video: decoders that write down each frame's last byte per endpoint and tell a 320 by 180 picture,
 * and an encoder of numbered vp8 frames, 30 a second while it is on (key frames when asked), counting what it made and freed
 */
class FakeGroupVideo : GroupVideoCodecs {
    private val decodedBy = ConcurrentHashMap<String, MutableList<Int>>()
    val decoders = AtomicInteger()
    val decodersReleased = AtomicInteger()
    val encoders = AtomicInteger()
    val encodersReleased = AtomicInteger()
    val keyFramesAsked = AtomicInteger()
    val bitrates: MutableList<Int> = Collections.synchronizedList(ArrayList())

    fun decoded(endpoint: String): List<Int> = decodedBy[endpoint]?.let { synchronized(it) { it.toList() } }.orEmpty()

    override fun decoder(endpoint: String, codec: VideoCodec, listener: VideoDecoder.Listener): VideoDecoder {
        decoders.incrementAndGet()
        val list = decodedBy.getOrPut(endpoint) { Collections.synchronizedList(ArrayList()) }
        return object : VideoDecoder {
            var sized = false

            override fun decode(frame: EncodedFrame) {
                if (!sized) listener.onSize(320, 180)
                sized = true
                list += frame.data.last().toInt() and 0xff
            }

            override fun release() {
                decodersReleased.incrementAndGet()
            }
        }
    }

    override fun encoder(codec: VideoCodec, bitrate: Int, onFrame: (EncodedFrame) -> Unit): VideoEncoder {
        encoders.incrementAndGet()
        bitrates += bitrate
        var number = 0
        val key = AtomicBoolean(true)
        val running = Executors.newSingleThreadScheduledExecutor { Thread(it, "fake-group-camera").apply { isDaemon = true } }
        running.scheduleAtFixedRate({
            number += 1
            val keyFrame = key.getAndSet(false)
            val data = ByteArray(2_000) { number.toByte() }.also { it[0] = if (keyFrame) 0 else 1 }
            onFrame(EncodedFrame(data, keyFrame, System.nanoTime() / 1_000, rotation = 270))
        }, 0, 33, TimeUnit.MILLISECONDS)
        return object : VideoEncoder {
            override fun requestKeyFrame() {
                keyFramesAsked.incrementAndGet()
                key.set(true)
            }

            override fun setBitrate(bps: Int) {
                bitrates += bps
            }

            override fun release() {
                encodersReleased.incrementAndGet()
                running.shutdownNow()
            }
        }
    }
}
