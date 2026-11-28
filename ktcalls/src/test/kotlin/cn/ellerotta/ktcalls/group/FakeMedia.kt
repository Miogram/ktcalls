package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.audio.AudioDevice
import cn.ellerotta.ktcalls.audio.AudioFormat
import cn.ellerotta.ktcalls.audio.OpusCodecs
import cn.ellerotta.ktcalls.audio.OpusDecoder
import cn.ellerotta.ktcalls.audio.OpusEncoder
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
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
