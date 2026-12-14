package cn.ellerotta.ktcalls.video

import cn.ellerotta.ktcalls.rtp.RtpExtension
import cn.ellerotta.ktcalls.rtp.RtpPacket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** the peer's vp8 frames put together from rtp, in virtual time */
class VideoReceiverTest {
    private val frames = ArrayList<EncodedFrame>()
    private val nacks = ArrayList<List<Int>>()
    private val keyRequests = ArrayList<Int>()
    private var now = 0L
    private val receiver = VideoReceiver(
        codecOf = { if (it == 96) VideoCodec.VP8 else null },
        orientationIds = { setOf(3) },
        onFrame = { frames += it.frame },
        sendNack = { _, sequences -> nacks += sequences },
        requestKeyFrame = { keyRequests += it },
    )
    private val sender = Vp8Payload()
    private var sequence = 65_530

    // a frame numbered [n] in [parts] packets: its first byte tells key frames, the rest the number
    private fun frame(n: Int, key: Boolean, parts: Int = 3, ssrc: Int = 1, rotation: Int? = null): List<RtpPacket> {
        val data = ByteArray(parts * 1_000) { n.toByte() }.also { it[0] = if (key) 0x10 else 0x11 }
        val payloads = sender.packetize(EncodedFrame(data, key, 0), 1_004)
        return payloads.mapIndexed { i, payload ->
            val last = i == payloads.size - 1
            val extensions = if (last && rotation != null) listOf(RtpExtension(3, byteArrayOf(VideoOrientation.encode(rotation)))) else emptyList()
            RtpPacket(96, sequence, n * 3_000L, ssrc, payload, marker = last, extensions = extensions).also { sequence = (sequence + 1) and 0xffff }
        }
    }

    private fun receive(packets: List<RtpPacket>) = packets.forEach { receiver.onPacket(it, now) }

    private fun pass(ms: Long) {
        repeat((ms / 20).toInt()) {
            now += 20
            receiver.tick(now)
        }
    }

    private fun numbers() = frames.map { it.data[1].toInt() }

    @Test
    fun framesComeInOrderAcrossTheSequenceWrapAndReordered() {
        receive(frame(1, key = true, rotation = 90))
        receive(frame(2, key = false))
        val third = frame(3, key = false)
        val fourth = frame(4, key = false)
        receive(fourth.reversed())
        receive(third.reversed())
        assertEquals(listOf(1, 2, 3, 4), numbers())
        assertTrue(frames[0].keyFrame)
        assertEquals(listOf(90, 90, 90, 90), frames.map { it.rotation })
        assertTrue("nothing missing for long: ${keyRequests.size}", keyRequests.size == 1)
    }

    @Test
    fun aLostPacketIsAskedForAndTheFrameWaitsForIt() {
        receive(frame(1, key = true))
        val second = frame(2, key = false)
        receive(second.filterIndexed { i, _ -> i != 1 })
        receive(frame(3, key = false))
        assertEquals(listOf(1), numbers())
        assertEquals(listOf(second[1].sequence), nacks.single())
        // asked again every 100 ms until it comes
        pass(200)
        assertEquals(3, nacks.size)
        receive(listOf(second[1]))
        assertEquals(listOf(1, 2, 3), numbers())
    }

    @Test
    fun aGapGivenUpWaitsForAKeyFrameAndAsksForIt() {
        receive(frame(1, key = true))
        keyRequests.clear()
        val second = frame(2, key = false)
        receive(second.drop(1))
        receive(frame(3, key = false))
        pass(1_100)
        assertEquals("the gap given up asks for a key frame", 1, keyRequests.size)
        receive(frame(4, key = false))
        assertEquals(listOf(1), numbers())
        receive(frame(5, key = true))
        receive(frame(6, key = false))
        assertEquals(listOf(1, 5, 6), numbers())
        // asked again each second while none comes
        keyRequests.clear()
        receive(frame(7, key = false).drop(1))
        receive(frame(8, key = false))
        pass(3_000)
        assertTrue("${keyRequests.size}", keyRequests.size in 2..3)
    }

    @Test
    fun aWholeKeyFrameFurtherOnIsTakenAtOnce() {
        receive(frame(1, key = true))
        receive(frame(2, key = false).drop(1))
        receive(frame(3, key = true))
        assertEquals(listOf(1, 3), numbers())
    }

    @Test
    fun aStreamStartsAtAKeyFrameAndANewSsrcStartsOver() {
        receive(frame(1, key = false))
        assertEquals(1, keyRequests.size)
        receive(frame(2, key = true))
        receive(frame(3, key = false))
        assertEquals(listOf(2, 3), numbers())
        receive(frame(4, key = false, ssrc = 2))
        assertEquals(listOf(2, 2), keyRequests.let { listOf(it.size, it.last()) })
        receive(frame(5, key = true, ssrc = 2))
        assertEquals(listOf(2, 3, 5), numbers())
    }
}
