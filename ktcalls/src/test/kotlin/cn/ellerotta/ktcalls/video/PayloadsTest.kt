package cn.ellerotta.ktcalls.video

import cn.ellerotta.ktcalls.hex
import cn.ellerotta.ktcalls.toHex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PayloadsTest {
    private val sps = hex("6742c01f95a01e0089f970")
    private val pps = hex("68ce3c80")
    private val idr = byteArrayOf(0x65) + ByteArray(3000) { (it * 7).toByte() }
    private val keyFrame = START + sps + START + pps + START + idr

    @Test
    fun anH264KeyFrameGoesInSingleNalUnitsAndFuAFragments() {
        val h264 = H264Payload()
        val payloads = h264.packetize(EncodedFrame(keyFrame, true, 0), 1100)
        // the parameter sets alone, the slice of 3001 bytes in three fragments
        assertEquals(5, payloads.size)
        assertArrayEquals(sps, payloads[0])
        assertArrayEquals(pps, payloads[1])
        assertTrue(payloads.all { it.size <= 1100 })
        assertEquals("7c85", payloads[2].copyOfRange(0, 2).toHex())
        assertEquals("7c05", payloads[3].copyOfRange(0, 2).toHex())
        assertEquals("7c45", payloads[4].copyOfRange(0, 2).toHex())
        assertTrue(h264.startsKeyFrame(payloads[0]))
        assertFalse(h264.startsKeyFrame(payloads[2]))
        assertTrue(h264.isKeyFrame(payloads))
        assertArrayEquals(keyFrame, h264.depacketize(payloads))
    }

    @Test
    fun anH264StapAAndAThreeByteStartCodeAreRead() {
        val h264 = H264Payload()
        // the parameter sets aggregated in one stap-a, as webrtc's packetizer sends them
        val stap = hex("18") + hex("000b") + sps + hex("0004") + pps
        assertTrue(h264.startsKeyFrame(stap))
        assertArrayEquals(START + sps + START + pps + START + idr.copyOf(10), h264.depacketize(listOf(stap, idr.copyOf(10))))
        val delta = hex("000001") + hex("419a2233") + hex("00000001") + hex("01aa")
        assertEquals(listOf("419a2233", "01aa"), H264Payload.nalUnits(delta).map { it.toHex() })
        assertFalse(h264.isKeyFrame(h264.packetize(EncodedFrame(delta, false, 0), 1100)))
        // a fragment without its start does not make a frame
        assertNull(h264.depacketize(listOf(hex("7c05aabb"), hex("7c45cc"))))
    }

    @Test
    fun aVp8FrameRoundTripsWithItsPictureIds() {
        val vp8 = Vp8Payload()
        val frame = ByteArray(2500) { (it % 251).toByte() }.also { it[0] = 0x10 }
        val payloads = vp8.packetize(EncodedFrame(frame, true, 0), 1100)
        assertEquals(3, payloads.size)
        assertEquals(0x90, payloads[0][0].toInt() and 0xff)
        assertEquals(0x80, payloads[1][0].toInt() and 0xff)
        assertTrue(vp8.startsKeyFrame(payloads[0]))
        assertFalse(vp8.startsKeyFrame(payloads[1]))
        assertArrayEquals(frame, vp8.depacketize(payloads))
        val next = vp8.packetize(EncodedFrame(byteArrayOf(0x11, 0x22), false, 0), 1100)
        val id = { p: ByteArray -> ((p[2].toInt() and 0x7f) shl 8) or (p[3].toInt() and 0xff) }
        assertEquals((id(payloads[0]) + 1) and 0x7fff, id(next[0]))
        assertFalse("a key frame bit set is a delta frame", vp8.isKeyFrame(next))
    }

    @Test
    fun aPeersVp8DescriptorWithEveryOptionalFieldIsSkipped() {
        val vp8 = Vp8Payload()
        // x, s; i with a 7 bit picture id, l, t and k: five bytes before the frame
        val payload = hex("90" + "f0" + "05" + "07" + "40") + hex("9d012a")
        assertEquals(5, Vp8Payload.descriptorSize(payload))
        assertArrayEquals(hex("9d012a"), vp8.depacketize(listOf(payload)))
        assertFalse(vp8.startsKeyFrame(payload))
        assertTrue(vp8.startsKeyFrame(hex("10") + hex("9c012a")))
        assertNull(Vp8Payload.descriptorSize(hex("80")))
    }

    @Test
    fun theOrientationByteHoldsQuarterTurns() {
        assertEquals(1, VideoOrientation.encode(90).toInt())
        assertEquals(3, VideoOrientation.encode(-90).toInt())
        assertEquals(270, VideoOrientation.decode(byteArrayOf(0x0b)))
        assertEquals(0, VideoOrientation.decode(ByteArray(0)))
    }

    private companion object {
        val START = byteArrayOf(0, 0, 0, 1)
    }
}
