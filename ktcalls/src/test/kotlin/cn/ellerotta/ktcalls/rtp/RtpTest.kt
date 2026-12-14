package cn.ellerotta.ktcalls.rtp

import cn.ellerotta.ktcalls.hex
import cn.ellerotta.ktcalls.toHex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RtpTest {
    @Test
    fun aPacketRoundTrips() {
        val packet = RtpPacket(111, 0xfffe, 0xfffffff0L, 0x1234abcd, hex("fc01020304"), marker = true)
        val bytes = packet.encode()
        assertEquals("80effffefffffff01234abcdfc01020304", bytes.toHex())
        val back = RtpPacket.parse(bytes)!!
        assertEquals(111, back.payloadType)
        assertEquals(0xfffe, back.sequence)
        assertEquals(0xfffffff0L, back.timestamp)
        assertEquals(0x1234abcd, back.ssrc)
        assertTrue(back.marker)
        assertArrayEquals(hex("fc01020304"), back.payload)
    }

    @Test
    fun csrcsExtensionsAndPaddingAreSkipped() {
        // one csrc, a one-byte header extension (audio level and mid) and two bytes of padding, as webrtc sends
        val bytes = hex("b16f00010000032012345678" + "aaaaaaaa" + "bede0002" + "10ff2130" + "00000000" + "fcff" + "0002")
        val packet = RtpPacket.parse(bytes)!!
        assertEquals(111, packet.payloadType)
        assertArrayEquals(hex("fcff"), packet.payload)
        assertNull("not version 2", RtpPacket.parse(hex("406f000100000320123456781234")))
        assertNull("cut short", RtpPacket.parse(hex("806f0001")))
    }

    @Test
    fun rtcpIsToldFromRtpByItsType() {
        assertTrue(RtpPacket.isRtcp(hex("80c80006")))
        assertTrue(RtpPacket.isRtcp(hex("81c90007")))
        assertFalse(RtpPacket.isRtcp(hex("806f0001")))
        assertFalse(RtpPacket.isRtcp(hex("80ef0001")))
    }

    @Test
    fun aCompoundReportRoundTrips() {
        val block = ReportBlock(0x0a0b0c0d, 25, 7, 0x10005, 120, 0x12345678, 0x00010000)
        val sr = RtcpPacket.compound(0x11223344, "abc", SenderInfo(0x0102030405060708, 9600, 50, 4000), block)
        assertEquals(0, sr.size % 4)
        val parsed = RtcpPacket.parse(sr)
        assertEquals(1, parsed.size)
        val report = parsed[0] as RtcpPacket.SenderReport
        assertEquals(0x11223344, report.ssrc)
        assertEquals(0x0102030405060708, report.ntp)
        assertEquals(9600L, report.rtpTimestamp)
        assertEquals(listOf(block), report.blocks)
        val rr = RtcpPacket.parse(RtcpPacket.compound(5, "x", null, null))
        assertEquals(listOf<RtcpPacket>(RtcpPacket.ReceiverReport(5, emptyList())), rr)
        // a negative cumulative loss stays negative
        val duplicate = RtcpPacket.parse(RtcpPacket.compound(5, "x", null, block.copy(cumulativeLost = -3)))
        assertEquals(-3, (duplicate[0] as RtcpPacket.ReceiverReport).blocks[0].cumulativeLost)
    }

    @Test
    fun videoFeedbackRoundTrips() {
        // 65534 and 65535 then 0, 1 and 17 across the wrap: one pid with its bitmask, then 17's own pair
        val nack = RtcpPacket.nack(7, 0x0a0b0c0d, listOf(65534, 65535, 0, 1, 17))
        assertEquals("81cd0004" + "00000007" + "0a0b0c0d" + "fffe0007" + "00110000", nack.toHex())
        assertEquals(listOf<RtcpPacket>(RtcpPacket.Nack(7, 0x0a0b0c0d, listOf(65534, 65535, 0, 1, 17))), RtcpPacket.parse(nack))
        assertEquals(listOf<RtcpPacket>(RtcpPacket.KeyFrameRequest(7, 9)), RtcpPacket.parse(RtcpPacket.pli(7, 9)))
        // a full intra request names its media in the fci; a receiver report before it in one compound packet
        val fir = hex("84ce0004" + "00000007" + "00000000" + "0000002a" + "05000000")
        assertEquals(listOf<RtcpPacket>(RtcpPacket.KeyFrameRequest(7, 42)), RtcpPacket.parse(fir))
        val compound = RtcpPacket.compound(5, "x", null, null) + RtcpPacket.pli(5, 6)
        assertEquals(listOf(RtcpPacket.ReceiverReport(5, emptyList()), RtcpPacket.KeyFrameRequest(5, 6)), RtcpPacket.parse(compound))
    }

    @Test
    fun receiveStatisticsCountLossesAcrossAWrap() {
        val stats = ReceiveStatistics(48_000)
        var lostSoFar = 0
        for (i in 0 until 200) {
            if (i % 10 == 3) {
                lostSoFar += 1
                continue
            }
            val seq = (0xffa0 + i) and 0xffff
            stats.onPacket(RtpPacket(111, seq, 960L * i, 9, ByteArray(1)), 20L * i)
        }
        val block = stats.reportBlock(4_000)!!
        assertEquals(lostSoFar, block.cumulativeLost)
        assertEquals(0x10000L + ((0xffa0 + 199) and 0xffff), block.highestSequence)
        assertEquals(256 * 20 / 200, block.fractionLost)
        assertEquals("steady arrivals have no jitter", 0L, block.jitter)
    }

    @Test
    fun theRoundTripComesFromTheLastSenderReport() {
        val sentAt = ReceiveStatistics.ntpOf(1_000_000)
        val block = ReportBlock(1, 0, 0, 0, 0, (sentAt ushr 16) and 0xffffffffL, 65536L / 10)
        // reported back 250 ms after sending, 100 ms of it held at the peer
        val rtt = ReceiveStatistics.roundTripMs(block, ReceiveStatistics.ntpOf(1_000_250))!!
        assertTrue("rtt $rtt", rtt in 149L..150L)
        assertNull(ReceiveStatistics.roundTripMs(block.copy(lastSr = 0), sentAt))
    }
}
