package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.hex
import cn.ellerotta.ktcalls.rtp.AudioLevel
import cn.ellerotta.ktcalls.rtp.RtpExtension
import cn.ellerotta.ktcalls.rtp.RtpPacket
import cn.ellerotta.ktcalls.toHex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AudioLevelExtensionTest {
    @Test
    fun theLevelAndTheVoiceBitRoundTrip() {
        assertArrayEquals(hex("9e"), AudioLevel(30, voice = true).extension().data)
        assertArrayEquals(hex("7f"), AudioLevel(127, voice = false).extension().data)
        assertEquals(1, AudioLevel(0, voice = false).extension().id)
        val packet = RtpPacket.parse(RtpPacket(111, 1, 800, 5, hex("fc"), extensions = listOf(AudioLevel(64, voice = true).extension())).encode())!!
        assertEquals(AudioLevel(64, voice = true), AudioLevel.of(packet))
        assertNull(AudioLevel.of(RtpPacket(111, 1, 800, 5, hex("fc"))))
    }

    @Test
    fun aPacketWithThreeExtensionsRoundTrips() {
        val extensions = listOf(AudioLevel(30, voice = true).extension(), RtpExtension(2, hex("123456")), RtpExtension(3, hex("0007")))
        val bytes = RtpPacket(111, 1, 800, 0x12345678, hex("fcff"), extensions = extensions).encode()
        // nine bytes of elements padded with zeros to three words
        assertEquals("906f00010000032012345678" + "bede0003" + "109e2212" + "34563100" + "07000000" + "fcff", bytes.toHex())
        val back = RtpPacket.parse(bytes)!!
        assertEquals(listOf(1, 2, 3), back.extensions.map { it.id })
        assertArrayEquals(hex("123456"), back.extension(2)!!.data)
        assertArrayEquals(hex("0007"), back.extension(3)!!.data)
        assertEquals(AudioLevel(30, voice = true), AudioLevel.of(back))
        assertArrayEquals(hex("fcff"), back.payload)
    }

    @Test
    fun aPacketWithoutExtensionsEncodesAsBefore() {
        val packet = RtpPacket(111, 0xfffe, 0xfffffff0L, 0x1234abcd, hex("fc01020304"), marker = true)
        assertEquals("80effffefffffff01234abcdfc01020304", packet.encode().toHex())
        assertTrue(RtpPacket.parse(packet.encode())!!.extensions.isEmpty())
    }

    @Test
    fun paddingIsSkippedAndId15EndsTheBlock() {
        // a padding byte, the level, another padding byte, then id 15: the element after it is not read
        val bytes = hex("906f00010000032012345678" + "bede0002" + "00109e00" + "f0221234" + "fcff")
        val packet = RtpPacket.parse(bytes)!!
        assertEquals(listOf(1), packet.extensions.map { it.id })
        assertEquals(AudioLevel(30, voice = true), AudioLevel.of(packet))
        assertArrayEquals(hex("fcff"), packet.payload)
        // a two-byte header block is skipped whole
        val twoByte = RtpPacket.parse(hex("906f00010000032012345678" + "10000001" + "0101ff00" + "fcff"))!!
        assertTrue(twoByte.extensions.isEmpty())
        assertArrayEquals(hex("fcff"), twoByte.payload)
    }
}
