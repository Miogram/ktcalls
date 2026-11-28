package cn.ellerotta.ktcalls.sctp

import cn.ellerotta.ktcalls.hex
import cn.ellerotta.ktcalls.net.VirtualLoop
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class SctpDataChannelTest {
    private val loop = VirtualLoop()

    private class Side : SctpDataChannel.Listener {
        val opened = ArrayList<String>()
        val messages = ArrayList<String>()
        var closed = false
        lateinit var channel: SctpDataChannel

        override fun onOpen(label: String) {
            opened += label
        }

        override fun onMessage(text: String) {
            messages += text
        }

        override fun onClosed() {
            closed = true
        }
    }

    // two channels over a link of 20 ms; [drop] decides per packet number which ones are lost
    private fun link(drop: (Int, ByteArray) -> Boolean = { _, _ -> false }): Pair<Side, Side> {
        val a = Side()
        val b = Side()
        var count = 0
        a.channel = SctpDataChannel(loop, dtlsClient = true, send = { p -> if (!drop(count++, p)) loop.schedule(20) { b.channel.receive(p) } }, listener = a)
        b.channel = SctpDataChannel(loop, dtlsClient = false, send = { p -> if (!drop(count++, p)) loop.schedule(20) { a.channel.receive(p) } }, listener = b)
        return a to b
    }

    @Test
    fun crc32cMatchesTheKnownValue() {
        assertEquals(0xE3069283.toInt(), Crc32c.of("123456789".toByteArray()))
    }

    @Test
    fun simultaneousStartsMeetAndTheChannelCarriesTextBothWays() {
        val (a, b) = link()
        a.channel.start()
        b.channel.start()
        a.channel.open("data")
        loop.advance(500)
        assertEquals(listOf("data"), a.opened)
        assertEquals(listOf("data"), b.opened)
        a.channel.send("""{"@type":"MediaState","muted":true}""")
        b.channel.send("hello")
        b.channel.send("")
        loop.advance(200)
        assertEquals(listOf("""{"@type":"MediaState","muted":true}"""), b.messages)
        assertEquals(listOf("hello", ""), a.messages)
    }

    @Test
    fun aPassiveSideAnswersTheOtherOne() {
        val (a, b) = link()
        a.channel.start()
        b.channel.open("data")
        loop.advance(500)
        assertEquals(listOf("data"), a.opened)
        a.channel.send("x")
        loop.advance(100)
        assertEquals(listOf("x"), b.messages)
    }

    @Test
    fun lostAndReorderedPacketsStillDeliverEachMessageOnceInOrder() {
        // the first init lost, then every fifth packet
        val (a, b) = link { n, _ -> n == 0 || n % 5 == 3 }
        a.channel.start()
        a.channel.open("data")
        loop.advance(5_000)
        assertEquals(listOf("data"), b.opened)
        repeat(20) { a.channel.send("m$it") }
        loop.advance(30_000)
        assertEquals((0 until 20).map { "m$it" }, b.messages)
    }

    @Test
    fun aDamagedPacketOrAnotherTagIsIgnored() {
        val (a, b) = link()
        a.channel.start()
        a.channel.open("data")
        loop.advance(500)
        // a valid data packet seen from b's side would be accepted; damage it
        var captured: ByteArray? = null
        val spy = SctpDataChannel(loop, true, { captured = it }, Side())
        spy.receive(initFromPeer(tag = 0x01020304))
        val answer = captured!!
        assertEquals("init ack goes to the peer's tag", 0x01020304, ByteBuffer.wrap(answer).getInt(4))
        assertEquals(2, answer[12].toInt())
        val before = b.messages.size
        b.channel.receive(answer.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() })
        assertEquals(before, b.messages.size)
    }

    @Test
    fun anInitLikeWebrtcsIsAnsweredWithACookie() {
        var answer: ByteArray? = null
        val side = Side()
        val channel = SctpDataChannel(loop, false, { answer = it }, side)
        channel.receive(initFromPeer(tag = 0x0a0b0c0d))
        val packet = answer!!
        val buffer = ByteBuffer.wrap(packet)
        assertEquals(5000, buffer.getShort(0).toInt())
        assertEquals(5000, buffer.getShort(2).toInt())
        assertEquals(0x0a0b0c0d, buffer.getInt(4))
        val checksum = Integer.reverseBytes(buffer.getInt(8))
        assertEquals(Crc32c.of(packet.copyOf().also { for (i in 8 until 12) it[i] = 0 }), checksum)
        assertEquals("init ack", 2, packet[12].toInt())
        // our tag, window, streams, tsn, then a state cookie parameter (type 7) and nothing else
        assertEquals(7, buffer.getShort(32).toInt())
        assertEquals(4 + 32, buffer.getShort(34).toInt())
        assertEquals(packet.size, 36 + 32)
        // echoing the cookie brings the cookie ack
        val cookie = packet.copyOfRange(36, 68)
        val tag = buffer.getInt(16)
        channel.receive(sctp(tag, byteArrayOf(10, 0, 0, 36) + cookie))
        assertEquals("cookie ack", 11, answer!![12].toInt())
        assertTrue(!side.closed)
    }

    // an init as webrtc's dcsctp sends one: forward-tsn supported and supported extensions (reconfig, forward-tsn)
    private fun initFromPeer(tag: Int): ByteArray {
        val init = hex("0100001c") + ByteBuffer.allocate(16).putInt(tag).putInt(131072).putShort(1024).putShort(1024).putInt(0x11223344).array() +
            hex("c0000004") + hex("80080006c0820000")
        return sctp(0, init)
    }

    private fun sctp(tag: Int, chunks: ByteArray): ByteArray {
        val packet = ByteBuffer.allocate(12 + chunks.size).putShort(5000).putShort(5000).putInt(tag).putInt(0).put(chunks).array()
        ByteBuffer.wrap(packet).putInt(8, Integer.reverseBytes(Crc32c.of(packet)))
        return packet
    }
}
