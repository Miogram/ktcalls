package cn.ellerotta.ktcalls.stream

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Base64

class OggOpusTest {
    private val first = ByteArray(100) { 1 }
    private val spanning = ByteArray(600) { it.toByte() }
    private val last = ByteArray(20) { 3 }

    @Test
    fun aStreamGivesItsHeadTagsPacketsAndDuration() {
        val ogg = OggOpus.parse(stream())!!
        val head = ogg.head
        assertEquals(1, head.version)
        assertEquals(2, head.channels)
        assertEquals(312, head.preSkip)
        assertEquals(48_000L, head.inputRate)
        assertEquals(-256, head.gain)
        assertEquals(0, head.mappingFamily)
        assertEquals(1, head.streamCount)
        assertEquals(1, head.coupledCount)
        assertArrayEquals(intArrayOf(0, 1), head.mapping)
        assertArrayEquals(opusHead(), head.bytes)

        assertEquals(3, ogg.packets.size)
        assertArrayEquals(first, ogg.packets[0])
        assertArrayEquals("a packet carried over with a lacing value of 255", spanning, ogg.packets[1])
        assertArrayEquals(last, ogg.packets[2])
        assertEquals(3 * 960L + 312, ogg.lastGranule)
        assertEquals(60L, ogg.durationMs)
    }

    @Test
    fun theTagsCarryTelegramsChannelMetadata() {
        val tags = OggOpus.parse(stream())!!.tags!!
        assertEquals("test", tags.vendor)
        assertEquals("5", tags["active_mask"])
        assertEquals(
            listOf(ChannelUpdate(0, 0, 0x12345678L), ChannelUpdate(50, 1, 4_026_531_841L)),
            tags.channelUpdates,
        )
        assertEquals(5L, tags.activeMask)
        assertEquals(listOf("alpha", "beta"), tags.endpoints)
        assertEquals(mapOf("alpha" to 0, "beta" to 2), tags.endpointChannels)
    }

    @Test
    fun aCutChannelUpdateKeepsNone() {
        val meta = Base64.getEncoder().encodeToString(int32s(2, 2, 0, 0, 1, 50, 1))
        val tags = OpusTags("v", listOf("TG_META" to meta, "ENDPOINTS" to "a b ", "ACTIVE_MASK" to "x"))
        assertEquals(emptyList<ChannelUpdate>(), tags.channelUpdates)
        assertEquals(listOf("a", "b"), tags.endpoints)
        assertEquals(0L, tags.activeMask)
        assertEquals("two endpoints for no channel", emptyMap<String, Int>(), tags.endpointChannels)
    }

    @Test
    fun aMultistreamHeadHasItsMappingTable() {
        val bytes = "OpusHead".toByteArray() + byteArrayOf(1, 3, 0, 0, 0x80.toByte(), 0xbb.toByte(), 0, 0, 0, 0, 255.toByte(), 3, 0, 0, 1, 2)
        val head = OpusHead.parse(bytes)!!
        assertEquals(3, head.channels)
        assertEquals(255, head.mappingFamily)
        assertEquals(3, head.streamCount)
        assertEquals(0, head.coupledCount)
        assertArrayEquals(intArrayOf(0, 1, 2), head.mapping)
        assertNull("mapping table cut short", OpusHead.parse(bytes.copyOf(bytes.size - 1)))
    }

    @Test
    fun aBrokenCapturePatternStopsCleanly() {
        val pages = pages()
        val broken = pages[3].copyOf().also { it[3] = 'X'.code.toByte() }
        val ogg = OggOpus.parse(pages[0] + pages[1] + pages[2] + broken)!!
        // the packet left open on the last good page is lost with the broken one
        assertEquals(1, ogg.packets.size)
        assertArrayEquals(first, ogg.packets[0])
        assertEquals(960L + 312, ogg.lastGranule)
        assertEquals(20L, ogg.durationMs)

        val cut = OggOpus.parse(stream().let { it.copyOf(it.size - 5) })!!
        assertEquals(1, cut.packets.size)
        assertNull(OggOpus.parse(broken + pages[0]))
        assertNull(OggOpus.parse(ByteArray(0)))
    }

    private fun stream(): ByteArray = pages().reduce { a, b -> a + b }

    private fun pages(): List<ByteArray> = listOf(
        page(0x02, 0L, 0, lacing(opusHead()), opusHead()),
        page(0x00, 0L, 1, lacing(opusTags()), opusTags()),
        // the first packet, then the spanning one's first 510 bytes: no packet of it ends on this page
        page(0x00, 960L + 312, 2, lacing(first) + intArrayOf(255, 255), first + spanning.copyOf(510)),
        page(0x01 or 0x04, 3 * 960L + 312, 3, intArrayOf(90) + lacing(last), spanning.copyOfRange(510, 600) + last),
    )

    private fun opusHead(): ByteArray =
        "OpusHead".toByteArray() + byteArrayOf(1, 2) + le(312, 2) + le(48_000, 4) + le(-256, 2) + byteArrayOf(0)

    private fun opusTags(): ByteArray {
        val meta = Base64.getEncoder().encodeToString(int32s(2, 2, 0, 0, 0x12345678, 50, 1, 0xf0000001.toInt()))
        val comments = listOf("TG_META=$meta", "ACTIVE_MASK=5", "ENDPOINTS=alpha beta")
        val out = ByteArrayOutputStream()
        out.write("OpusTags".toByteArray())
        out.write(le(4, 4))
        out.write("test".toByteArray())
        out.write(le(comments.size, 4))
        for (comment in comments) {
            out.write(le(comment.length, 4))
            out.write(comment.toByteArray())
        }
        return out.toByteArray()
    }

    private fun page(type: Int, granule: Long, sequence: Int, lacing: IntArray, body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write("OggS".toByteArray())
        out.write(0)
        out.write(type)
        out.write(le(granule, 8))
        out.write(le(0x0a0b0c0d, 4))
        out.write(le(sequence.toLong(), 4))
        out.write(le(0, 4))
        out.write(lacing.size)
        lacing.forEach { out.write(it) }
        out.write(body)
        return out.toByteArray()
    }

    private fun lacing(packet: ByteArray): IntArray = IntArray(packet.size / 255) { 255 } + (packet.size % 255)

    private fun int32s(vararg values: Int): ByteArray = values.fold(ByteArray(0)) { acc, value -> acc + le(value, 4) }

    private fun le(value: Int, size: Int): ByteArray = le(value.toLong(), size)

    private fun le(value: Long, size: Int): ByteArray = ByteArray(size) { (value ushr (8 * it)).toByte() }
}
