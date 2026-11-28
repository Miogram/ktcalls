package cn.ellerotta.ktcalls.stream

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class BroadcastPartTest {
    private val media = ByteArray(40) { (it * 3).toByte() }

    @Test
    fun aHeaderGivesTheContainerTheEventAndTheAudio() {
        val header = header(container = "mp4", activeMask = 5, offset = 0, endpointId = "endpoint-1", rotation = 90, extra = 7)
        // signature, "mp4" in four bytes, the mask, the count, the offset, "endpoint-1" padded to twelve, rotation, extra
        assertEquals(4 + 4 + 4 + 4 + 4 + 12 + 4 + 4, header.size)
        assertArrayEquals(byteArrayOf(0x0d, 0x81.toByte(), 0x2e, 0xa1.toByte()), header.copyOf(4))
        val part = BroadcastPart.parse(header + media)!!
        assertEquals("mp4", part.container)
        assertEquals(5, part.activeMask)
        assertEquals(BroadcastPart.Event(0, "endpoint-1", 90, 7), part.event)
        assertArrayEquals(media, part.audio)
    }

    @Test
    fun theAudioStartsAtTheEventOffsetAfterTheHeader() {
        val part = BroadcastPart.parse(header(offset = 16) + media)!!
        assertArrayEquals(media.copyOfRange(16, media.size), part.audio)
    }

    @Test
    fun longStringsHaveAThreeByteLength() {
        val container = "c".repeat(301)
        val endpoint = "e".repeat(254)
        val header = header(container = container, endpointId = endpoint)
        // 254, three length bytes, 301 bytes and 3 of padding; the same with 254 bytes and 2 of padding
        assertEquals(4 + (4 + 301 + 3) + 4 + 4 + 4 + (4 + 254 + 2) + 4 + 4, header.size)
        assertArrayEquals(byteArrayOf(254.toByte(), 0x2d, 0x01, 0x00), header.copyOfRange(4, 8))
        val part = BroadcastPart.parse(header + media)!!
        assertEquals(container, part.container)
        assertEquals(endpoint, part.event.endpointId)
        assertArrayEquals(media, part.audio)
    }

    @Test
    fun aWrongSignatureOrACutHeaderIsNoPart() {
        val good = header() + media
        val bad = good.copyOf().also { it[3] = 0xa2.toByte() }
        assertNull(BroadcastPart.parse(bad))
        val headerSize = header().size
        for (cut in 0..headerSize) assertNull("cut at $cut", BroadcastPart.parse(good.copyOf(cut)))
        // a string longer than what is left
        val shortString = header().copyOf(8).also { it[4] = 200.toByte() }
        assertNull(BroadcastPart.parse(shortString + media))
    }

    @Test
    fun anEventOutsideTheMediaIsNoPart() {
        assertNull(BroadcastPart.parse(header(offset = media.size) + media))
        assertNull(BroadcastPart.parse(header(offset = -1) + media))
    }

    private fun header(
        container: String = "mp4",
        activeMask: Int = 1,
        offset: Int = 0,
        endpointId: String = "x",
        rotation: Int = 0,
        extra: Int = 0,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.int32(0xa12e810d.toInt())
        out.string(container)
        out.int32(activeMask)
        out.int32(1)
        out.int32(offset)
        out.string(endpointId)
        out.int32(rotation)
        out.int32(extra)
        return out.toByteArray()
    }

    private fun ByteArrayOutputStream.int32(value: Int) {
        for (i in 0 until 4) write(value ushr (8 * i))
    }

    private fun ByteArrayOutputStream.string(value: String) {
        val bytes = value.toByteArray()
        val prefix = if (bytes.size < 254) {
            write(bytes.size)
            1
        } else {
            write(254)
            for (i in 0 until 3) write(bytes.size ushr (8 * i))
            4
        }
        write(bytes)
        repeat((4 - (prefix + bytes.size) % 4) % 4) { write(0) }
    }
}
