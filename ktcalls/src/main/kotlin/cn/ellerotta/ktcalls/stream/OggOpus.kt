package cn.ellerotta.ktcalls.stream

import java.io.ByteArrayOutputStream
import java.util.Base64

/**
 * an opus stream in ogg (rfc 3533, rfc 7845) as a stream mode audio part holds it: the [head], the [tags] with
 * telegram's channel metadata, the audio [packets] and the last granule position
 */
class OggOpus(
    val head: OpusHead,
    val tags: OpusTags?,
    val packets: List<ByteArray>,
    val lastGranule: Long,
) {
    /** the length of the audio: the last granule less the pre-skip, at 48 khz */
    val durationMs: Long get() = maxOf(0L, lastGranule - head.preSkip) * 1000 / 48_000

    companion object {
        /**
         * the opus stream of the first logical stream in [data], null when its first packet is no opus head. reading
         * stops at the first page that is cut short or does not start with the capture pattern, keeping what came
         * before
         */
        fun parse(data: ByteArray): OggOpus? {
            val packets = OggReader(data).packets()
            val head = packets.firstOrNull()?.let { OpusHead.parse(it.data) } ?: return null
            val tags = packets.getOrNull(1)?.let { OpusTags.parse(it.data) }
            val hasTags = packets.size > 1 && startsWith(packets[1].data, "OpusTags")
            val audio = packets.drop(if (hasTags) 2 else 1)
            val granule = packets.lastOrNull { it.granule >= 0 }?.granule ?: 0L
            return OggOpus(head, tags, audio.map { it.data }, granule)
        }
    }
}

/** an ogg page (rfc 3533 6): its header type flags, granule position, stream serial, sequence and segments */
class OggPage(
    val headerType: Int,
    val granule: Long,
    val serial: Int,
    val sequence: Int,
    val segments: IntArray,
    val body: ByteArray,
) {
    val continued: Boolean get() = headerType and 0x01 != 0
    val first: Boolean get() = headerType and 0x02 != 0
    val last: Boolean get() = headerType and 0x04 != 0
}

/** a packet of a logical ogg stream with the granule of the page it ends on, -1 when no packet ended there */
class OggPacket(val data: ByteArray, val granule: Long)

/** reads ogg pages and the packets of the first logical stream out of [data]; the crc is not checked */
class OggReader(private val data: ByteArray) {
    fun pages(): List<OggPage> {
        val pages = ArrayList<OggPage>()
        var offset = 0
        while (offset + HEADER <= data.size) {
            if (!startsWith(data, offset, "OggS") || data[offset + 4] != 0.toByte()) break
            val count = data[offset + 26].toInt() and 0xff
            if (offset + HEADER + count > data.size) break
            val segments = IntArray(count) { data[offset + HEADER + it].toInt() and 0xff }
            val bodyStart = offset + HEADER + count
            val bodyEnd = bodyStart + segments.sum()
            if (bodyEnd > data.size) break
            pages += OggPage(
                headerType = data[offset + 5].toInt() and 0xff,
                granule = le64(data, offset + 6),
                serial = le32(data, offset + 14),
                sequence = le32(data, offset + 18),
                segments = segments,
                body = data.copyOfRange(bodyStart, bodyEnd),
            )
            offset = bodyEnd
        }
        return pages
    }

    /** the packets of the first page's stream; a packet left open by a lacing value of 255 goes on in the next page */
    fun packets(): List<OggPacket> {
        val pages = pages()
        val serial = pages.firstOrNull()?.serial ?: return emptyList()
        val packets = ArrayList<OggPacket>()
        var pending: ByteArrayOutputStream? = null
        for (page in pages) {
            if (page.serial != serial) continue
            // a continuation without its start, or a start where a continuation was due, loses the broken packet
            var skipping = page.continued && pending == null
            if (!page.continued) pending = null
            var position = 0
            var endedHere = -1
            for (lacing in page.segments) {
                if (!skipping) {
                    val out = pending ?: ByteArrayOutputStream()
                    out.write(page.body, position, lacing)
                    pending = out
                }
                position += lacing
                if (lacing < 255) {
                    pending?.let { packets += OggPacket(it.toByteArray(), -1) }
                    if (!skipping) endedHere = packets.size - 1
                    pending = null
                    skipping = false
                }
            }
            // the page's granule belongs to the last packet that ends on it
            if (endedHere >= 0) packets[endedHere] = OggPacket(packets[endedHere].data, page.granule)
        }
        return packets
    }

    private companion object {
        const val HEADER = 27
    }
}

/** the opus identification header (rfc 7845 5.1); [bytes] is the whole packet, as a decoder's csd-0 wants it */
class OpusHead(
    val version: Int,
    val channels: Int,
    val preSkip: Int,
    val inputRate: Long,
    val gain: Int,
    val mappingFamily: Int,
    val streamCount: Int,
    val coupledCount: Int,
    val mapping: IntArray,
    val bytes: ByteArray,
) {
    companion object {
        /** the head in [packet], null when it is no opus head of major version 0 or is cut short */
        fun parse(packet: ByteArray): OpusHead? {
            if (packet.size < 19 || !startsWith(packet, "OpusHead")) return null
            val version = packet[8].toInt() and 0xff
            val channels = packet[9].toInt() and 0xff
            if (version and 0xf0 != 0 || channels == 0) return null
            val family = packet[18].toInt() and 0xff
            val streams: Int
            val coupled: Int
            val mapping: IntArray
            if (family == 0) {
                if (channels > 2) return null
                streams = 1
                coupled = channels - 1
                mapping = IntArray(channels) { it }
            } else {
                if (packet.size < 21 + channels) return null
                streams = packet[19].toInt() and 0xff
                coupled = packet[20].toInt() and 0xff
                if (streams == 0 || coupled > streams) return null
                mapping = IntArray(channels) { packet[21 + it].toInt() and 0xff }
            }
            return OpusHead(
                version = version,
                channels = channels,
                preSkip = le16(packet, 10),
                inputRate = le32(packet, 12).toLong() and 0xffffffffL,
                gain = le16(packet, 16).toShort().toInt(),
                mappingFamily = family,
                streamCount = streams,
                coupledCount = coupled,
                mapping = mapping,
                bytes = packet,
            )
        }
    }
}

/**
 * the opus comment header (rfc 7845 5.2): the vendor and the comments, looked up by key without regard to case as
 * ffmpeg's metadata does. telegram's stream parts keep their channel metadata there
 */
class OpusTags(val vendor: String, val comments: List<Pair<String, String>>) {
    operator fun get(key: String): String? = comments.firstOrNull { it.first.equals(key, ignoreCase = true) }?.second

    /** the channel updates of TG_META: base64 of little endian int32s, channels, count, then the updates */
    val channelUpdates: List<ChannelUpdate> get() {
        val text = this["TG_META"] ?: return emptyList()
        val bytes = runCatching { Base64.getMimeDecoder().decode(text) }.getOrNull() ?: return emptyList()
        if (bytes.size < 8) return emptyList()
        val count = le32(bytes, 4).toLong() and 0xffffffffL
        // tgcalls keeps no update when one of them is cut short
        if (bytes.size < 8 + 12 * count) return emptyList()
        return List(count.toInt()) {
            val at = 8 + 12 * it
            ChannelUpdate(le32(bytes, at), le32(bytes, at + 4), le32(bytes, at + 8).toLong() and 0xffffffffL)
        }
    }

    /** the channels with video, a decimal of ACTIVE_MASK, 0 when absent or not a number */
    val activeMask: Long get() {
        val text = this["ACTIVE_MASK"]?.trimStart() ?: return 0
        return text.takeWhile { it in '0'..'9' }.toLongOrNull()?.takeIf { it <= 0xffffffffL } ?: 0
    }

    /** the space separated ENDPOINTS, split as std::getline does: no empty item for a trailing space */
    val endpoints: List<String> get() {
        val text = this["ENDPOINTS"] ?: return emptyList()
        val items = text.split(' ')
        return if (items.last().isEmpty()) items.dropLast(1) else items
    }

    /** each endpoint's channel: the endpoints in the order of the set bits of [activeMask], when the counts agree */
    val endpointChannels: Map<String, Int> get() {
        val mask = activeMask
        val endpoints = endpoints
        if (java.lang.Long.bitCount(mask) != endpoints.size) return emptyMap()
        val bits = (0 until 32).filter { mask and (1L shl it) != 0L }
        return endpoints.zip(bits).toMap()
    }

    companion object {
        /** the tags in [packet], null when it is no opus comment header or is cut short */
        fun parse(packet: ByteArray): OpusTags? {
            if (packet.size < 16 || !startsWith(packet, "OpusTags")) return null
            var offset = 8
            fun string(): String? {
                if (offset + 4 > packet.size) return null
                val length = le32(packet, offset).toLong() and 0xffffffffL
                offset += 4
                if (offset + length > packet.size) return null
                return String(packet, offset, length.toInt(), Charsets.UTF_8).also { offset += length.toInt() }
            }
            val vendor = string() ?: return null
            if (offset + 4 > packet.size) return null
            val count = le32(packet, offset).toLong() and 0xffffffffL
            offset += 4
            val comments = ArrayList<Pair<String, String>>()
            for (i in 0 until count) {
                val comment = string() ?: return null
                val equals = comment.indexOf('=')
                if (equals > 0) comments += comment.substring(0, equals) to comment.substring(equals + 1)
            }
            return OpusTags(vendor, comments)
        }
    }
}

/** from audio frame [frameIndex] on, channel [channelId] of the stream carries the participant with [ssrc] */
data class ChannelUpdate(val frameIndex: Int, val channelId: Int, val ssrc: Long)

private fun startsWith(bytes: ByteArray, magic: String): Boolean = startsWith(bytes, 0, magic)

private fun startsWith(bytes: ByteArray, at: Int, magic: String): Boolean =
    bytes.size >= at + magic.length && magic.indices.all { bytes[at + it] == magic[it].code.toByte() }

private fun le16(bytes: ByteArray, at: Int): Int = (bytes[at].toInt() and 0xff) or ((bytes[at + 1].toInt() and 0xff) shl 8)

private fun le32(bytes: ByteArray, at: Int): Int = le16(bytes, at) or (le16(bytes, at + 2) shl 16)

private fun le64(bytes: ByteArray, at: Int): Long = (le32(bytes, at).toLong() and 0xffffffffL) or (le32(bytes, at + 4).toLong() shl 32)
