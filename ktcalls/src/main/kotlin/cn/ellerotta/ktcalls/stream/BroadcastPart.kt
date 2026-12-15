package cn.ellerotta.ktcalls.stream

/**
 * a broadcast part as tgcalls' `VideoStreamingPart` reads it: a header (signature, container name, active mask, one
 * event) and the media after it, of which [media] is the event's slice in the [container] format (usually "mp4"): an
 * rtmp stream's unified part (its audio and video) or stream mode's video of one channel
 */
class BroadcastPart(
    val container: String,
    val activeMask: Int,
    val event: Event,
    val media: ByteArray,
) {
    /** where the event's media starts after the header, its endpoint, rotation in degrees and an extra value */
    data class Event(val offset: Int, val endpointId: String, val rotation: Int, val extra: Int)

    companion object {
        const val SIGNATURE = 0xa12e810d.toInt()

        /**
         * the part in [data], null when the signature is wrong, the header is cut short or the event's slice is
         * outside the media. tgcalls reads one event whatever the count says, so this does too
         */
        fun parse(data: ByteArray): BroadcastPart? {
            val reader = Reader(data)
            if (reader.int32() != SIGNATURE) return null
            val container = reader.string() ?: return null
            val activeMask = reader.int32() ?: return null
            reader.int32() ?: return null
            val event = Event(
                offset = reader.int32() ?: return null,
                endpointId = reader.string() ?: return null,
                rotation = reader.int32() ?: return null,
                extra = reader.int32() ?: return null,
            )
            // tgcalls drops the header and slices from the event's offset to the end (it is the last event)
            val start = reader.offset.toLong() + event.offset
            if (event.offset < 0 || start >= data.size) return null
            return BroadcastPart(container, activeMask, event, data.copyOfRange(start.toInt(), data.size))
        }
    }

    private class Reader(private val data: ByteArray) {
        var offset = 0

        fun int32(): Int? {
            if (offset.toLong() + 4 > data.size) return null
            val value = (data[offset].toInt() and 0xff) or
                ((data[offset + 1].toInt() and 0xff) shl 8) or
                ((data[offset + 2].toInt() and 0xff) shl 16) or
                ((data[offset + 3].toInt() and 0xff) shl 24)
            offset += 4
            return value
        }

        // a tl style string: one length byte, or 254 and three length bytes, then padding to four bytes. tgcalls
        // narrows the long length to a byte; the long form is tl's, so all three bytes count here
        fun string(): String? {
            if (offset >= data.size) return null
            val first = data[offset++].toInt() and 0xff
            val length: Int
            val padding: Int
            if (first == 254) {
                if (offset + 3 > data.size) return null
                length = (data[offset].toInt() and 0xff) or
                    ((data[offset + 1].toInt() and 0xff) shl 8) or
                    ((data[offset + 2].toInt() and 0xff) shl 16)
                offset += 3
                padding = (4 - length % 4) % 4
            } else {
                length = first
                padding = (4 - (length + 1) % 4) % 4
            }
            if (offset.toLong() + length > data.size) return null
            val value = String(data, offset, length, Charsets.UTF_8)
            offset += length + padding
            return value
        }
    }
}
