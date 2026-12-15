package cn.ellerotta.ktcalls.sctp

import cn.ellerotta.ktcalls.net.Cancellable
import cn.ellerotta.ktcalls.net.EventLoop
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.TreeMap

/**
 * the one webrtc data channel of a call (rfc 8831, 8832) over a minimal sctp association (rfc 4960) inside dtls, on
 * [loop]. webrtc's sctp starts the association from both sides at once; so does [start]: our init and the peer's
 * each get an init ack with the same tag and first tsn (rfc 4960 5.2.1), both cookies are echoed and acked, and the
 * association is up at the first cookie ack or cookie echo. a peer's init is answered also without [start]. no
 * extension is offered (no partial reliability, no stream reset, no i-data). data chunks are taken in tsn order (fragments joined) and acked at once with gap blocks; ours are small
 * whole messages, sent again on a retransmission timer until acked. a channel the peer opens (dcep open on its stream)
 * is acked and becomes ours; [open] opens one ourselves on the stream it names or one of our parity (even as the dtls
 * client). text messages only. [send] carries an sctp packet into dtls
 */
class SctpDataChannel(
    private val loop: EventLoop,
    private val dtlsClient: Boolean,
    private val send: (ByteArray) -> Unit,
    private val listener: Listener,
) {
    interface Listener {
        fun onOpen(label: String)
        fun onMessage(text: String)
        fun onClosed()
    }

    private class Outstanding(val tsn: Long, val chunk: ByteArray) {
        var sentAt = 0L
    }

    private val random = SecureRandom()
    private val localTag = random.nextInt().let { if (it == 0) 1 else it }
    private var peerTag = 0
    private var nextTsn = random.nextInt().toLong() and 0xffffffffL
    private var peerCumulative = -1L
    private var established = false
    private var closed = false
    private val cookie = ByteArray(32).also(random::nextBytes)
    private val received = TreeMap<Long, ByteArray>()
    private val outstanding = ArrayList<Outstanding>()
    private val pending = ArrayList<Pair<Int, ByteArray>>()
    private var retransmitTimer: Cancellable? = null
    private var rto = INITIAL_RTO
    private var stream = -1
    private var streamSequence = 0
    private var label = ""
    private var openWanted: String? = null
    private var openStream: Int? = null
    private var setupTimer: Cancellable? = null
    private var setupRto = INITIAL_RTO
    private var peerCookieEchoed = false
    private val fragments = java.io.ByteArrayOutputStream()

    var isOpen = false
        private set

    /** starts the association from our side with an init, sent again until the peer answers */
    fun start() {
        if (established || closed) return
        val init = ByteBuffer.allocate(16).putInt(localTag).putInt(WINDOW).putShort(STREAMS).putShort(STREAMS).putInt(nextTsn.toInt()).array()
        setupRepeat(chunk(INIT, 0, init), MAX_SETUP_TRIES)
    }

    private fun setupRepeat(chunk: ByteArray, tries: Int) {
        setupTimer?.cancel()
        if (tries == 0 || established || closed) return
        sendChunks(chunk)
        setupTimer = loop.schedule(setupRto) {
            setupRto = minOf(setupRto * 2, MAX_RTO)
            setupRepeat(chunk, tries - 1)
        }
    }

    /** opens the channel [label] once the association is up, on [streamId] or one of our parity; the peer gets a dcep open */
    fun open(label: String, streamId: Int? = null) {
        if (stream >= 0) return
        openWanted = label
        openStream = streamId
        if (established) openNow()
    }

    /** a text message on the channel; dropped while it is not open */
    fun send(text: String) {
        if (!isOpen || closed) return
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (bytes.isEmpty()) queueData(PPID_STRING_EMPTY, byteArrayOf(0)) else queueData(PPID_STRING, bytes)
    }

    fun close() {
        closed = true
        retransmitTimer?.cancel()
        setupTimer?.cancel()
    }

    /** an sctp packet out of dtls */
    fun receive(packet: ByteArray) {
        if (closed || packet.size < 12) return
        val buffer = ByteBuffer.wrap(packet)
        val tag = buffer.getInt(4)
        val checksum = Integer.reverseBytes(buffer.getInt(8))
        val zeroed = packet.copyOf().also { for (i in 8 until 12) it[i] = 0 }
        if (Crc32c.of(zeroed) != checksum) return
        var at = 12
        val firstType = packet[12].toInt() and 0xff
        if (firstType != INIT && tag != localTag) return
        var sackNeeded = false
        while (at + 4 <= packet.size) {
            val type = packet[at].toInt() and 0xff
            val flags = packet[at + 1].toInt() and 0xff
            val length = buffer.getShort(at + 2).toInt() and 0xffff
            if (length < 4 || at + length > packet.size) break
            val value = packet.copyOfRange(at + 4, at + length)
            when (type) {
                INIT -> onInit(value)
                INIT_ACK -> onInitAck(value)
                COOKIE_ECHO -> onCookieEcho(value)
                COOKIE_ACK -> becomeEstablished()
                DATA -> if (established && onData(flags, value)) sackNeeded = true
                SACK -> onSack(value)
                HEARTBEAT -> sendChunks(chunk(HEARTBEAT_ACK, 0, value))
                ABORT -> shutDown()
                SHUTDOWN -> sendChunks(chunk(SHUTDOWN_ACK, 0, ByteArray(0))).also { shutDown() }
                SHUTDOWN_COMPLETE -> shutDown()
            }
            at += (length + 3) / 4 * 4
        }
        if (sackNeeded) sendSack()
    }

    private fun onInit(value: ByteArray) {
        if (value.size < 16) return
        val init = ByteBuffer.wrap(value)
        peerTag = init.getInt(0)
        val peerTsn = init.getInt(12).toLong() and 0xffffffffL
        if (!established) peerCumulative = (peerTsn - 1) and 0xffffffffL
        // init ack: our tag, window, streams, our first tsn, and the state cookie
        val cookieParameter = parameter(STATE_COOKIE, cookie)
        val ack = ByteBuffer.allocate(16 + cookieParameter.size)
            .putInt(localTag).putInt(WINDOW).putShort(STREAMS).putShort(STREAMS).putInt(nextTsn.toInt())
            .put(cookieParameter).array()
        sendChunks(chunk(INIT_ACK, 0, ack))
    }

    private fun onInitAck(value: ByteArray) {
        if (established || peerCookieEchoed || value.size < 16) return
        val ack = ByteBuffer.wrap(value)
        peerTag = ack.getInt(0)
        peerCumulative = ((ack.getInt(12).toLong() and 0xffffffffL) - 1) and 0xffffffffL
        // the state cookie among the parameters
        var at = 16
        while (at + 4 <= value.size) {
            val type = ack.getShort(at).toInt() and 0xffff
            val length = ack.getShort(at + 2).toInt() and 0xffff
            if (length < 4 || at + length > value.size) return
            if (type == STATE_COOKIE) {
                peerCookieEchoed = true
                setupRto = INITIAL_RTO
                setupRepeat(chunk(COOKIE_ECHO, 0, value.copyOfRange(at + 4, at + length)), MAX_SETUP_TRIES)
                return
            }
            at += (length + 3) / 4 * 4
        }
    }

    private fun onCookieEcho(value: ByteArray) {
        if (!value.contentEquals(cookie)) return
        sendChunks(chunk(COOKIE_ACK, 0, ByteArray(0)))
        becomeEstablished()
    }

    private fun becomeEstablished() {
        if (established) return
        established = true
        setupTimer?.cancel()
        openWanted?.let { openNow() }
        flush()
    }

    // true when a sack should follow
    private fun onData(flags: Int, value: ByteArray): Boolean {
        if (value.size < 12) return true
        val chunkData = ByteBuffer.wrap(value)
        val tsn = chunkData.getInt(0).toLong() and 0xffffffffL
        if (serialLessOrEqual(tsn, peerCumulative) || received.containsKey(tsn)) return true
        received[tsn] = byteArrayOf(flags.toByte()) + value
        while (true) {
            val next = (peerCumulative + 1) and 0xffffffffL
            val data = received.remove(next) ?: break
            peerCumulative = next
            deliver(data[0].toInt(), data.copyOfRange(1, data.size))
        }
        return true
    }

    private fun deliver(flags: Int, value: ByteArray) {
        val chunkData = ByteBuffer.wrap(value)
        val streamId = chunkData.getShort(4).toInt() and 0xffff
        val ppid = chunkData.getInt(8)
        val payload = value.copyOfRange(12, value.size)
        if (flags and FLAG_BEGIN != 0) fragments.reset()
        fragments.write(payload)
        if (flags and FLAG_END == 0) return
        val message = fragments.toByteArray()
        fragments.reset()
        when (ppid) {
            PPID_DCEP -> onDcep(streamId, message)
            PPID_STRING -> if (streamId == stream && isOpen) listener.onMessage(String(message, Charsets.UTF_8))
            PPID_STRING_EMPTY -> if (streamId == stream && isOpen) listener.onMessage("")
        }
    }

    private fun onDcep(streamId: Int, message: ByteArray) {
        if (message.isEmpty()) return
        when (message[0].toInt()) {
            DCEP_OPEN -> {
                if (message.size < 12) return
                val m = ByteBuffer.wrap(message)
                val labelLength = m.getShort(8).toInt() and 0xffff
                if (12 + labelLength > message.size) return
                val peerLabel = String(message, 12, labelLength, Charsets.UTF_8)
                queueData(PPID_DCEP, byteArrayOf(DCEP_ACK.toByte()), streamId)
                if (stream < 0 || stream == streamId) {
                    stream = streamId
                    label = peerLabel
                    if (!isOpen) {
                        isOpen = true
                        listener.onOpen(peerLabel)
                    }
                }
            }
            DCEP_ACK -> Unit
        }
    }

    private fun openNow() {
        val wanted = openWanted ?: return
        openWanted = null
        if (stream >= 0) return
        stream = openStream ?: if (dtlsClient) 0 else 1
        label = wanted
        val labelBytes = wanted.toByteArray(Charsets.UTF_8)
        val open = ByteBuffer.allocate(12 + labelBytes.size)
            .put(DCEP_OPEN.toByte()).put(0).putShort(0).putInt(0)
            .putShort(labelBytes.size.toShort()).putShort(0).put(labelBytes).array()
        queueData(PPID_DCEP, open, stream)
        isOpen = true
        listener.onOpen(wanted)
    }

    private fun queueData(ppid: Int, payload: ByteArray, streamId: Int = stream) {
        pending += streamId to (ByteBuffer.allocate(4).putInt(ppid).array() + payload)
        if (established) flush()
    }

    private fun flush() {
        for ((streamId, ppidAndPayload) in pending) {
            val tsn = nextTsn
            nextTsn = (nextTsn + 1) and 0xffffffffL
            val value = ByteBuffer.allocate(8 + ppidAndPayload.size)
                .putInt(tsn.toInt()).putShort(streamId.toShort()).putShort(streamSequence++.toShort()).put(ppidAndPayload).array()
            val data = chunk(DATA, FLAG_BEGIN or FLAG_END, value)
            val entry = Outstanding(tsn, data)
            entry.sentAt = loop.now()
            outstanding += entry
            sendChunks(data)
        }
        pending.clear()
        armRetransmit()
    }

    private fun onSack(value: ByteArray) {
        if (value.size < 4) return
        val cumulative = ByteBuffer.wrap(value).getInt(0).toLong() and 0xffffffffL
        val before = outstanding.size
        outstanding.removeAll { serialLessOrEqual(it.tsn, cumulative) }
        if (outstanding.size != before) rto = INITIAL_RTO
        if (outstanding.isEmpty()) {
            retransmitTimer?.cancel()
            retransmitTimer = null
        }
    }

    private fun armRetransmit() {
        if (outstanding.isEmpty() || retransmitTimer != null) return
        retransmitTimer = loop.schedule(rto) {
            retransmitTimer = null
            if (closed || outstanding.isEmpty()) return@schedule
            outstanding.forEach { sendChunks(it.chunk) }
            rto = minOf(rto * 2, MAX_RTO)
            armRetransmit()
        }
    }

    private fun sendSack() {
        // gap blocks for what came after a hole, as offsets from the cumulative tsn
        val gaps = ArrayList<Pair<Int, Int>>()
        var start = -1L
        var end = -1L
        for (tsn in received.keys) {
            val offset = (tsn - peerCumulative) and 0xffffffffL
            if (start >= 0 && offset == end + 1) {
                end = offset
            } else {
                if (start >= 0) gaps += start.toInt() to end.toInt()
                start = offset
                end = offset
            }
        }
        if (start >= 0) gaps += start.toInt() to end.toInt()
        val sack = ByteBuffer.allocate(12 + 4 * gaps.size)
            .putInt(peerCumulative.toInt()).putInt(WINDOW).putShort(gaps.size.toShort()).putShort(0)
        gaps.forEach { (s, e) -> sack.putShort(s.toShort()).putShort(e.toShort()) }
        sendChunks(chunk(SACK, 0, sack.array()))
    }

    private fun shutDown() {
        if (closed) return
        closed = true
        isOpen = false
        retransmitTimer?.cancel()
        listener.onClosed()
    }

    private fun sendChunks(vararg chunks: ByteArray) {
        val size = 12 + chunks.sumOf { it.size }
        val packet = ByteBuffer.allocate(size).putShort(PORT).putShort(PORT).putInt(peerTag).putInt(0)
        chunks.forEach { packet.put(it) }
        val bytes = packet.array()
        ByteBuffer.wrap(bytes).putInt(8, Integer.reverseBytes(Crc32c.of(bytes)))
        send(bytes)
    }

    private fun chunk(type: Int, flags: Int, value: ByteArray): ByteArray {
        val length = 4 + value.size
        return ByteBuffer.allocate((length + 3) / 4 * 4).put(type.toByte()).put(flags.toByte()).putShort(length.toShort()).put(value).array()
    }

    private fun parameter(type: Int, value: ByteArray): ByteArray {
        val length = 4 + value.size
        return ByteBuffer.allocate((length + 3) / 4 * 4).putShort(type.toShort()).putShort(length.toShort()).put(value).array()
    }

    private fun serialLessOrEqual(a: Long, b: Long): Boolean = ((b - a) and 0xffffffffL) < 0x80000000L

    companion object {
        private const val PORT: Short = 5000
        private const val WINDOW = 131_072
        private const val STREAMS: Short = 1024
        private const val INITIAL_RTO = 1_000L
        private const val MAX_RTO = 8_000L
        private const val MAX_SETUP_TRIES = 8
        private const val COOKIE_ACK = 11

        private const val DATA = 0
        private const val INIT = 1
        private const val INIT_ACK = 2
        private const val SACK = 3
        private const val HEARTBEAT = 4
        private const val HEARTBEAT_ACK = 5
        private const val ABORT = 6
        private const val SHUTDOWN = 7
        private const val SHUTDOWN_ACK = 8
        private const val COOKIE_ECHO = 10
        private const val SHUTDOWN_COMPLETE = 14
        private const val STATE_COOKIE = 7
        private const val FLAG_END = 0x01
        private const val FLAG_BEGIN = 0x02

        private const val PPID_DCEP = 50
        private const val PPID_STRING = 51
        private const val PPID_STRING_EMPTY = 56
        private const val DCEP_OPEN = 0x03
        private const val DCEP_ACK = 0x02
    }
}

/** crc32c (castagnoli, reflected), sctp's checksum (rfc 4960 appendix b) */
internal object Crc32c {
    private val table = IntArray(256) { n ->
        var c = n
        repeat(8) { c = if (c and 1 != 0) (c ushr 1) xor 0x82F63B78.toInt() else c ushr 1 }
        c
    }

    fun of(bytes: ByteArray): Int {
        var crc = -1
        for (b in bytes) crc = table[(crc xor b.toInt()) and 0xff] xor (crc ushr 8)
        return crc.inv()
    }
}
