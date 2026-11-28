package cn.ellerotta.ktcalls

import java.nio.ByteBuffer

/**
 * the reliable signaling of library version 10.0.0 over `phone.sendSignalingData`: each message goes in an encrypted
 * packet ([SignalingCrypto]) as `seq:uint32 0x7f length:uint32 bytes`, where seq's top bit marks a packet of one message
 * and the next one a message that wants an ack. acks (`seq 0xff`) and messages not acked yet ride along the next
 * packets; a packet with nothing new starts with an empty message (`seq 0xfe`). unacked messages go again after 3 s
 * at the earliest, and an ack or a resend that found no packet to ride goes alone after 5 s ([requestService]).
 * packets seen already, or older than the last 64, are dropped. not thread safe: one thread drives it
 */
class SignalingConnection(
    key: ByteArray,
    outgoing: Boolean,
    private val clock: () -> Long,
    /** asks for [service] with the cause after the delay in ms, 0 meaning now */
    private val requestService: (delayMs: Long, cause: Int) -> Unit,
) {
    private class Unacked(val data: ByteArray, var lastSent: Long)

    private val crypto = SignalingCrypto(key, outgoing)
    private var counter = 0
    private val largestIncoming = ArrayList<Int>()
    private val acksSent = ArrayList<Int>()
    private val acksToSend = ArrayList<Int>()
    private val unacked = ArrayList<Unacked>()
    private var resendTimer = false
    private var acksTimer = false

    /** the packet carrying [message], which wants an ack; null when it does not fit or too much is unacked */
    fun prepare(message: ByteArray): ByteArray? {
        val seq = nextSeq(requiresAck = true, single = false) ?: return null
        val serialized = ByteBuffer.allocate(9 + message.size).putInt(seq).put(CUSTOM).putInt(message.size).put(message).array()
        if (!fits(serialized.size, 0)) return null
        val enqueued = unacked.isNotEmpty()
        val packet = if (enqueued) null else withAdditional(serialized)
        unacked += Unacked(serialized, clock())
        if (packet != null) return crypto.encrypt(packet)
        // messages that want an ack go in order, starting with the oldest not acked
        unacked.forEach { it.lastSent = 0 }
        return service(0)
    }

    /** a packet of what waits: acks and messages to resend; null when nothing does */
    fun service(cause: Int): ByteArray? {
        if (cause == CAUSE_ACKS) acksTimer = false else if (cause == CAUSE_RESEND) resendTimer = false
        if (unacked.isEmpty() && acksToSend.isEmpty()) return null
        val seq = nextSeq(requiresAck = false, single = false) ?: return null
        return crypto.encrypt(withAdditional(ByteBuffer.allocate(5).putInt(seq).put(EMPTY).array()))
    }

    /** the new messages in [packet], in order; null when it is not a valid packet of this call or seen already */
    fun receive(packet: ByteArray): List<ByteArray>? {
        val plain = crypto.decrypt(packet) ?: return null
        if (plain.size < 5) return null
        val reader = ByteBuffer.wrap(plain)
        val packetSeq = reader.int
        if (!registerIncoming(counterOf(packetSeq))) return null
        val packetCounter = counterOf(packetSeq)
        var seq = packetSeq
        var additional = false
        var firstRequiringAck = true
        var newRequiringAck = false
        val messages = ArrayList<ByteArray>()
        while (true) {
            if (!reader.hasRemaining()) return null
            val single = seq and SINGLE_BIT != 0
            if (single && additional) return null
            when (reader.get()) {
                EMPTY -> if (additional) return null
                ACK -> if (additional) ackMine(seq) else return null
                CUSTOM -> {
                    if (reader.remaining() < 4) return null
                    val length = reader.int
                    if (length < 0 || length > MAX_MESSAGE || reader.remaining() < length) return null
                    val message = ByteArray(length).also { reader.get(it) }
                    val counter = counterOf(seq)
                    val requiresAck = seq and ACK_BIT != 0
                    val skip = if (requiresAck) {
                        !registerSentAck(counter, firstRequiringAck)
                    } else {
                        additional && (counter > packetCounter || !registerIncoming(counter))
                    }
                    if (requiresAck) {
                        firstRequiringAck = false
                        if (!skip) newRequiringAck = true
                        if (seq !in acksToSend) acksToSend += seq
                    }
                    if (!skip) messages += message
                }
                else -> return null
            }
            if (!reader.hasRemaining()) break
            if (single || reader.remaining() < 5) return null
            seq = reader.int
            additional = true
        }
        if (acksToSend.isNotEmpty()) {
            if (newRequiringAck) {
                requestService(0, 0)
            } else if (!acksTimer) {
                acksTimer = true
                requestService(MAX_ACK_DELAY, CAUSE_ACKS)
            }
        }
        return messages
    }

    private fun nextSeq(requiresAck: Boolean, single: Boolean): Int? {
        if (requiresAck && unacked.size >= MAX_UNACKED) return null
        if (counter == MAX_COUNTER) return null
        counter += 1
        return counter or (if (single) SINGLE_BIT else 0) or (if (requiresAck) ACK_BIT else 0)
    }

    private fun fits(size: Int, more: Int): Boolean = more < MAX_PACKET && 16 + size + more <= MAX_PACKET

    // acks first, then the unacked messages whose time came, in order, as many as fit
    private fun withAdditional(start: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream().apply { write(start) }
        var acks = 0
        while (acks < acksToSend.size && fits(out.size(), ACK_SIZE)) {
            out.write(ByteBuffer.allocate(ACK_SIZE).putInt(acksToSend[acks]).put(ACK).array())
            acks += 1
        }
        repeat(acks) { acksToSend.removeAt(0) }
        if (unacked.isNotEmpty()) {
            val now = clock()
            for (message in unacked) {
                val due = if (message.lastSent != 0L) message.lastSent + MIN_RESEND_DELAY else 0
                if (due > now || !fits(out.size(), message.data.size)) break
                out.write(message.data)
                message.lastSent = now
            }
            if (!resendTimer) {
                resendTimer = true
                requestService(MAX_RESEND_DELAY, CAUSE_RESEND)
            }
        }
        return out.toByteArray()
    }

    // the last 64 counters seen, sorted; false for one seen already or older than them
    private fun registerIncoming(counter: Int): Boolean {
        val list = largestIncoming
        val position = lowerBound(list, counter)
        val largest = list.lastOrNull() ?: 0
        if (position < list.size && list[position] == counter) return false
        if (counter.toLong() + KEEP_COUNTERS <= largest) return false
        val erase = list.indexOfFirst { it.toLong() + KEEP_COUNTERS > counter }.let { if (it < 0) list.size else it }
        repeat(erase) { list.removeAt(0) }
        list.add(position - erase, counter)
        return true
    }

    // the counters of messages wanting an ack seen already: false for a repeat
    private fun registerSentAck(counter: Int, firstInPacket: Boolean): Boolean {
        val list = acksSent
        val position = lowerBound(list, counter)
        val already = position < list.size && list[position] == counter
        if (firstInPacket) {
            repeat(position) { list.removeAt(0) }
            if (!already) list.add(0, counter)
        } else if (!already) {
            list.add(position, counter)
        }
        return !already
    }

    private fun ackMine(seq: Int) {
        val index = unacked.indexOfFirst { ByteBuffer.wrap(it.data).int == seq }
        if (index >= 0) unacked.removeAt(index)
    }

    private fun lowerBound(list: List<Int>, value: Int): Int {
        var low = 0
        var high = list.size
        while (low < high) {
            val middle = (low + high) ushr 1
            if (list[middle] < value) low = middle + 1 else high = middle
        }
        return low
    }

    private fun counterOf(seq: Int): Int = seq and SINGLE_BIT.inv() and ACK_BIT.inv()

    companion object {
        const val CAUSE_ACKS = 1
        const val CAUSE_RESEND = 2

        private const val SINGLE_BIT = 1 shl 31
        private const val ACK_BIT = 1 shl 30
        private const val MAX_COUNTER = (1 shl 30) - 1
        private const val CUSTOM: Byte = 0x7f
        private const val EMPTY: Byte = -2
        private const val ACK: Byte = -1
        private const val ACK_SIZE = 5
        private const val MAX_PACKET = 16 * 1024
        private const val MAX_MESSAGE = 1024 * 1024
        private const val MAX_UNACKED = 64 * 1024
        private const val KEEP_COUNTERS = 64
        private const val MIN_RESEND_DELAY = 3_000L
        private const val MAX_RESEND_DELAY = 5_000L
        private const val MAX_ACK_DELAY = 5_000L
    }
}
