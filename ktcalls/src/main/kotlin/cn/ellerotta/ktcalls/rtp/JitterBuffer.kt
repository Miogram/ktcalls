package cn.ellerotta.ktcalls.rtp

import java.util.TreeMap

/**
 * an adaptive jitter buffer for one audio stream at [clockRate]. [put] takes packets as they arrive, [poll] gives the
 * next thing to play each time the output wants a frame: a packet in timestamp order, a frame to conceal (a loss or a
 * packet not there yet, the decoder's plc), or silence before the stream started or after it stopped. the playout
 * delay follows the arrival jitter of the last [WINDOW] packets (its 95th percentile plus a frame), between [minDelayMs]
 * and [maxDelayMs]: a missing packet with enough audio behind it is lost, without that the output waits a frame for it
 * (growing the delay), a buffer longer than the delay for half a second drops a frame, and a packet behind the
 * playout point is dropped as late. thread safe; [durationOf] says how many samples a payload holds, 0 when unknown
 */
class JitterBuffer(
    private val clockRate: Int = 48_000,
    private val minDelayMs: Int = 40,
    private val maxDelayMs: Int = 200,
    private val durationOf: (ByteArray) -> Int = { 0 },
) {
    sealed interface Playout {
        class Packet(val payload: ByteArray, val timestamp: Long) : Playout
        data object Conceal : Playout
        data object Silence : Playout
    }

    private class Entry(val payload: ByteArray, val samples: Int)

    private val packets = TreeMap<Long, Entry>()
    private val transits = ArrayDeque<Long>()
    private var ssrc = 0
    private var lastExtended = -1L
    private var playing = false
    private var playout = 0L
    private var frameSamples = clockRate / 50
    private var stalls = 0
    private var overTarget = 0
    private var firstArrivalMs = 0L

    var targetDelayMs: Int = minDelayMs
        private set
    var late = 0L
        private set
    var lost = 0L
        private set
    var concealed = 0L
        private set
    var dropped = 0L
        private set

    @Synchronized
    fun put(packet: RtpPacket, arrivalMs: Long) {
        if (lastExtended >= 0 && packet.ssrc != ssrc) reset()
        ssrc = packet.ssrc
        val extended = extend(packet.timestamp)
        if (playing && extended < playout) {
            late += 1
            return
        }
        if (packets.containsKey(extended)) return
        val samples = durationOf(packet.payload)
        if (samples > 0) frameSamples = samples
        packets[extended] = Entry(packet.payload, samples)
        if (packets.size == 1 && !playing) firstArrivalMs = arrivalMs
        transits.addLast(arrivalMs - extended * 1000 / clockRate)
        if (transits.size > WINDOW) transits.removeFirst()
        retarget()
    }

    @Synchronized
    fun poll(nowMs: Long): Playout {
        if (!playing) {
            val first = packets.firstEntry() ?: return Playout.Silence
            val buffered = depthFrom(first.key)
            if (buffered < targetDelayMs && nowMs - firstArrivalMs < targetDelayMs) return Playout.Silence
            playing = true
            playout = first.key
            stalls = 0
        }
        // a frame longer than the delay for a while: skip one to catch up
        val depth = depthFrom(playout)
        overTarget = if (depth > targetDelayMs + 2 * frameMs()) overTarget + 1 else 0
        if (overTarget >= SHRINK_AFTER && packets.size > 1) {
            overTarget = 0
            val skipped = packets.ceilingEntry(playout)
            if (skipped != null && skipped.key == playout) {
                packets.remove(playout)
                playout += samplesOf(playout, skipped.value)
                dropped += 1
            }
        }
        val entry = packets[playout]
        if (entry != null) {
            packets.remove(playout)
            val timestamp = playout
            playout += samplesOf(playout, entry)
            stalls = 0
            return Playout.Packet(entry.payload, timestamp)
        }
        val later = packets.ceilingKey(playout)
        if (later == null) {
            // nothing behind: wait, and after a while start over as if the stream began again
            stalls += 1
            if (stalls > MAX_STALLS) {
                playing = false
                return Playout.Silence
            }
            concealed += 1
            return Playout.Conceal
        }
        concealed += 1
        if (depthFrom(playout) >= targetDelayMs) {
            lost += 1
            playout = minOf(later, playout + frameSamples)
        }
        return Playout.Conceal
    }

    @Synchronized
    fun reset() {
        packets.clear()
        transits.clear()
        lastExtended = -1
        playing = false
        stalls = 0
        overTarget = 0
        targetDelayMs = minDelayMs
    }

    private fun frameMs() = frameSamples * 1000 / clockRate

    private fun samplesOf(at: Long, entry: Entry): Int {
        if (entry.samples > 0) return entry.samples
        val next = packets.higherKey(at) ?: return frameSamples
        return (next - at).toInt().coerceIn(1, clockRate)
    }

    // the audio from [from] to the end of the newest packet, in ms
    private fun depthFrom(from: Long): Int {
        val last = packets.lastEntry() ?: return 0
        val end = last.key + (if (last.value.samples > 0) last.value.samples else frameSamples)
        return ((end - from) * 1000 / clockRate).toInt()
    }

    private fun retarget() {
        if (transits.size < 2) return
        val base = transits.min()
        val spreads = transits.map { it - base }.sorted()
        val p95 = spreads[((spreads.size - 1) * 95) / 100]
        val wanted = (p95 + frameMs()).toInt().coerceIn(minDelayMs, maxDelayMs)
        // up at once, down slowly
        targetDelayMs = if (wanted >= targetDelayMs) wanted else targetDelayMs - minOf(targetDelayMs - wanted, 1)
    }

    // the 32 bit timestamp unwrapped next to the last one
    private fun extend(timestamp: Long): Long {
        if (lastExtended < 0) {
            lastExtended = timestamp
            return timestamp
        }
        val last32 = lastExtended and 0xffffffffL
        var diff = timestamp - last32
        if (diff > 0x80000000L) diff -= 0x100000000L else if (diff < -0x80000000L) diff += 0x100000000L
        val extended = lastExtended + diff
        if (extended > lastExtended) lastExtended = extended
        return extended
    }

    private companion object {
        const val WINDOW = 100
        const val SHRINK_AFTER = 25
        const val MAX_STALLS = 10
    }
}
