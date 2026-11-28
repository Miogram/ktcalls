package cn.ellerotta.ktcalls.rtp

import cn.ellerotta.ktcalls.audio.OpusPacket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class JitterBufferTest {
    private class Result(val played: List<Int>, val conceals: List<Int>, val buffer: JitterBuffer, val firstPlayMs: Long)

    // n packets of 20 ms sent every 20 ms from t=0; [arrival] gives each one's arrival or null when it is lost. the
    // output asks every 20 ms; returns the packet numbers played in order and the number of polls that concealed
    private fun simulate(n: Int, arrival: (Int) -> Long?, seconds: Int = n / 50 + 2): Result {
        val buffer = JitterBuffer(durationOf = OpusPacket::samples)
        val arrivals = (0 until n).mapNotNull { i -> arrival(i)?.let { it to i } }.sortedBy { it.first }
        val played = ArrayList<Int>()
        val conceals = ArrayList<Int>()
        var next = 0
        var firstPlay = -1L
        for (t in 0L..seconds * 1000L) {
            while (next < arrivals.size && arrivals[next].first <= t) {
                val i = arrivals[next].second
                // a 20 ms celt frame, its number in the payload
                buffer.put(RtpPacket(111, (1000 + i) and 0xffff, 0xfffff000L + 960L * i and 0xffffffffL, 7, byteArrayOf(0xb8.toByte(), (i shr 8).toByte(), i.toByte())), t)
                next += 1
            }
            if (t % 20 == 0L) {
                when (val out = buffer.poll(t)) {
                    is JitterBuffer.Playout.Packet -> {
                        if (firstPlay < 0) firstPlay = t
                        played += ((out.payload[1].toInt() and 0xff) shl 8) or (out.payload[2].toInt() and 0xff)
                    }
                    JitterBuffer.Playout.Conceal -> conceals += played.lastOrNull() ?: -1
                    JitterBuffer.Playout.Silence -> Unit
                }
            }
        }
        return Result(played, conceals, buffer, firstPlay)
    }

    @Test
    fun steadyPacketsPlayInOrderAfterTheMinimumDelay() {
        val result = simulate(500, { 20L * it + 30 })
        assertEquals((0 until 500).toList(), result.played)
        assertEquals("only after the stream ended", emptyList<Int>(), result.conceals.filter { it < 499 })
        assertEquals(40, result.buffer.targetDelayMs)
        assertTrue("starts within the minimum delay, ${result.firstPlayMs}", result.firstPlayMs in 60L..80L)
    }

    @Test
    fun reorderedPacketsComeOutInOrder() {
        // every fourth pair swapped, 15 ms apart
        val result = simulate(400, { i -> 20L * i + if (i % 8 == 4) 35 else if (i % 8 == 5) 20 else 30 })
        assertEquals((0 until 400).toList(), result.played)
        assertEquals(0L, result.buffer.lost)
        assertEquals(0L, result.buffer.late)
    }

    @Test
    fun lostPacketsAreConcealedInTheirPlace() {
        val random = Random(1)
        val lostOnes = (0 until 500).filter { it in 5..494 && random.nextInt(100) < 5 }.toSet()
        val result = simulate(500, { i -> if (i in lostOnes) null else 20L * i + 30 })
        assertEquals((0 until 500).filter { it !in lostOnes }, result.played)
        assertEquals(lostOnes.size.toLong(), result.buffer.lost)
        // each loss is concealed right after the last packet played before it; a run of losses that empties the
        // buffer may wait a frame more
        val before = lostOnes.map { lost -> (lost - 1 downTo 0).first { it !in lostOnes } }
        val conceals = result.conceals.filter { it < 499 }
        assertEquals(before.toSet(), conceals.toSet())
        assertTrue("${conceals.size} for ${before.size}", conceals.size in before.size..before.size + 3)
    }

    @Test
    fun jitterRaisesTheDelayAndFewPacketsComeLate() {
        val random = Random(2)
        val result = simulate(1500, { i -> 20L * i + 30 + random.nextLong(0, 100) })
        val target = result.buffer.targetDelayMs
        assertTrue("delay $target follows 100 ms of jitter", target in 100..140)
        assertTrue("late ${result.buffer.late}", result.buffer.late <= 15)
        assertEquals("in order", result.played.sorted(), result.played)
        assertTrue("almost all played: ${result.played.size}", result.played.size >= 1480)
    }

    @Test
    fun theDelayStaysWithinItsBounds() {
        val random = Random(3)
        val wild = simulate(1000, { i -> 20L * i + random.nextLong(0, 600) })
        assertEquals(200, wild.buffer.targetDelayMs)
        assertEquals("in order", wild.played.sorted(), wild.played)
    }

    @Test
    fun aPacketBehindThePlayoutIsDroppedAsLate() {
        // packet 100 comes half a second late, after the ones around it played
        val result = simulate(300, { i -> if (i == 100) 20L * i + 530 else 20L * i + 30 })
        assertEquals((0 until 300).filter { it != 100 }, result.played)
        assertEquals(1L, result.buffer.late)
        assertEquals(1L, result.buffer.lost)
    }

    @Test
    fun theDelayComesBackDownWhenTheJitterGoes() {
        val random = Random(4)
        // two seconds of 150 ms jitter, then 20 s steady
        val result = simulate(1100, { i -> 20L * i + 30 + if (i < 100) random.nextLong(0, 150) else 0 })
        assertTrue("delay ${result.buffer.targetDelayMs} back near the minimum", result.buffer.targetDelayMs <= 50)
        assertTrue("frames dropped to catch up: ${result.buffer.dropped}", result.buffer.dropped >= 3)
        assertEquals("in order", result.played.sorted(), result.played)
    }

    @Test
    fun aStreamThatStopsGoesSilentAndStartsAgain() {
        // 200 packets, a 2 s pause in sending, 200 more
        val result = simulate(400, { i -> if (i < 200) 20L * i + 30 else 20L * i + 2030 }, seconds = 12)
        assertEquals((0 until 400).toList(), result.played)
        assertTrue("a few frames concealed in the gap, then silence: ${result.conceals.size}", result.conceals.count { it < 399 } in 1..11)
    }
}
