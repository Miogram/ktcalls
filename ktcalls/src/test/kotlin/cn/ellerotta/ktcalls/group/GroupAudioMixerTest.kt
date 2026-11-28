package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.rtp.AudioLevel
import cn.ellerotta.ktcalls.rtp.RtpPacket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class GroupAudioMixerTest {
    private val codecs = MarkerCodecs()
    private val unknown = ArrayList<Long>()
    private val mixer = GroupAudioMixer(codecs) { unknown += it }

    // [count] frames of [value] from [ssrc], each arriving when its 20 ms are due after [at]
    private fun feed(ssrc: Long, value: Int, count: Int, at: Long, first: Int = 0, level: AudioLevel? = null) {
        repeat(count) { i ->
            val n = first + i
            val packet = RtpPacket(111, n, 960L * n, ssrc.toInt(), marker(value), extensions = listOfNotNull(level?.extension()))
            mixer.receive(packet, at + 20L * i)
        }
    }

    @Test
    fun streamsAreMixedWithTheirGains() {
        mixer.setSources(mapOf(1L to 1f, 2L to 0.5f, 3_000_000_000L to 2f))
        feed(1, 1000, 5, at = 0)
        feed(2, 2000, 5, at = 0)
        feed(3_000_000_000L, 100, 5, at = 0)
        assertEquals(1000 + 1000 + 200, mixer.mix(100)[0].toInt())
        assertEquals(2200, mixer.mix(120)[959].toInt())
        assertEquals(setOf(1L, 2L, 3_000_000_000L), mixer.active)
        assertTrue("all known", unknown.isEmpty())
    }

    @Test
    fun theSumSaturates() {
        feed(1, 30_000, 5, at = 0)
        feed(2, 30_000, 5, at = 0)
        assertEquals(Short.MAX_VALUE.toInt(), mixer.mix(100)[0].toInt())
        val low = GroupAudioMixer(codecs) {}
        repeat(5) { n ->
            low.receive(RtpPacket(111, n, 960L * n, 7, marker(-20_000)), 20L * n)
            low.receive(RtpPacket(111, n, 960L * n, 8, marker(-20_000)), 20L * n)
        }
        assertEquals(Short.MIN_VALUE.toInt(), low.mix(100)[0].toInt())
    }

    @Test
    fun anUnknownSourceIsReportedOnceAndPlaysAtFullGain() {
        mixer.setSources(mapOf(3L to 2f))
        feed(4, 1000, 5, at = 0)
        assertEquals(1000, mixer.mix(100)[0].toInt())
        feed(4, 1000, 5, at = 100, first = 5)
        feed(3, 100, 5, at = 100)
        assertEquals(1000 + 200, mixer.mix(200)[0].toInt())
        assertEquals(listOf(4L), unknown)
    }

    @Test
    fun aStreamSilentFor5sIsReleased() {
        feed(1, 1000, 5, at = 0)
        feed(2, 1000, 5, at = 0)
        assertEquals(2000, mixer.mix(100)[0].toInt())
        feed(2, 1000, 1, at = 3_000, first = 5)
        mixer.sweep(4_000)
        assertEquals(setOf(1L, 2L), mixer.active)
        // the last packet of 1 came at 80 ms
        mixer.sweep(80 + GroupAudioMixer.RELEASE_AFTER)
        assertEquals(setOf(2L), mixer.active)
        assertEquals(1, codecs.decodersReleased.get())
        mixer.release()
        assertEquals(codecs.decoders.get(), codecs.decodersReleased.get())
        assertEquals(0, mixer.mix(5_200)[0].toInt())
    }

    @Test
    fun levelsAreTheHighestOfTheWindow() {
        feed(1, 1000, 2, at = 0, level = AudioLevel(40, voice = false))
        feed(1, 1000, 1, at = 40, first = 2, level = AudioLevel(10, voice = true))
        feed(1, 1000, 1, at = 60, first = 3, level = AudioLevel(60, voice = false))
        feed(2, 1000, 1, at = 0)
        val levels = mixer.takeLevels()
        assertEquals("only ssrcs that sent a level", listOf(1L), levels.map { it.ssrc })
        assertEquals(1f - 10f / 127, levels[0].level, 0.001f)
        assertTrue(levels[0].voice)
        assertTrue("taken", mixer.takeLevels().isEmpty())
    }

    @Test
    fun theOwnLevelComesFromTheRms() {
        assertEquals(127, GroupAudioMixer.dbov(ShortArray(960)))
        assertEquals(0, GroupAudioMixer.dbov(ShortArray(960) { Short.MAX_VALUE }))
        assertEquals(12, GroupAudioMixer.dbov(ShortArray(960) { 8000 }))
        val detector = GroupAudioMixer.VoiceDetector()
        assertTrue(!detector.voice(80))
        assertTrue(detector.voice(20))
        // the voice holds for a moment after it stops
        assertTrue(detector.voice(80))
        repeat(10) { detector.voice(80) }
        assertTrue(!detector.voice(80))
    }
}
