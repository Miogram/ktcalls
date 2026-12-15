package cn.ellerotta.ktcalls.stream

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class StreamClockTest {
    @Test
    fun theClockIsThePartBegunLastAndHowFarTheTrackPlayedIntoIt() {
        val clock = StreamClock()
        assertNull(clock.at(0, RATE))
        clock.mark(frame = 0, streamMs = 10_000)
        // a part of 960 ms, then the next one's sound right after it
        clock.mark(frame = 46_080, streamMs = 11_000)
        assertEquals(10_000L, clock.at(0, RATE))
        assertEquals(10_500L, clock.at(24_000, RATE))
        assertEquals(11_000L, clock.at(46_080, RATE))
        assertEquals(11_250L, clock.at(46_080 + 12_000, RATE))
    }

    @Test
    fun nothingIsHeardBeforeTheFirstPartsSoundAndANewTrackStartsOver() {
        val clock = StreamClock()
        clock.mark(frame = 4_800, streamMs = 3_000)
        assertNull(clock.at(4_799, RATE))
        assertEquals(3_000L, clock.at(4_800, RATE))
        clock.reset()
        assertNull(clock.at(4_800, RATE))
        clock.mark(frame = 0, streamMs = 4_000)
        assertEquals(4_100L, clock.at(4_800, RATE))
    }

    @Test
    fun aPartMarkedAgainKeepsItsFirstMark() {
        val clock = StreamClock()
        clock.mark(frame = 0, streamMs = 2_000)
        clock.mark(frame = 9_600, streamMs = 2_000)
        assertEquals(2_400L, clock.at(19_200, RATE))
    }

    @Test
    fun aFrameShowsOnTimeWaitsWhenAheadAndIsDroppedFarBehind() {
        assertEquals(FrameStep.Show, FrameStep.of(frameMs = 1_000, clockMs = 1_000))
        assertEquals(FrameStep.Show, FrameStep.of(frameMs = 1_005, clockMs = 1_000))
        assertEquals(FrameStep.Show, FrameStep.of(frameMs = 1_000, clockMs = 1_100))
        assertEquals(FrameStep.Drop, FrameStep.of(frameMs = 1_000, clockMs = 1_121))
        assertEquals(FrameStep.Wait(15), FrameStep.of(frameMs = 1_015, clockMs = 1_000))
        // a long wait is cut, so a new surface or a stop is seen soon
        assertEquals(FrameStep.Wait(FrameStep.MAX_WAIT_MS), FrameStep.of(frameMs = 2_000, clockMs = 1_000))
    }

    private companion object {
        const val RATE = 48_000
    }
}
