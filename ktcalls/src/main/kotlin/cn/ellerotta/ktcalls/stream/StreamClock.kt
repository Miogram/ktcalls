package cn.ellerotta.ktcalls.stream

/**
 * where a live stream's sound is, in the stream's own time: each part's timestamp marked at the track frame its first
 * sound went in at, read against the frames the track has played. the video of the same time shows by it, as
 * tgcalls' `StreamingMediaContext` shows its frames by the audio it played
 */
internal class StreamClock {
    private class Mark(val frame: Long, val streamMs: Long)

    private val marks = ArrayDeque<Mark>()

    /** part [streamMs]'s first sound went in at the track's [frame] */
    @Synchronized
    fun mark(frame: Long, streamMs: Long) {
        // a part played again from its start (the ogg fallback) keeps its first mark
        if (marks.lastOrNull()?.streamMs == streamMs) return
        marks.addLast(Mark(frame, streamMs))
    }

    /** a new track counts its frames from 0 again */
    @Synchronized
    fun reset() = marks.clear()

    /**
     * the stream time heard at the track's [head] frame of [rate] frames a second: the last part begun by then and how
     * far into it; null before the first part's sound was heard
     */
    @Synchronized
    fun at(head: Long, rate: Int): Long? {
        if (rate <= 0) return null
        // the marks before the one in use are behind for good
        while (marks.size > 1 && marks[1].frame <= head) marks.removeFirst()
        val mark = marks.firstOrNull()?.takeIf { it.frame <= head } ?: return null
        return mark.streamMs + (head - mark.frame) * 1000 / rate
    }
}

/** what to do with a decoded frame of stream time [frameMs] when the clock says [clockMs]: show it, drop it or wait */
internal sealed interface FrameStep {
    data object Show : FrameStep

    data object Drop : FrameStep

    data class Wait(val ms: Long) : FrameStep

    companion object {
        /** a frame further behind the sound than this is dropped: the next one is nearer */
        const val LATE_MS = 120L

        /** a frame this close ahead shows now: the display's next refresh is about as far */
        const val EARLY_MS = 8L

        /** a wait is cut to this, so a new surface or a stop is seen soon */
        const val MAX_WAIT_MS = 20L

        fun of(frameMs: Long, clockMs: Long): FrameStep {
            val late = clockMs - frameMs
            return when {
                late > LATE_MS -> Drop
                late >= -EARLY_MS -> Show
                else -> Wait(minOf(-late, MAX_WAIT_MS))
            }
        }
    }
}
