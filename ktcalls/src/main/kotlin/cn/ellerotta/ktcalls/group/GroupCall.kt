package cn.ellerotta.ktcalls.group

import android.content.Context
import android.os.SystemClock
import cn.ellerotta.ktcalls.android.AndroidAudioDevice
import cn.ellerotta.ktcalls.android.MediaCodecOpus
import cn.ellerotta.ktcalls.net.DatagramNetwork
import cn.ellerotta.ktcalls.net.ExecutorLoop
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * the media of one group voice chat on ktcalls' own media path, no native code: [joinPayload] goes into
 * `phone.joinGroupCall`, the params of `updateGroupCallConnection` into [connect]; ice, dtls-srtp, opus in rtp and the
 * mix of every participant are [GroupConnection]'s, the microphone and speaker the platform's as in a 1:1 call. the
 * microphone starts muted. every callback of [listener] comes from the call's own thread
 */
class GroupCall(context: Context, listener: Listener) {
    enum class State { Connecting, Connected, Reconnecting, Failed }

    /** the steps of the connection, each told once as it happens, for the app's timing of a join */
    enum class Step {
        /** ice found a working path to the sfu */
        IceConnected,

        /** dtls done, the srtp keys agreed */
        Secured,

        /** the platform's microphone and player started */
        AudioStarted,

        /** the first audio packet of a participant came in */
        FirstAudio,
    }

    /** a level of the last 100 ms: ssrc 0 is the own microphone; level 0..1, voice from the extension's v bit (own: our voice detection) */
    class Level(val ssrc: Long, val level: Float, val voice: Boolean)

    interface Listener {
        fun onStateChanged(state: State)

        /** every 100 ms once connected */
        fun onLevels(levels: List<Level>)

        /** audio from an ssrc not given in [setSources], once per ssrc */
        fun onUnknownSource(ssrc: Long)

        /** a [Step] of the connection, once each */
        fun onStep(step: Step) = Unit
    }

    private val worker = Executors.newSingleThreadScheduledExecutor { Thread(it, "ktcalls-group") }
    private val loop = ExecutorLoop(worker, SystemClock::elapsedRealtime)
    private val connection = GroupConnection(listener, loop, DatagramNetwork(), AndroidAudioDevice(), MediaCodecOpus())

    /** our audio ssrc, unsigned */
    val ssrc: Long = connection.ssrc

    /** the params of `phone.joinGroupCall`, byte for byte as tgcalls writes them */
    val joinPayload: String = connection.joinPayload

    /** the params of `updateGroupCallConnection`: starts ice and dtls; false when they are not understood or are a stream */
    fun connect(params: String): Boolean {
        val answer = GroupJoinPayload.parse(params) as? GroupAnswer.Rtc ?: return false
        loop.post { connection.connect(answer) }
        return true
    }

    fun setMuted(muted: Boolean) = loop.post { connection.setMuted(muted) }

    /** the participants' ssrcs with their gain (1 is 100 %, up to 2); unknown ssrcs still play at 1 */
    fun setSources(sources: Map<Long, Float>) {
        val copy = sources.toMap()
        loop.post { connection.setSources(copy) }
    }

    fun stop() {
        runCatching { worker.submit(Runnable { connection.stop() }).get(STOP_TIMEOUT, TimeUnit.MILLISECONDS) }
        worker.shutdownNow()
    }

    private companion object {
        const val STOP_TIMEOUT = 5_000L
    }
}
