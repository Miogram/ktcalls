package cn.ellerotta.ktcalls.group

import android.content.Context
import android.os.SystemClock
import android.view.Surface
import cn.ellerotta.ktcalls.android.AndroidAudioDevice
import cn.ellerotta.ktcalls.android.AndroidVideoCodecs
import cn.ellerotta.ktcalls.android.MediaCodecOpus
import cn.ellerotta.ktcalls.android.VideoInput
import cn.ellerotta.ktcalls.net.DatagramNetwork
import cn.ellerotta.ktcalls.net.ExecutorLoop
import cn.ellerotta.ktcalls.video.EncodedFrame
import cn.ellerotta.ktcalls.video.VideoCodec
import cn.ellerotta.ktcalls.video.VideoDecoder
import cn.ellerotta.ktcalls.video.VideoEncoder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * the media of one group voice chat on ktcalls' own media path, no native code: [joinPayload] goes into
 * `phone.joinGroupCall`, the params of `updateGroupCallConnection` into [connect]; ice, dtls-srtp, opus in rtp and the
 * mix of every participant are [GroupConnection]'s, the microphone and speaker the platform's as in a 1:1 call. the
 * microphone starts muted. the participants' videos the app asks for ([setVideoChannels]) are decoded by the platform's
 * codecs onto each endpoint's surface ([setVideoSurface]); our camera or screen draws into a [VideoInput]
 * ([setVideoInput]) that the platform's encoder takes from. a [presentation] is a shared screen's own connection
 * (`phone.joinGroupCallPresentation`): video only, the microphone never opened, a still screen's last frame repeated.
 * every callback of [listener] comes from the call's own thread
 */
class GroupCall(context: Context, listener: Listener, presentation: Boolean = false) {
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

        /** [endpoint]'s picture as decoded, and the clockwise [rotation] in degrees that shows it upright; on its first picture and every change */
        fun onVideoFormat(endpoint: String, width: Int, height: Int, rotation: Int) = Unit
    }

    private val worker = Executors.newSingleThreadScheduledExecutor { Thread(it, "ktcalls-group") }
    private val loop = ExecutorLoop(worker, SystemClock::elapsedRealtime)
    private val video = AndroidGroupVideo(presentation)
    private val connection = GroupConnection(listener, loop, DatagramNetwork(), if (presentation) null else AndroidAudioDevice(), MediaCodecOpus(), video)

    /** our audio ssrc, unsigned */
    val ssrc: Long = connection.ssrc

    /** the params of `phone.joinGroupCall` (or `phone.joinGroupCallPresentation`), byte for byte as tgcalls writes them */
    val joinPayload: String = connection.joinPayload

    /** our video's ssrc groups as the join payload names them, which telegram then lists for our participant */
    val videoSources: List<SsrcGroup> = connection.videoSources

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

    /** the participants' videos to receive and how large each shows; those left out stop */
    fun setVideoChannels(channels: List<GroupVideoChannel>) {
        val copy = channels.toList()
        loop.post { connection.setVideoChannels(copy) }
    }

    /** where [endpoint]'s video is drawn, null while nothing shows it (it is then not decoded) */
    fun setVideoSurface(endpoint: String, surface: Surface?) = video.setSurface(endpoint, surface)

    /**
     * our camera or screen: its frames come through [input], which stays the same while it is on (a switch of cameras
     * draws into the same one), null when it is off
     */
    fun setVideoInput(input: VideoInput?) {
        video.outgoing.input = input
        loop.post { connection.setVideoSending(input != null) }
    }

    fun stop() {
        runCatching { worker.submit(Runnable { connection.stop() }).get(STOP_TIMEOUT, TimeUnit.MILLISECONDS) }
        worker.shutdownNow()
        video.release()
    }

    // the platform's codecs: the encoder of what we send, and a set per endpoint, each with that endpoint's surface
    private class AndroidGroupVideo(screen: Boolean) : GroupVideoCodecs {
        val outgoing = AndroidVideoCodecs(repeatFrameUs = if (screen) SCREEN_REPEAT_US else 0)
        private val incoming = ConcurrentHashMap<String, AndroidVideoCodecs>()

        fun setSurface(endpoint: String, surface: Surface?) = incoming.getOrPut(endpoint) { AndroidVideoCodecs() }.setSurface(surface)

        override fun encoder(codec: VideoCodec, bitrate: Int, onFrame: (EncodedFrame) -> Unit): VideoEncoder? = outgoing.encoder(codec, bitrate, onFrame)

        override fun decoder(endpoint: String, codec: VideoCodec, listener: VideoDecoder.Listener): VideoDecoder? =
            incoming.getOrPut(endpoint) { AndroidVideoCodecs() }.decoder(codec, listener)

        fun release() {
            outgoing.release()
            incoming.values.forEach { it.release() }
            incoming.clear()
        }
    }

    private companion object {
        const val STOP_TIMEOUT = 5_000L

        // a still screen's last frame again every 100 ms, so a picture lost or a key frame asked for comes
        const val SCREEN_REPEAT_US = 100_000L
    }
}
