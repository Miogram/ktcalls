package cn.ellerotta.ktcalls

import android.content.Context
import android.os.SystemClock
import android.view.Surface
import cn.ellerotta.ktcalls.android.AndroidAudioDevice
import cn.ellerotta.ktcalls.android.AndroidVideoCodecs
import cn.ellerotta.ktcalls.android.MediaCodecOpus
import cn.ellerotta.ktcalls.android.VideoInput
import cn.ellerotta.ktcalls.net.DatagramNetwork
import cn.ellerotta.ktcalls.net.ExecutorLoop
import cn.ellerotta.ktcalls.video.VideoState
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** a stun or turn server of the call (`phoneConnectionWebrtc`), an ip literal */
data class RtcServer(val host: String, val port: Int, val turn: Boolean, val username: String = "", val password: String = "")

/**
 * what a call needs once telegram agreed its keys: the 256-byte [key], whether this side called ([outgoing]), the
 * [servers] for ice, whether direct connections are allowed ([p2pAllowed], else relayed only) and telegram's
 * `custom_parameters` json
 */
class KtCallConfig(
    val key: ByteArray,
    val outgoing: Boolean,
    val servers: List<RtcServer>,
    val p2pAllowed: Boolean,
    val customParameters: String?,
)

/**
 * one 1:1 call in telegram's library version [VERSION] on ktcalls' own media path, no native code: the sdp offers,
 * answers and ice candidates of a webrtc peer travel as json ([SignalingMessage]) over the encrypted, acked signaling
 * ([SignalingConnection]) that the app carries with `phone.sendSignalingData` and `updatePhoneCallSignalingData`; ice,
 * dtls-srtp, the data channel and opus in rtp are [CallConnection]'s, the microphone and speaker
 * `AudioRecord`/`AudioTrack` with the platform's echo canceller, opus the platform's `MediaCodec`. video, either way and
 * at any time: the app's camera draws into a [VideoInput] ([setVideoInput]), the platform's h.264 or vp8 encoder takes
 * it from there, and the peer's video is decoded onto the surface the app gives ([setRemoteVideoSurface]). every
 * callback of [listener] comes from the call's own thread
 */
class KtCall(context: Context, config: KtCallConfig, listener: Listener) {
    enum class State { Connecting, Established, Reconnecting, Failed }

    interface Listener {
        /** a packet for `phone.sendSignalingData`, in order */
        fun onSignalingData(data: ByteArray)
        fun onStateChanged(state: State)

        /** 0 to 4, from the packet loss both ways */
        fun onSignalBarsChanged(bars: Int)
        fun onRemoteMuted(muted: Boolean)

        /** the peer's camera: off, on, or paused while their app is in the background */
        fun onRemoteVideo(state: VideoState) = Unit

        /** the peer's picture as decoded, and the clockwise [rotation] in degrees that shows it upright */
        fun onRemoteVideoFormat(width: Int, height: Int, rotation: Int) = Unit
    }

    private val worker = Executors.newSingleThreadScheduledExecutor { Thread(it, "ktcalls") }
    private val loop = ExecutorLoop(worker, SystemClock::elapsedRealtime)
    private val video = AndroidVideoCodecs()
    private val connection = CallConnection(config, listener, loop, DatagramNetwork(), AndroidAudioDevice(), MediaCodecOpus(), video)

    fun start() = loop.post(connection::start)

    /** a packet of `updatePhoneCallSignalingData` */
    fun receiveSignaling(data: ByteArray) = loop.post { connection.receiveSignaling(data) }

    fun setMuted(muted: Boolean) = loop.post { connection.setMuted(muted) }

    /**
     * our camera: its frames come through [input], which stays the same while the camera is on (a switch of cameras
     * draws into the same one), null when it is off. turning it on or off negotiates the call's video again
     */
    fun setVideoInput(input: VideoInput?) {
        video.input = input
        loop.post { connection.setVideo(input != null) }
    }

    /** the camera paused (the app in the background) or back: the peer sees the video paused */
    fun setVideoPaused(paused: Boolean) = loop.post { connection.setVideoPaused(paused) }

    /** where the peer's video is drawn, null while nothing shows it (it is then not decoded) */
    fun setRemoteVideoSurface(surface: Surface?) = video.setSurface(surface)

    /** ends the call and frees its media; returns what happened as json for `phone.saveCallDebug`, without addresses */
    fun stop(): String {
        val log = runCatching { worker.submit(Callable { connection.stop() }).get(STOP_TIMEOUT, TimeUnit.MILLISECONDS) }.getOrDefault("{}")
        worker.shutdownNow()
        video.release()
        return log
    }

    companion object {
        /** the one library version this engine implements: tgcalls' reference engine with acked signaling, no sctp and no gzip */
        const val VERSION = "10.0.0"

        /** the call layers advertised in `phoneCallProtocol`, as telegram's own apps do */
        const val MIN_LAYER = 65
        const val MAX_LAYER = 92

        private const val STOP_TIMEOUT = 5_000L
    }
}
