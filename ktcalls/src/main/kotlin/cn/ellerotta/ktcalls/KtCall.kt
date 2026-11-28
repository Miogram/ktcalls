package cn.ellerotta.ktcalls

import android.content.Context
import android.os.SystemClock
import cn.ellerotta.ktcalls.android.AndroidAudioDevice
import cn.ellerotta.ktcalls.android.MediaCodecOpus
import cn.ellerotta.ktcalls.net.DatagramNetwork
import cn.ellerotta.ktcalls.net.ExecutorLoop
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
 * one 1:1 voice call in telegram's library version [VERSION] on ktcalls' own media path, no native code: the sdp
 * offers, answers and ice candidates of a webrtc peer travel as json ([SignalingMessage]) over the encrypted, acked
 * signaling ([SignalingConnection]) that the app carries with `phone.sendSignalingData` and
 * `updatePhoneCallSignalingData`; ice, dtls-srtp, the data channel and opus in rtp are [CallConnection]'s, the
 * microphone and speaker `AudioRecord`/`AudioTrack` with the platform's echo canceller, opus the platform's
 * `MediaCodec`. every callback of [listener] comes from the call's own thread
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
    }

    private val worker = Executors.newSingleThreadScheduledExecutor { Thread(it, "ktcalls") }
    private val loop = ExecutorLoop(worker, SystemClock::elapsedRealtime)
    private val connection = CallConnection(config, listener, loop, DatagramNetwork(), AndroidAudioDevice(), MediaCodecOpus())

    fun start() = loop.post(connection::start)

    /** a packet of `updatePhoneCallSignalingData` */
    fun receiveSignaling(data: ByteArray) = loop.post { connection.receiveSignaling(data) }

    fun setMuted(muted: Boolean) = loop.post { connection.setMuted(muted) }

    /** ends the call and frees its media; returns what happened as json for `phone.saveCallDebug`, without addresses */
    fun stop(): String {
        val log = runCatching { worker.submit(Callable { connection.stop() }).get(STOP_TIMEOUT, TimeUnit.MILLISECONDS) }.getOrDefault("{}")
        worker.shutdownNow()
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
