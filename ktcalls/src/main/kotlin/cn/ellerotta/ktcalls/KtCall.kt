package cn.ellerotta.ktcalls

import android.content.Context
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import org.webrtc.AudioSource
import org.webrtc.AudioTrack
import org.webrtc.DataChannel
import org.webrtc.IceCandidate
import org.webrtc.MediaConstraints
import org.webrtc.MediaStream
import org.webrtc.PeerConnection
import org.webrtc.PeerConnectionFactory
import org.webrtc.RTCStatsReport
import org.webrtc.SdpObserver
import org.webrtc.SessionDescription
import org.webrtc.audio.JavaAudioDeviceModule
import java.nio.ByteBuffer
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
 * one 1:1 voice call in telegram's library version [VERSION]: a webrtc peer connection whose sdp offers, answers and ice
 * candidates travel as json ([SignalingMessage]) over the encrypted, acked signaling ([SignalingConnection]) that the
 * app carries with `phone.sendSignalingData` and `updatePhoneCallSignalingData`; opus over dtls-srtp, one bundle, the
 * caller's data channel "data" for the media state. the caller offers first; an offer that collides with the callee's
 * own is dropped by the callee, as tgcalls' reference engine does. connected means ice connected; a break shorter than
 * 2 s is not reported, 20 s without a connection fail the call, and the caller restarts ice at most every 5 s after an
 * ice failure. every callback of [listener] comes from the call's own thread
 */
class KtCall(context: Context, private val config: KtCallConfig, private val listener: Listener) {
    enum class State { Connecting, Established, Reconnecting, Failed }

    interface Listener {
        /** a packet for `phone.sendSignalingData`, in order */
        fun onSignalingData(data: ByteArray)
        fun onStateChanged(state: State)

        /** 0 to 4, from the bandwidth webrtc estimates for sending */
        fun onSignalBarsChanged(bars: Int)
        fun onRemoteMuted(muted: Boolean)
    }

    private val context = context.applicationContext
    private val worker = Executors.newSingleThreadScheduledExecutor { Thread(it, "ktcalls") }
    private val signaling = SignalingConnection(config.key, config.outgoing, SystemClock::elapsedRealtime, ::requestService)
    private val records = JSONArray()
    private val startedAt = SystemClock.elapsedRealtime()

    private var adm: JavaAudioDeviceModule? = null
    private var factory: PeerConnectionFactory? = null
    private var peer: PeerConnection? = null
    private var dataChannel: DataChannel? = null
    private var audioSource: AudioSource? = null
    private var audioTrack: AudioTrack? = null

    private var begun = false
    private var makingOffer = false
    private var settingRemoteAnswer = false
    private var pendingRenegotiation = false
    private val pendingCandidates = ArrayList<IceCandidate>()
    private var connected = false
    private var failed = false
    private var stopped = false
    private var lastDisconnectedAt = startedAt
    private var disconnectGeneration = 0
    private var lastIceRestartAt = 0L
    private var dataChannelOpen = false
    private var muted = false
    private var reported: State? = null
    private var bars = -1
    private var sent = 0
    private var received = 0

    fun start() = post(::open)

    /** a packet of `updatePhoneCallSignalingData` */
    fun receiveSignaling(data: ByteArray) = post { incoming(data) }

    fun setMuted(muted: Boolean) = post {
        this.muted = muted
        audioTrack?.setEnabled(!muted)
        sendMediaState()
    }

    /** ends the call and frees its media; returns what happened as json for `phone.saveCallDebug`, without addresses */
    fun stop(): String {
        val log = runCatching { worker.submit(Callable { close() }).get(STOP_TIMEOUT, TimeUnit.MILLISECONDS) }.getOrDefault("{}")
        worker.shutdownNow()
        return log
    }

    private fun post(block: () -> Unit) {
        if (worker.isShutdown) return
        runCatching { worker.execute { if (!stopped) block() } }
    }

    private fun schedule(delayMs: Long, block: () -> Unit) {
        if (worker.isShutdown) return
        runCatching { worker.schedule({ if (!stopped) block() }, delayMs, TimeUnit.MILLISECONDS) }
    }

    private fun record(event: String) {
        records.put(JSONObject().put("t", SystemClock.elapsedRealtime() - startedAt).put("e", event))
    }

    private fun open() {
        initialize(context)
        if (JSONObject(config.customParameters ?: "{}").optBoolean("network_use_mtproto", false)) record("network_use_mtproto is not supported")
        val module = JavaAudioDeviceModule.builder(context)
            .setUseHardwareAcousticEchoCanceler(true)
            .setUseHardwareNoiseSuppressor(true)
            .createAudioDeviceModule()
        adm = module
        val created = PeerConnectionFactory.builder().setAudioDeviceModule(module).createPeerConnectionFactory()
        factory = created
        val rtc = PeerConnection.RTCConfiguration(iceServers(config.servers)).apply {
            iceTransportsType = if (config.p2pAllowed) PeerConnection.IceTransportsType.ALL else PeerConnection.IceTransportsType.RELAY
            tcpCandidatePolicy = PeerConnection.TcpCandidatePolicy.DISABLED
            bundlePolicy = PeerConnection.BundlePolicy.MAXBUNDLE
            rtcpMuxPolicy = PeerConnection.RtcpMuxPolicy.REQUIRE
            sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
            continualGatheringPolicy = PeerConnection.ContinualGatheringPolicy.GATHER_CONTINUALLY
            enableImplicitRollback = true
            audioJitterBufferFastAccelerate = true
        }
        val connection = created.createPeerConnection(rtc, observer) ?: return fail("no peer connection")
        peer = connection
        if (config.outgoing) connection.createDataChannel("data", DataChannel.Init())?.let(::attach)
        val source = created.createAudioSource(MediaConstraints())
        audioSource = source
        val track = created.createAudioTrack("0", source)
        audioTrack = track
        connection.addTrack(track, listOf("0"))
        begun = true
        report(State.Connecting)
        if (config.outgoing) sendLocalDescription()
        watch()
    }

    private fun fail(why: String) {
        record(why)
        failed = true
        report(State.Failed)
    }

    private fun report(state: State) {
        if (reported == state) return
        reported = state
        record(state.name.lowercase())
        listener.onStateChanged(state)
    }

    // the 20 s watchdog and the signal bars, once a second
    private fun watch() {
        schedule(WATCH_INTERVAL) {
            if (!connected && !failed && SystemClock.elapsedRealtime() - lastDisconnectedAt > CONNECT_TIMEOUT) fail("connection timeout")
            peer?.getStats { report -> post { signalBars(report) } }
            watch()
        }
    }

    private fun signalBars(report: RTCStatsReport) {
        val pair = report.statsMap.values.firstOrNull { it.type == "candidate-pair" && it.members["nominated"] == true && it.members["state"] == "succeeded" }
        val bitrate = (pair?.members?.get("availableOutgoingBitrate") as? Number)?.toDouble() ?: return
        val quality = (bitrate / 1024 / BITRATE_NORM_KBPS).coerceIn(0.0, 1.0)
        val now = (quality * 4).toInt()
        if (now != bars) {
            bars = now
            listener.onSignalBarsChanged(now)
        }
    }

    // signaling

    private fun requestService(delayMs: Long, cause: Int) {
        if (delayMs == 0L) post { service(cause) } else schedule(delayMs) { service(cause) }
    }

    private fun service(cause: Int) {
        signaling.service(cause)?.let(listener::onSignalingData)
    }

    private fun send(message: SignalingMessage) {
        val packet = signaling.prepare(message.encode()) ?: return record("signaling message not sent")
        sent += 1
        listener.onSignalingData(packet)
    }

    private fun incoming(data: ByteArray) {
        val messages = signaling.receive(data) ?: return
        messages.forEach { bytes ->
            received += 1
            handle(SignalingMessage.decode(bytes) ?: return@forEach record("signaling message not understood"))
        }
    }

    private fun handle(message: SignalingMessage) {
        when (message) {
            is SignalingMessage.Description -> remoteDescription(message)
            is SignalingMessage.Candidate -> {
                pendingCandidates += IceCandidate(message.mid, message.mline, message.sdp)
                commitCandidates()
            }
            is SignalingMessage.MediaState -> listener.onRemoteMuted(message.muted)
        }
    }

    // negotiation

    private fun sendLocalDescription() {
        val connection = peer ?: return
        makingOffer = true
        connection.setLocalDescription(object : SdpCallbacks() {
            override fun onSetSuccess() = post {
                makingOffer = false
                peer?.localDescription?.let { send(SignalingMessage.Description(it.type == SessionDescription.Type.OFFER, it.description)) }
                commitCandidates()
                flushRenegotiation()
            }

            override fun onSetFailure(error: String?) = post {
                makingOffer = false
                record("local description failed")
            }
        })
    }

    private fun remoteDescription(description: SignalingMessage.Description) {
        val connection = peer ?: return
        val ready = !makingOffer && (connection.signalingState() == PeerConnection.SignalingState.STABLE || settingRemoteAnswer)
        // the callee drops an offer that collides with its own; the caller takes it, rolling its own back
        if (description.offer && !ready && !config.outgoing) return record("colliding offer dropped")
        settingRemoteAnswer = !description.offer
        val type = if (description.offer) SessionDescription.Type.OFFER else SessionDescription.Type.ANSWER
        connection.setRemoteDescription(object : SdpCallbacks() {
            override fun onSetSuccess() = post {
                settingRemoteAnswer = false
                commitCandidates()
                if (description.offer) sendLocalDescription()
                flushRenegotiation()
            }

            override fun onSetFailure(error: String?) = post {
                settingRemoteAnswer = false
                record("remote description failed")
            }
        }, SessionDescription(type, description.sdp))
    }

    private fun commitCandidates() {
        val connection = peer ?: return
        if (pendingCandidates.isEmpty() || connection.localDescription == null || connection.remoteDescription == null) return
        pendingCandidates.forEach { connection.addIceCandidate(it) }
        pendingCandidates.clear()
    }

    // a new offer only from a quiet stable state, and on the callee only after the caller's first offer
    private fun requestRenegotiation() {
        if (!begun) return
        pendingRenegotiation = true
        flushRenegotiation()
    }

    private fun flushRenegotiation() {
        val connection = peer ?: return
        if (!pendingRenegotiation || makingOffer || settingRemoteAnswer) return
        if (connection.signalingState() != PeerConnection.SignalingState.STABLE) return
        if (!config.outgoing && connection.remoteDescription == null) return
        pendingRenegotiation = false
        sendLocalDescription()
    }

    private fun connectionChanged(state: PeerConnection.IceConnectionState) {
        if (state == PeerConnection.IceConnectionState.FAILED) restartIce()
        val now = state == PeerConnection.IceConnectionState.CONNECTED || state == PeerConnection.IceConnectionState.COMPLETED
        if (now == connected) return
        connected = now
        if (now) {
            report(State.Established)
            return
        }
        lastDisconnectedAt = SystemClock.elapsedRealtime()
        val generation = ++disconnectGeneration
        schedule(DISCONNECT_DEBOUNCE) {
            if (generation == disconnectGeneration && !connected && !failed) report(State.Reconnecting)
        }
    }

    // only the caller restarts: ice fails on both sides, and one restart offer pairs both directions again
    private fun restartIce() {
        if (failed || !config.outgoing) return
        val now = SystemClock.elapsedRealtime()
        if (lastIceRestartAt != 0L && now - lastIceRestartAt < ICE_RESTART_INTERVAL) return
        lastIceRestartAt = now
        record("ice restart")
        peer?.restartIce()
    }

    // the data channel

    private fun attach(channel: DataChannel) {
        dataChannel = channel
        channel.registerObserver(object : DataChannel.Observer {
            override fun onBufferedAmountChange(previous: Long) = Unit

            override fun onStateChange() = post(::dataChannelChanged)

            override fun onMessage(buffer: DataChannel.Buffer) {
                if (buffer.binary) return
                val bytes = ByteArray(buffer.data.remaining()).also { buffer.data.get(it) }
                post { SignalingMessage.decode(bytes)?.let(::handle) }
            }
        })
        dataChannelChanged()
    }

    private fun dataChannelChanged() {
        val open = dataChannel?.state() == DataChannel.State.OPEN
        if (open && !dataChannelOpen) {
            dataChannelOpen = true
            sendMediaState()
        } else if (!open) {
            dataChannelOpen = false
        }
    }

    private fun sendMediaState() {
        if (!dataChannelOpen) return
        dataChannel?.send(DataChannel.Buffer(ByteBuffer.wrap(SignalingMessage.MediaState(muted).encode()), false))
    }

    private fun close(): String {
        stopped = true
        dataChannel?.let {
            it.unregisterObserver()
            it.dispose()
        }
        dataChannel = null
        peer?.let {
            it.close()
            it.dispose()
        }
        peer = null
        audioTrack?.dispose()
        audioTrack = null
        audioSource?.dispose()
        audioSource = null
        factory?.dispose()
        factory = null
        adm?.release()
        adm = null
        record("stopped")
        return JSONObject()
            .put("version", VERSION)
            .put("outgoing", config.outgoing)
            .put("p2p_allowed", config.p2pAllowed)
            .put("signaling_sent", sent)
            .put("signaling_received", received)
            .put("events", records)
            .toString()
    }

    private val observer = object : PeerConnection.Observer {
        override fun onSignalingChange(state: PeerConnection.SignalingState) = Unit

        override fun onIceConnectionChange(state: PeerConnection.IceConnectionState) = post { connectionChanged(state) }

        override fun onIceConnectionReceivingChange(receiving: Boolean) = Unit

        override fun onIceGatheringChange(state: PeerConnection.IceGatheringState) = Unit

        override fun onIceCandidate(candidate: IceCandidate) = post { send(SignalingMessage.Candidate(candidate.sdp, candidate.sdpMid, candidate.sdpMLineIndex)) }

        override fun onIceCandidatesRemoved(candidates: Array<out IceCandidate>) = Unit

        override fun onAddStream(stream: MediaStream) = Unit

        override fun onRemoveStream(stream: MediaStream) = Unit

        override fun onDataChannel(channel: DataChannel) = post { if (dataChannel == null) attach(channel) }

        override fun onRenegotiationNeeded() = post {
            if (makingOffer) return@post
            val connection = peer ?: return@post
            if (begun && (config.outgoing || connection.remoteDescription != null)) requestRenegotiation()
        }
    }

    private abstract class SdpCallbacks : SdpObserver {
        override fun onCreateSuccess(description: SessionDescription?) = Unit
        override fun onCreateFailure(error: String?) = Unit
    }

    companion object {
        /** the one library version this engine implements: tgcalls' reference engine with acked signaling, no sctp and no gzip */
        const val VERSION = "10.0.0"

        /** the call layers advertised in `phoneCallProtocol`, as telegram's own apps do */
        const val MIN_LAYER = 65
        const val MAX_LAYER = 92

        private const val WATCH_INTERVAL = 1_000L
        private const val CONNECT_TIMEOUT = 20_000L
        private const val DISCONNECT_DEBOUNCE = 2_000L
        private const val ICE_RESTART_INTERVAL = 5_000L
        private const val STOP_TIMEOUT = 5_000L
        private const val BITRATE_NORM_KBPS = 16.0

        @Volatile private var initialized = false

        private fun initialize(context: Context) {
            synchronized(this) {
                if (initialized) return
                PeerConnectionFactory.initialize(PeerConnectionFactory.InitializationOptions.builder(context).createInitializationOptions())
                initialized = true
            }
        }

        /** the ice servers of [servers]: turn ones need a user name and password, ipv6 literals go in brackets */
        internal fun iceServers(servers: List<RtcServer>): List<PeerConnection.IceServer> = servers.mapNotNull { server ->
            if (server.turn && (server.username.isEmpty() || server.password.isEmpty())) return@mapNotNull null
            val host = if (':' in server.host) "[${server.host}]" else server.host
            val url = "${if (server.turn) "turn" else "stun"}:$host:${server.port}"
            PeerConnection.IceServer.builder(url).apply { if (server.turn) setUsername(server.username).setPassword(server.password) }.createIceServer()
        }
    }
}
