package cn.ellerotta.ktcalls

import cn.ellerotta.ktcalls.audio.AudioDevice
import cn.ellerotta.ktcalls.audio.AudioFormat
import cn.ellerotta.ktcalls.audio.Concealer
import cn.ellerotta.ktcalls.audio.OpusCodecs
import cn.ellerotta.ktcalls.audio.OpusDecoder
import cn.ellerotta.ktcalls.audio.OpusEncoder
import cn.ellerotta.ktcalls.audio.OpusPacket
import cn.ellerotta.ktcalls.dtls.DtlsCertificate
import cn.ellerotta.ktcalls.dtls.DtlsTransport
import cn.ellerotta.ktcalls.ice.IceAgent
import cn.ellerotta.ktcalls.ice.IceCandidate
import cn.ellerotta.ktcalls.ice.IceServer
import cn.ellerotta.ktcalls.net.Cancellable
import cn.ellerotta.ktcalls.net.EventLoop
import cn.ellerotta.ktcalls.net.UdpNetwork
import cn.ellerotta.ktcalls.rtp.JitterBuffer
import cn.ellerotta.ktcalls.rtp.ReceiveStatistics
import cn.ellerotta.ktcalls.rtp.RtcpPacket
import cn.ellerotta.ktcalls.rtp.RtpPacket
import cn.ellerotta.ktcalls.rtp.SenderInfo
import cn.ellerotta.ktcalls.sctp.SctpDataChannel
import cn.ellerotta.ktcalls.sdp.Line
import cn.ellerotta.ktcalls.sdp.LocalParameters
import cn.ellerotta.ktcalls.sdp.RemoteDescription
import cn.ellerotta.ktcalls.sdp.SdpWriter
import cn.ellerotta.ktcalls.sdp.SessionDescription
import cn.ellerotta.ktcalls.srtp.SrtpContext
import cn.ellerotta.ktcalls.video.EncodedFrame
import cn.ellerotta.ktcalls.video.ReceivedFrame
import cn.ellerotta.ktcalls.video.VideoCodec
import cn.ellerotta.ktcalls.video.VideoCodecs
import cn.ellerotta.ktcalls.video.VideoDecoder
import cn.ellerotta.ktcalls.video.VideoEncoder
import cn.ellerotta.ktcalls.video.VideoReceiver
import cn.ellerotta.ktcalls.video.VideoSender
import cn.ellerotta.ktcalls.video.VideoState
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.security.SecureRandom

/**
 * one call of library version 10.0.0 on the all-kotlin media path, everything but the audio threads on [loop]: the
 * acked encrypted signaling ([SignalingConnection]) carries our sdp offer or answer ([SdpWriter]) and trickled
 * candidates; [IceAgent] finds a path with telegram's stun and turn servers; [DtlsTransport] agrees the srtp keys and
 * carries the data channel ([SctpDataChannel], the media state); opus ([OpusCodecs]) in rtp over srtp, a jitter buffer
 * before the speaker ([AudioDevice]), rtcp reports every 5 s. the caller offers at once and restarts ice at most every
 * 5 s after it failed; the callee answers. connected means dtls done on a working ice path; a break shorter than 2 s
 * is not reported, 20 s without a connection fail the call.
 *
 * video ([VideoCodecs]): the m-lines both sides agreed ([Line]) are offered again in their order whenever the camera
 * turns on or off, by either side once the caller's first offer was answered, as tgcalls' reference engine renegotiates:
 * our camera goes on a video section the peer takes video on (its own, or a new one), off by sending on none. an offer
 * that crosses ours is taken by the caller (ours dropped and made again) and ignored by the callee. the camera's frames
 * go out through [VideoSender], the peer's come together in [VideoReceiver] with nacks and key frame requests, rtcp
 * reports about video every second, and the bitrate follows the loss the peer reports
 */
internal class CallConnection(
    private val config: KtCallConfig,
    private val listener: KtCall.Listener,
    private val loop: EventLoop,
    private val network: UdpNetwork,
    private val audio: AudioDevice,
    private val codecs: OpusCodecs,
    private val videoCodecs: VideoCodecs = VideoCodecs.None,
    private val wallClock: () -> Long = System::currentTimeMillis,
) {
    private val random = SecureRandom()
    private val signaling = SignalingConnection(config.key, config.outgoing, loop::now, ::requestService)
    private val records = JSONArray()
    private val startedAt = loop.now()
    private val ssrc = random.nextInt().toLong() and 0xffffffffL
    private val videoSsrc = (random.nextInt().toLong() and 0xffffffffL).let { if (it == ssrc) it xor 1 else it }
    private val cname = token(16)
    private val sessionId = random.nextLong() and Long.MAX_VALUE
    private var version = 1

    private lateinit var certificate: DtlsCertificate
    private lateinit var ice: IceAgent
    private var dtls: DtlsTransport? = null
    private var dtlsClient: Boolean? = null
    private var dtlsStarted = false
    private var remoteFingerprint: String? = null
    private var remote: RemoteDescription? = null
    private var awaitingAnswer = false
    private var localSent = false
    private var candidateMid = "0"
    private var candidateIndex = 0
    private val pendingLocal = ArrayList<IceCandidate>()
    private val pendingRemote = ArrayList<IceCandidate>()

    // the m-lines both sides agreed, and those of our offer while it waits for its answer
    private var lines: List<Line>? = null
    private var offered: List<Line>? = null

    private var srtpSend: SrtpContext? = null
    private var srtpReceive: SrtpContext? = null
    private var sctp: SctpDataChannel? = null
    private var dataWanted = false
    private val statistics = ReceiveStatistics(AudioFormat.SAMPLE_RATE)
    private val jitter = JitterBuffer(AudioFormat.SAMPLE_RATE, durationOf = OpusPacket::samples)
    private var encoder: OpusEncoder? = null
    private var decoder: OpusDecoder? = null
    private val concealer = Concealer()
    @Volatile private var muted = false
    private var audioStarted = false
    private var payloadType = SdpWriter.OPUS_PAYLOAD_TYPE
    private var payloadTypes = setOf(SdpWriter.OPUS_PAYLOAD_TYPE)
    private var sequence = random.nextInt(0x10000)
    private var timestamp = random.nextInt().toLong() and 0xffffffffL
    private var packetsSent = 0L
    private var octetsSent = 0L
    private var lastRtcp = 0L

    private var iceConnected = false
    private var secured = false
    private var failed = false
    private var stopped = false
    private var reported: KtCall.State? = null
    private var lastDisconnectedAt = startedAt
    private var disconnectGeneration = 0
    private var lastIceRestartAt = 0L
    private var bars = -1
    private var lastBarsMax = -1L
    private var lastBarsCount = 0L
    private var lastAudioAt = 0L
    private var outboundLoss = 0
    private var sent = 0
    private var received = 0
    private var watchdog: Cancellable? = null

    private var videoWanted = false
    private var videoPaused = false
    private var videoRefused = false
    private var remoteVideo = VideoState.Inactive
    private var videoSender: VideoSender? = null
    private var videoEncoder: VideoEncoder? = null
    private var encoderCodec: VideoCodec? = null
    private var bitrate = VideoSender.START_BITRATE
    private var lastKeyFrameAsked = Long.MIN_VALUE / 4
    private var videoDecoder: VideoDecoder? = null
    private var decoderCodec: VideoCodec? = null
    private var remoteSize: Pair<Int, Int>? = null
    private var remoteRotation = 0
    private var reportedFormat: Triple<Int, Int, Int>? = null
    private var videoTimer: Cancellable? = null
    private var framesDecoded = 0L
    private val videoStatistics = ReceiveStatistics(VideoCodec.CLOCK_RATE)
    private val videoReceiver = VideoReceiver(
        codecOf = ::videoCodecOf,
        orientationIds = { (lines.orEmpty() + offered.orEmpty()).mapNotNull { (it as? Line.Video)?.orientationId }.toSet() },
        onFrame = ::onVideoFrame,
        sendNack = { media, sequences -> sendFeedback(RtcpPacket.nack(ssrc.toInt(), media, sequences)) },
        requestKeyFrame = { media -> sendFeedback(RtcpPacket.pli(ssrc.toInt(), media)) },
    )

    fun start() {
        if (JSONObject(config.customParameters ?: "{}").optBoolean("network_use_mtproto", false)) record("network_use_mtproto is not supported")
        certificate = DtlsCertificate.generate(random)
        ice = IceAgent(loop, network, iceServers(config.servers), relayOnly = !config.p2pAllowed, controlling = config.outgoing, listener = iceListener, random = random)
        report(KtCall.State.Connecting)
        ice.start()
        if (config.outgoing) sendOffer()
        watch()
    }

    /** a packet of `updatePhoneCallSignalingData` */
    fun receiveSignaling(data: ByteArray) {
        if (stopped) return
        val messages = signaling.receive(data) ?: return
        messages.forEach { bytes ->
            received += 1
            handle(SignalingMessage.decode(bytes) ?: return@forEach record("signaling message not understood"))
        }
    }

    fun setMuted(muted: Boolean) {
        this.muted = muted
        sendMediaState()
    }

    /** turns our camera on or off: the video section it goes on is negotiated again, by an offer when the call allows one */
    fun setVideo(on: Boolean) {
        if (videoWanted == on) return
        videoWanted = on
        videoRefused = false
        record(if (on) "camera on" else "camera off")
        sendMediaState()
        if (stopped || !::ice.isInitialized) return
        videoChanged()
        renegotiate()
    }

    /** the camera paused (the app in the background) or back: the peer is told, nothing is negotiated */
    fun setVideoPaused(paused: Boolean) {
        if (videoPaused == paused) return
        videoPaused = paused
        sendMediaState()
        if (!paused) videoEncoder?.requestKeyFrame()
    }

    /** ends the call and frees its media; what happened as json for `phone.saveCallDebug`, without addresses */
    fun stop(): String {
        if (!stopped) {
            stopped = true
            watchdog?.cancel()
            if (audioStarted) audio.stop()
            encoder?.release()
            decoder?.release()
            stopVideoEncoder()
            videoDecoder?.release()
            videoDecoder = null
            videoTimer?.cancel()
            sctp?.close()
            dtls?.close()
            srtpSend?.close()
            srtpReceive?.close()
            if (::ice.isInitialized) ice.close()
            record("stopped")
        }
        return JSONObject()
            .put("version", KtCall.VERSION)
            .put("engine", "ktcalls")
            .put("outgoing", config.outgoing)
            .put("p2p_allowed", config.p2pAllowed)
            .put("signaling_sent", sent)
            .put("signaling_received", received)
            .put("rtp_sent", packetsSent)
            .put("rtp_late", jitter.late)
            .put("rtp_lost", jitter.lost)
            .put("video_packets_sent", videoSender?.packetsSent ?: 0)
            .put("video_packets_resent", videoSender?.resent ?: 0)
            .put("video_frames_received", videoReceiver.framesOut)
            .put("video_frames_decoded", framesDecoded)
            .put("video_nacks_sent", videoReceiver.nacksSent)
            .put("video_key_frames_asked", videoReceiver.keyFramesAsked)
            .put("events", records)
            .toString()
    }

    private fun record(event: String) {
        records.put(JSONObject().put("t", loop.now() - startedAt).put("e", event))
    }

    private fun fail(why: String) {
        if (failed) return
        record(why)
        failed = true
        report(KtCall.State.Failed)
    }

    private fun report(state: KtCall.State) {
        if (reported == state || stopped) return
        reported = state
        record(state.name.lowercase())
        listener.onStateChanged(state)
    }

    // the 20 s watchdog, signal bars and rtcp, once a second
    private fun watch() {
        watchdog = loop.schedule(WATCH_INTERVAL) {
            if (stopped) return@schedule
            val now = loop.now()
            if (!(iceConnected && secured) && !failed && now - lastDisconnectedAt > CONNECT_TIMEOUT) fail("connection timeout")
            if (secured && now - lastRtcp >= RTCP_INTERVAL) sendRtcp()
            if (secured) sendVideoRtcp()
            signalBars(now)
            watch()
        }
    }

    // 4 bars at under 2 % loss either way, then 5, 10 and 20 %; none without audio for 2 s
    private fun signalBars(now: Long) {
        if (!secured) return
        val (max, count) = statistics.progress()
        val expected = max - lastBarsMax
        val got = count - lastBarsCount
        lastBarsMax = max
        lastBarsCount = count
        val inbound = if (expected > 0) ((expected - got).coerceAtLeast(0) * 100 / expected).toInt() else 0
        val loss = maxOf(inbound, outboundLoss)
        val value = when {
            now - lastAudioAt > SILENT_AFTER || !iceConnected -> 0
            loss < 2 -> 4
            loss < 5 -> 3
            loss < 10 -> 2
            loss < 20 -> 1
            else -> 0
        }
        if (value != bars) {
            bars = value
            listener.onSignalBarsChanged(value)
        }
    }

    // signaling

    private fun requestService(delayMs: Long, cause: Int) {
        if (delayMs == 0L) loop.post { service(cause) } else loop.schedule(delayMs) { service(cause) }
    }

    private fun service(cause: Int) {
        if (stopped) return
        signaling.service(cause)?.let(listener::onSignalingData)
    }

    private fun send(message: SignalingMessage) {
        val packet = signaling.prepare(message.encode()) ?: return record("signaling message not sent")
        sent += 1
        listener.onSignalingData(packet)
    }

    private fun handle(message: SignalingMessage) {
        when (message) {
            is SignalingMessage.Description -> if (message.offer) onOffer(message.sdp) else onAnswer(message.sdp)
            is SignalingMessage.Candidate -> {
                val candidate = IceCandidate.parse(message.sdp) ?: return
                if (remote == null) pendingRemote += candidate else ice.addRemoteCandidate(candidate)
            }
            is SignalingMessage.MediaState -> onMediaState(message)
        }
    }

    private fun onMediaState(state: SignalingMessage.MediaState) {
        listener.onRemoteMuted(state.muted)
        if (state.video == remoteVideo) return
        remoteVideo = state.video
        listener.onRemoteVideo(state.video)
    }

    private fun localParameters() = LocalParameters(ice.localUfrag, ice.localPassword, certificate.fingerprint, ssrc, cname, sessionId, version++, videoSsrc)

    private fun sendOffer() {
        val next = withVideoIntent(lines ?: SdpWriter.initialLines(video = false))
        offered = next
        awaitingAnswer = true
        candidateIndex = next.indexOfFirst { it !is Line.Rejected }.coerceAtLeast(0)
        candidateMid = next[candidateIndex].mid
        send(SignalingMessage.Description(true, SdpWriter.offer(localParameters(), next)))
        localDescriptionSent()
    }

    // [base] with our camera on one video section when it is on, on none when it is off: a section we already send on,
    // else the first one there is, else a new one
    private fun withVideoIntent(base: List<Line>): List<Line> {
        if (!videoWanted) return base.map { if (it is Line.Video && it.send) it.copy(send = false) else it }
        if (base.any { it is Line.Video && it.send }) return base
        val reuse = base.indexOfFirst { it is Line.Video }
        if (reuse >= 0) return base.mapIndexed { index, line -> if (index == reuse) (line as Line.Video).copy(send = true) else line }
        var mid = base.size
        while (base.any { it.mid == mid.toString() }) mid += 1
        val orientation = base.firstNotNullOfOrNull { (it as? Line.Video)?.orientationId } ?: SdpWriter.ORIENTATION_ID
        return base + Line.Video(mid.toString(), SdpWriter.VIDEO_FORMATS, orientation, send = true)
    }

    // an offer when what we want differs from what was agreed, once the call allows one: not while ours waits for its
    // answer, and the callee not before the caller's first offer came
    private fun renegotiate() {
        if (stopped || failed || awaitingAnswer || videoRefused) return
        if (!config.outgoing && remote == null) return
        val agreed = lines ?: return
        if (withVideoIntent(agreed) == agreed) return
        record("renegotiation")
        sendOffer()
    }

    private fun onOffer(sdp: String) {
        val parsed = SessionDescription.parse(sdp) ?: return record("offer not understood")
        val description = RemoteDescription.of(parsed) ?: return record("offer without opus audio")
        if (awaitingAnswer) {
            // an offer that crosses ours: the caller drops its own and makes it again later, the callee keeps its own,
            // as tgcalls' reference engine does
            if (!config.outgoing) return record("colliding offer ignored")
            record("colliding offer taken")
            offered = null
        }
        awaitingAnswer = false
        val previous = remote
        if (previous != null && previous.ufrag != description.ufrag) {
            record("ice restart by the peer")
            // the new candidates wait for our answer with the new credentials
            localSent = false
            pendingLocal.clear()
            ice.restart()
        }
        acceptRemote(description)
        val setup = SdpWriter.answerSetup(description.setup, dtlsClient)
        if (dtlsClient == null) dtlsClient = setup == "active"
        val sendMid = SdpWriter.videoSendMid(description, lines?.firstOrNull { it is Line.Video && it.send }?.mid, videoWanted)
        val answer = SdpWriter.answer(parsed, description, localParameters(), setup, sendMid)
        lines = SdpWriter.answeredLines(parsed, description, sendMid)
        SessionDescription.parse(answer)?.let { mine ->
            val group = mine.sessionAttribute("group")?.split(' ')?.drop(1)?.firstOrNull()
            candidateMid = group ?: description.audioMid
            candidateIndex = mine.media.indexOfFirst { it.mid == candidateMid }.coerceAtLeast(0)
        }
        send(SignalingMessage.Description(false, answer))
        localDescriptionSent()
        startSecurity()
        videoChanged()
        loop.post(::renegotiate)
    }

    private fun onAnswer(sdp: String) {
        if (!awaitingAnswer) return record("answer not awaited")
        val parsed = SessionDescription.parse(sdp) ?: return record("answer not understood")
        val description = RemoteDescription.of(parsed) ?: return record("answer without opus audio")
        awaitingAnswer = false
        offered?.let { mine ->
            val agreed = SdpWriter.agreedLines(mine, parsed)
            lines = agreed
            // a peer that will not take our video is not asked again until the camera turns off and on
            if (mine.any { it is Line.Video && it.send } && agreed.none { it is Line.Video && it.send }) {
                videoRefused = true
                record("video refused")
            }
        }
        offered = null
        acceptRemote(description)
        if (dtlsClient == null) dtlsClient = description.setup == "passive"
        startSecurity()
        videoChanged()
        loop.post(::renegotiate)
    }

    private fun acceptRemote(description: RemoteDescription) {
        remote = description
        payloadType = description.opusPayloadType
        payloadTypes = description.opusPayloadTypes
        if (remoteFingerprint == null) remoteFingerprint = description.fingerprint
        dataWanted = description.dataMid != null
        ice.setRemoteCredentials(description.ufrag, description.password)
        (description.candidates + pendingRemote).forEach { ice.addRemoteCandidate(it) }
        pendingRemote.clear()
    }

    private fun localDescriptionSent() {
        localSent = true
        pendingLocal.forEach(::sendCandidate)
        pendingLocal.clear()
    }

    private fun sendCandidate(candidate: IceCandidate) {
        send(SignalingMessage.Candidate(candidate.toSdp(ice.localUfrag), candidateMid, candidateIndex))
    }

    // only the caller restarts: ice fails on both sides, and one restart offer pairs both directions again
    private fun restartIce() {
        if (failed || !config.outgoing) return
        val now = loop.now()
        if (lastIceRestartAt != 0L && now - lastIceRestartAt < ICE_RESTART_INTERVAL) return
        lastIceRestartAt = now
        record("ice restart")
        localSent = false
        pendingLocal.clear()
        ice.restart()
        sendOffer()
    }

    private val iceListener = object : IceAgent.Listener {
        override fun onLocalCandidate(candidate: IceCandidate) {
            if (localSent) sendCandidate(candidate) else pendingLocal += candidate
        }

        override fun onStateChanged(state: IceAgent.State) {
            when (state) {
                IceAgent.State.Connected -> {
                    connectionChanged(true)
                    startSecurity()
                }
                IceAgent.State.Disconnected, IceAgent.State.New, IceAgent.State.Checking -> connectionChanged(false)
                IceAgent.State.Failed -> {
                    connectionChanged(false)
                    restartIce()
                }
                else -> Unit
            }
        }

        override fun onPacket(data: ByteArray) = incomingMedia(data)

        override fun onSelectedPair(local: IceCandidate.Type, remote: IceCandidate.Type) = record("path ${local.sdp}-${remote.sdp}")
    }

    private fun connectionChanged(now: Boolean) {
        if (now == iceConnected) return
        iceConnected = now
        if (now) {
            if (secured) report(KtCall.State.Established)
            return
        }
        lastDisconnectedAt = loop.now()
        val generation = ++disconnectGeneration
        loop.schedule(DISCONNECT_DEBOUNCE) {
            if (generation == disconnectGeneration && !iceConnected && !failed && secured) report(KtCall.State.Reconnecting)
        }
    }

    // dtls: the server waits from the start, the client begins once ice has a path

    private fun startSecurity() {
        val client = dtlsClient ?: return
        if (dtlsStarted || remoteFingerprint == null) return
        if (client && !iceConnected) return
        dtlsStarted = true
        record(if (client) "dtls client" else "dtls server")
        val transport = DtlsTransport(client, certificate, { remoteFingerprint }, { record -> loop.post { if (!stopped) ice.send(record) } }, object : DtlsTransport.Listener {
            override fun onConnected(profile: cn.ellerotta.ktcalls.srtp.SrtpProfile, keyingMaterial: ByteArray) = loop.post {
                if (stopped) return@post
                val (send, receive) = SrtpContext.fromKeyingMaterial(profile, keyingMaterial, client)
                srtpSend = send
                srtpReceive = receive
                record("srtp ${profile.name.lowercase()}")
                secured = true
                if (iceConnected) report(KtCall.State.Established)
                startData(client)
                startAudio()
                videoChanged()
            }

            override fun onData(data: ByteArray) = loop.post { if (!stopped) sctp?.receive(data) }

            override fun onFailed(reason: String) = loop.post { if (!stopped) fail(reason) }
        })
        dtls = transport
        transport.start()
    }

    private fun startData(client: Boolean) {
        if (!dataWanted || sctp != null) return
        val channel = SctpDataChannel(loop, client, { packet -> dtls?.sendData(packet) }, object : SctpDataChannel.Listener {
            override fun onOpen(label: String) {
                record("data channel open")
                sendMediaState()
            }

            override fun onMessage(text: String) {
                (SignalingMessage.decode(text.toByteArray(Charsets.UTF_8)) as? SignalingMessage.MediaState)?.let(::onMediaState)
            }

            override fun onClosed() = record("data channel closed")
        })
        sctp = channel
        channel.start()
        // the caller makes the channel, as tgcalls' caller does
        if (config.outgoing) channel.open("data")
    }

    private fun sendMediaState() {
        val channel = sctp ?: return
        if (!channel.isOpen) return
        val video = when {
            !videoWanted -> VideoState.Inactive
            videoPaused -> VideoState.Suspended
            else -> VideoState.Active
        }
        channel.send(String(SignalingMessage.MediaState(muted, video = video).encode(), Charsets.UTF_8))
    }

    // media

    private fun incomingMedia(data: ByteArray) {
        if (stopped || data.isEmpty()) return
        val first = data[0].toInt() and 0xff
        when {
            DtlsTransport.isDtls(data) -> dtls?.receive(data)
            first in 128..191 -> {
                val now = loop.now()
                if (RtpPacket.isRtcp(data)) {
                    val plain = srtpReceive?.unprotectRtcp(data) ?: return
                    onRtcp(plain, now)
                } else {
                    val plain = srtpReceive?.unprotectRtp(data) ?: return
                    val packet = RtpPacket.parse(plain) ?: return
                    if (packet.payloadType !in payloadTypes) {
                        if (videoCodecOf(packet.payloadType) == null) return
                        videoStatistics.onPacket(packet, now)
                        videoReceiver.onPacket(packet, now)
                        startVideoTimer()
                        return
                    }
                    lastAudioAt = now
                    statistics.onPacket(packet, now)
                    jitter.put(packet, now)
                }
            }
        }
    }

    private fun onRtcp(bytes: ByteArray, now: Long) {
        for (packet in RtcpPacket.parse(bytes)) {
            val blocks = when (packet) {
                is RtcpPacket.SenderReport -> {
                    statistics.onSenderReport(packet.ntp, now)
                    packet.blocks
                }
                is RtcpPacket.ReceiverReport -> packet.blocks
                is RtcpPacket.Bye -> emptyList()
                is RtcpPacket.Nack -> {
                    if (packet.media == videoSsrc.toInt()) videoSender?.resend(packet.sequences)
                    emptyList()
                }
                is RtcpPacket.KeyFrameRequest -> {
                    if (packet.media == videoSsrc.toInt()) keyFrameAsked(now)
                    emptyList()
                }
            }
            blocks.firstOrNull { (it.ssrc.toLong() and 0xffffffffL) == ssrc }?.let { block ->
                outboundLoss = block.fractionLost * 100 / 256
            }
            blocks.firstOrNull { (it.ssrc.toLong() and 0xffffffffL) == videoSsrc }?.let { block -> adaptBitrate(block.fractionLost * 100 / 256) }
        }
    }

    private fun sendRtcp() {
        val send = srtpSend ?: return
        lastRtcp = loop.now()
        val sender = if (packetsSent > 0) SenderInfo(ReceiveStatistics.ntpOf(wallClock()), timestamp, packetsSent, octetsSent) else null
        val compound = RtcpPacket.compound(ssrc.toInt(), cname, sender, statistics.reportBlock(loop.now()))
        send.protectRtcp(compound)?.let { ice.send(it) }
    }

    private fun startAudio() {
        if (audioStarted) return
        audioStarted = true
        val opusEncoder = runCatching { codecs.encoder(BITRATE) }.getOrNull()
        val opusDecoder = runCatching { codecs.decoder() }.getOrNull()
        if (opusEncoder == null || opusDecoder == null) record("opus codec missing")
        encoder = opusEncoder
        decoder = opusDecoder
        audio.start(capture = { pcm ->
            val frame = if (muted) ShortArray(pcm.size) else pcm
            val packets = runCatching { opusEncoder?.encode(frame) }.getOrNull().orEmpty()
            if (packets.isNotEmpty()) loop.post { packets.forEach(::sendAudio) }
        }, playout = {
            when (val next = jitter.poll(loop.now())) {
                is JitterBuffer.Playout.Packet -> {
                    val pcm = runCatching { opusDecoder?.decode(next.payload) }.getOrNull() ?: ShortArray(0)
                    if (pcm.isEmpty()) concealer.conceal() else concealer.decoded(pcm)
                }
                JitterBuffer.Playout.Conceal -> concealer.conceal()
                JitterBuffer.Playout.Silence -> ShortArray(AudioFormat.FRAME_SAMPLES)
            }
        })
        record("audio started")
    }

    private fun sendAudio(payload: ByteArray) {
        if (stopped) return
        val send = srtpSend ?: return
        val samples = OpusPacket.samples(payload).takeIf { it > 0 } ?: AudioFormat.FRAME_SAMPLES
        val packet = RtpPacket(payloadType, sequence, timestamp, ssrc.toInt(), payload)
        sequence = (sequence + 1) and 0xffff
        timestamp = (timestamp + samples) and 0xffffffffL
        val protected = send.protectRtp(packet.encode()) ?: return
        if (ice.send(protected)) {
            packetsSent += 1
            octetsSent += payload.size
        }
    }

    // video

    private fun videoCodecOf(payloadType: Int): VideoCodec? = (lines.orEmpty() + offered.orEmpty()).firstNotNullOfOrNull { line ->
        (line as? Line.Video)?.formats?.firstOrNull { it.payloadType == payloadType }?.codec
    }

    // the encoder for the section our camera goes on, while it is on and the path is secured
    private fun videoChanged() {
        val line = lines?.firstOrNull { it is Line.Video && it.send } as Line.Video?
        val format = line?.formats?.firstOrNull()
        if (line == null || format == null || !videoWanted || !secured || stopped) return stopVideoEncoder()
        val sender = videoSender ?: VideoSender(loop, videoSsrc.toInt(), ::sendVideoPacket, random.nextInt(), random.nextInt().toLong() and 0xffffffffL) {
            keyFrameAsked(loop.now())
        }.also { videoSender = it }
        sender.bitrate = bitrate
        sender.configure(format.codec, format.payloadType, line.orientationId)
        if (videoEncoder != null && encoderCodec == format.codec) return
        videoEncoder?.release()
        encoderCodec = format.codec
        videoEncoder = runCatching { videoCodecs.encoder(format.codec, bitrate) { frame -> loop.post { onEncodedFrame(frame) } } }.getOrNull()
        record(if (videoEncoder == null) "video encoder missing: ${format.codec.sdpName}" else "video sending ${format.codec.sdpName}")
        startVideoTimer()
    }

    private fun stopVideoEncoder() {
        videoEncoder?.release()
        videoEncoder = null
        encoderCodec = null
    }

    private fun onEncodedFrame(frame: EncodedFrame) {
        if (stopped || videoEncoder == null || videoPaused) return
        videoSender?.sendFrame(frame)
    }

    private fun sendVideoPacket(packet: ByteArray): Boolean {
        if (stopped) return false
        val protected = srtpSend?.protectRtp(packet) ?: return false
        return ice.send(protected)
    }

    // the peer's pli or fir, at most one key frame a third of a second
    private fun keyFrameAsked(now: Long) {
        if (now - lastKeyFrameAsked < KEY_FRAME_GAP) return
        lastKeyFrameAsked = now
        videoEncoder?.requestKeyFrame()
    }

    // loss over 10 % takes off half of itself, under 2 % adds 8 %, between the two the bitrate stays
    private fun adaptBitrate(loss: Int) {
        val next = when {
            loss > 10 -> (bitrate * (1.0 - loss / 200.0)).toInt()
            loss < 2 -> (bitrate * 1.08).toInt()
            else -> bitrate
        }.coerceIn(VideoSender.MIN_BITRATE, VideoSender.MAX_BITRATE)
        if (kotlin.math.abs(next - bitrate) < bitrate / 20) return
        bitrate = next
        videoSender?.bitrate = next
        videoEncoder?.setBitrate(next)
    }

    private fun onVideoFrame(received: ReceivedFrame) {
        if (stopped) return
        if (videoDecoder == null || decoderCodec != received.codec) {
            videoDecoder?.release()
            decoderCodec = received.codec
            videoDecoder = runCatching { videoCodecs.decoder(received.codec, decoderListener) }.getOrNull()
            record(if (videoDecoder == null) "video decoder missing: ${received.codec.sdpName}" else "video receiving ${received.codec.sdpName}")
        }
        val decoder = videoDecoder ?: return
        if (received.frame.rotation != remoteRotation) {
            remoteRotation = received.frame.rotation
            reportFormat()
        }
        framesDecoded += 1
        decoder.decode(received.frame)
    }

    private val decoderListener = object : VideoDecoder.Listener {
        override fun onSize(width: Int, height: Int) = loop.post {
            remoteSize = width to height
            reportFormat()
        }

        override fun onKeyFrameNeeded() = loop.post { if (!stopped) videoReceiver.needKeyFrame(loop.now()) }
    }

    private fun reportFormat() {
        val (width, height) = remoteSize ?: return
        val format = Triple(width, height, remoteRotation)
        if (format == reportedFormat || stopped) return
        reportedFormat = format
        listener.onRemoteVideoFormat(width, height, remoteRotation)
    }

    private fun sendFeedback(packet: ByteArray) {
        if (stopped) return
        srtpSend?.protectRtcp(packet)?.let { ice.send(it) }
    }

    // the nacks and key frame requests of the peer's video, every 20 ms once video flows either way
    private fun startVideoTimer() {
        if (videoTimer != null || stopped) return
        fun tick() {
            videoTimer = loop.schedule(VIDEO_TICK) {
                if (stopped) return@schedule
                videoReceiver.tick(loop.now())
                tick()
            }
        }
        tick()
    }

    // a sender report of our video while it goes out, else a receiver report from our audio's ssrc, about the peer's video
    private fun sendVideoRtcp() {
        val send = srtpSend ?: return
        val sender = videoSender?.takeIf { it.packetsSent > 0 && videoEncoder != null }
        val block = videoStatistics.reportBlock(loop.now())
        if (sender == null && block == null) return
        val info = sender?.let { SenderInfo(ReceiveStatistics.ntpOf(wallClock()), it.timestampOf(loop.now() * 1000), it.packetsSent, it.octetsSent) }
        val compound = RtcpPacket.compound((if (sender != null) videoSsrc else ssrc).toInt(), cname, info, block)
        send.protectRtcp(compound)?.let { ice.send(it) }
    }

    private fun token(length: Int): String {
        val alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        return buildString { repeat(length) { append(alphabet[random.nextInt(alphabet.length)]) } }
    }

    companion object {
        private const val WATCH_INTERVAL = 1_000L
        private const val CONNECT_TIMEOUT = 20_000L
        private const val DISCONNECT_DEBOUNCE = 2_000L
        private const val ICE_RESTART_INTERVAL = 5_000L
        private const val RTCP_INTERVAL = 5_000L
        private const val SILENT_AFTER = 2_000L
        private const val BITRATE = 32_000
        private const val KEY_FRAME_GAP = 300L
        private const val VIDEO_TICK = 20L

        /** the ice servers of [servers]: ip literals only, turn ones with a user name and password */
        fun iceServers(servers: List<RtcServer>): List<IceServer> = servers.mapNotNull { server ->
            if (server.turn && (server.username.isEmpty() || server.password.isEmpty())) return@mapNotNull null
            val ip = IceCandidate.literal(server.host.removePrefix("[").removeSuffix("]")) ?: return@mapNotNull null
            IceServer(InetSocketAddress(ip, server.port), server.turn, server.username, server.password)
        }
    }
}
