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
import cn.ellerotta.ktcalls.sdp.LocalParameters
import cn.ellerotta.ktcalls.sdp.RemoteDescription
import cn.ellerotta.ktcalls.sdp.SdpWriter
import cn.ellerotta.ktcalls.sdp.SessionDescription
import cn.ellerotta.ktcalls.srtp.SrtpContext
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
 * is not reported, 20 s without a connection fail the call
 */
internal class CallConnection(
    private val config: KtCallConfig,
    private val listener: KtCall.Listener,
    private val loop: EventLoop,
    private val network: UdpNetwork,
    private val audio: AudioDevice,
    private val codecs: OpusCodecs,
    private val wallClock: () -> Long = System::currentTimeMillis,
) {
    private val random = SecureRandom()
    private val signaling = SignalingConnection(config.key, config.outgoing, loop::now, ::requestService)
    private val records = JSONArray()
    private val startedAt = loop.now()
    private val ssrc = random.nextInt().toLong() and 0xffffffffL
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

    /** ends the call and frees its media; what happened as json for `phone.saveCallDebug`, without addresses */
    fun stop(): String {
        if (!stopped) {
            stopped = true
            watchdog?.cancel()
            if (audioStarted) audio.stop()
            encoder?.release()
            decoder?.release()
            sctp?.close()
            dtls?.close()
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
            is SignalingMessage.MediaState -> listener.onRemoteMuted(message.muted)
        }
    }

    private fun localParameters() = LocalParameters(ice.localUfrag, ice.localPassword, certificate.fingerprint, ssrc, cname, sessionId, version++)

    private fun sendOffer() {
        awaitingAnswer = true
        candidateMid = "0"
        candidateIndex = 0
        send(SignalingMessage.Description(true, SdpWriter.offer(localParameters())))
        localDescriptionSent()
    }

    private fun onOffer(sdp: String) {
        val parsed = SessionDescription.parse(sdp) ?: return record("offer not understood")
        val description = RemoteDescription.of(parsed) ?: return record("offer without opus audio")
        // an offer that crosses ours: ours is dropped, as tgcalls' caller does
        if (awaitingAnswer) record("colliding offer taken")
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
        val answer = SdpWriter.answer(parsed, description, localParameters(), setup)
        SessionDescription.parse(answer)?.let { mine ->
            val group = mine.sessionAttribute("group")?.split(' ')?.drop(1)?.firstOrNull()
            candidateMid = group ?: description.audioMid
            candidateIndex = mine.media.indexOfFirst { it.mid == candidateMid }.coerceAtLeast(0)
        }
        send(SignalingMessage.Description(false, answer))
        localDescriptionSent()
        startSecurity()
    }

    private fun onAnswer(sdp: String) {
        if (!awaitingAnswer) return record("answer not awaited")
        val parsed = SessionDescription.parse(sdp) ?: return record("answer not understood")
        val description = RemoteDescription.of(parsed) ?: return record("answer without opus audio")
        awaitingAnswer = false
        acceptRemote(description)
        if (dtlsClient == null) dtlsClient = description.setup == "passive"
        startSecurity()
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
                (SignalingMessage.decode(text.toByteArray(Charsets.UTF_8)) as? SignalingMessage.MediaState)?.let { listener.onRemoteMuted(it.muted) }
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
        channel.send(String(SignalingMessage.MediaState(muted).encode(), Charsets.UTF_8))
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
                    if (packet.payloadType !in payloadTypes) return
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
            }
            blocks.firstOrNull { (it.ssrc.toLong() and 0xffffffffL) == ssrc }?.let { block ->
                outboundLoss = block.fractionLost * 100 / 256
            }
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

        /** the ice servers of [servers]: ip literals only, turn ones with a user name and password */
        fun iceServers(servers: List<RtcServer>): List<IceServer> = servers.mapNotNull { server ->
            if (server.turn && (server.username.isEmpty() || server.password.isEmpty())) return@mapNotNull null
            val ip = IceCandidate.literal(server.host.removePrefix("[").removeSuffix("]")) ?: return@mapNotNull null
            IceServer(InetSocketAddress(ip, server.port), server.turn, server.username, server.password)
        }
    }
}
