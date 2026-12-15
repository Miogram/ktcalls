package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.audio.AudioDevice
import cn.ellerotta.ktcalls.audio.AudioFormat
import cn.ellerotta.ktcalls.audio.OpusCodecs
import cn.ellerotta.ktcalls.audio.OpusEncoder
import cn.ellerotta.ktcalls.audio.OpusPacket
import cn.ellerotta.ktcalls.dtls.DtlsCertificate
import cn.ellerotta.ktcalls.dtls.DtlsTransport
import cn.ellerotta.ktcalls.ice.IceAgent
import cn.ellerotta.ktcalls.ice.IceCandidate
import cn.ellerotta.ktcalls.net.Cancellable
import cn.ellerotta.ktcalls.net.EventLoop
import cn.ellerotta.ktcalls.net.UdpNetwork
import cn.ellerotta.ktcalls.rtp.AudioLevel
import cn.ellerotta.ktcalls.rtp.RtcpPacket
import cn.ellerotta.ktcalls.rtp.RtpPacket
import cn.ellerotta.ktcalls.sctp.SctpDataChannel
import cn.ellerotta.ktcalls.srtp.SrtpContext
import cn.ellerotta.ktcalls.srtp.SrtpProfile
import cn.ellerotta.ktcalls.video.ReceivedFrame
import cn.ellerotta.ktcalls.video.VideoCodec
import cn.ellerotta.ktcalls.video.VideoDecoder
import cn.ellerotta.ktcalls.video.VideoReceiver
import java.security.SecureRandom
import java.util.EnumSet

/**
 * the media of one group voice chat against telegram's sfu, everything but the audio threads on [loop]: our host
 * candidates check the sfu's (an ice-lite peer, so we control and nominate), dtls in the role the sfu's fingerprint
 * setup leaves us agrees the srtp keys, our opus goes out under [ssrc] with the audio level extension (nothing while
 * muted), every participant's stream is demultiplexed by ssrc and mixed ([GroupAudioMixer]). connected means dtls done
 * on a working ice path; a break shorter than 2 s is not reported, 20 s without a connection or a dtls failure fail.
 * the steps of a join (ice, dtls, the platform's audio, the first audio in) are told once each for the app's timing.
 *
 * video: the join payload names our video's ssrcs (one stream and its retransmissions, `FID`, as tgcalls writes a
 * single layer). the participants' videos to receive ([setVideoChannels]) are asked of the sfu over the data channel
 * (sctp in dtls, opened by us on stream 0 as tgcalls does) as colibri's `ReceiverVideoConstraints`, each up to its
 * quality's height; their packets come under any ssrc of their groups (retransmissions unwrapped to the stream they
 * stand for), are put together by a [VideoReceiver] each with nacks and picture loss indications to the sfu, and are
 * decoded per endpoint ([GroupVideoCodecs]), whose picture size is told once known
 */
internal class GroupConnection(
    private val listener: GroupCall.Listener,
    private val loop: EventLoop,
    network: UdpNetwork,
    private val audio: AudioDevice,
    private val codecs: OpusCodecs,
    private val video: GroupVideoCodecs = GroupVideoCodecs.None,
    random: SecureRandom = SecureRandom(),
) {
    /** our audio ssrc, unsigned and never 0 */
    val ssrc: Long = generateSequence { random.nextInt().toLong() and MASK }.first { it != 0L }

    /** our video's ssrc and the one its retransmissions would go on, unsigned, neither 0 nor the audio's */
    val videoSsrc: Long = generateSequence { random.nextInt().toLong() and MASK }.first { it != 0L && it != ssrc }
    private val rtxSsrc: Long = generateSequence { random.nextInt().toLong() and MASK }.first { it != 0L && it != ssrc && it != videoSsrc }

    /** our video's ssrc groups as the join payload names them */
    val videoSources: List<SsrcGroup> = listOf(SsrcGroup(SsrcGroup.RETRANSMISSION, listOf(videoSsrc, rtxSsrc)))

    private val certificate = DtlsCertificate.generate(random)
    private val ice = IceAgent(loop, network, emptyList(), relayOnly = false, controlling = true, listener = iceListener(), random = random)

    /** the params of `phone.joinGroupCall` */
    val joinPayload: String = GroupJoinPayload.serialize(ssrc, ice.localUfrag, ice.localPassword, certificate.fingerprint, videoSources)

    private val mixer = GroupAudioMixer(codecs, listener::onUnknownSource)
    private var answer: GroupAnswer.Rtc? = null
    private var dtls: DtlsTransport? = null
    private var dtlsClient = false
    private var srtpSend: SrtpContext? = null
    private var srtpReceive: SrtpContext? = null
    private var encoder: OpusEncoder? = null
    private var audioStarted = false
    @Volatile private var muted = true
    private var sequence = random.nextInt(0x10000)
    private var timestamp = random.nextInt().toLong() and 0xffffffffL

    private var iceConnected = false
    private var secured = false
    private var failed = false
    private var stopped = false
    private var reported: GroupCall.State? = null
    private var lastDisconnectedAt = 0L
    private var disconnectGeneration = 0
    private var watchdog: Cancellable? = null
    private var levelsTimer: Cancellable? = null
    private var ownLevel = 0f
    private var ownVoice = false
    private val steps = EnumSet.noneOf(GroupCall.Step::class.java)
    private var sctp: SctpDataChannel? = null
    private val incoming = HashMap<String, Incoming>()
    private val bySsrc = HashMap<Long, Incoming>()
    private var videoTimer: Cancellable? = null

    /** the sfu's answer; a later one (a rejoin) starts dtls over against the new endpoint */
    fun connect(answer: GroupAnswer.Rtc) {
        if (stopped) return
        val previous = this.answer
        this.answer = answer
        dtlsClient = answer.fingerprint.setup != "active"
        if (previous == null) {
            lastDisconnectedAt = loop.now()
            report(GroupCall.State.Connecting)
            ice.start()
            watch()
        } else if (previous.ufrag != answer.ufrag || previous.fingerprint != answer.fingerprint) {
            resetSecurity()
        }
        ice.setRemoteCredentials(answer.ufrag, answer.pwd)
        answer.candidates.forEach(ice::addRemoteCandidate)
        startSecurity()
    }

    fun setMuted(muted: Boolean) {
        this.muted = muted
    }

    fun setSources(sources: Map<Long, Float>) = mixer.setSources(sources)

    /**
     * the participants' videos to receive and how large each shows: a new endpoint starts waiting for its key frame, one
     * left out stops and frees its decoder, and the sfu is told what to send
     */
    fun setVideoChannels(channels: List<GroupVideoChannel>) {
        if (stopped) return
        val wanted = channels.associateBy { it.endpoint }
        for (stream in incoming.values.toList()) {
            val next = wanted[stream.channel.endpoint]
            if (next == null || next.sources != stream.channel.sources) drop(stream)
        }
        for (channel in wanted.values) {
            val stream = incoming[channel.endpoint]
            if (stream == null) add(channel) else stream.channel = channel
        }
        sendConstraints()
        if (incoming.isNotEmpty()) startVideoTimer()
    }

    fun stop() {
        if (stopped) return
        stopped = true
        watchdog?.cancel()
        levelsTimer?.cancel()
        videoTimer?.cancel()
        if (audioStarted) audio.stop()
        encoder?.release()
        mixer.release()
        incoming.values.forEach { it.release() }
        incoming.clear()
        bySsrc.clear()
        sctp?.close()
        dtls?.close()
        ice.close()
    }

    private fun fail() {
        if (failed) return
        failed = true
        report(GroupCall.State.Failed)
    }

    private fun report(state: GroupCall.State) {
        if (reported == state || stopped) return
        reported = state
        listener.onStateChanged(state)
        if (state == GroupCall.State.Connected && levelsTimer == null) levels()
    }

    private fun step(step: GroupCall.Step) {
        if (!stopped && steps.add(step)) listener.onStep(step)
    }

    // the 20 s watchdog and the release of silent streams, once a second
    private fun watch() {
        watchdog = loop.schedule(WATCH_INTERVAL) {
            if (stopped) return@schedule
            val now = loop.now()
            if (!(iceConnected && secured) && !failed && now - lastDisconnectedAt > CONNECT_TIMEOUT) fail()
            mixer.sweep(now)
            watch()
        }
    }

    // tgcalls' levels: every 100 ms the highest level and any voice per ssrc, ours under ssrc 0
    private fun levels() {
        levelsTimer = loop.schedule(LEVELS_INTERVAL) {
            if (stopped) return@schedule
            val levels = mixer.takeLevels() + GroupCall.Level(0, ownLevel, ownVoice)
            ownLevel = 0f
            ownVoice = false
            listener.onLevels(levels)
            levels()
        }
    }

    private fun iceListener() = object : IceAgent.Listener {
        override fun onLocalCandidate(candidate: IceCandidate) = Unit

        override fun onStateChanged(state: IceAgent.State) {
            when (state) {
                IceAgent.State.Connected -> {
                    step(GroupCall.Step.IceConnected)
                    connectionChanged(true)
                    startSecurity()
                }
                IceAgent.State.Disconnected, IceAgent.State.Failed, IceAgent.State.New, IceAgent.State.Checking -> connectionChanged(false)
                IceAgent.State.Closed -> Unit
            }
        }

        override fun onPacket(data: ByteArray) = incoming(data)
    }

    private fun connectionChanged(now: Boolean) {
        if (now == iceConnected) return
        iceConnected = now
        if (now) {
            if (secured) report(GroupCall.State.Connected)
            return
        }
        lastDisconnectedAt = loop.now()
        val generation = ++disconnectGeneration
        loop.schedule(DISCONNECT_DEBOUNCE) {
            if (generation == disconnectGeneration && !iceConnected && !failed && secured) report(GroupCall.State.Reconnecting)
        }
    }

    // dtls: as the server we wait from the start, as the client we begin once ice has a path

    private fun startSecurity() {
        val answer = answer ?: return
        if (dtls != null || stopped || (dtlsClient && !iceConnected)) return
        val client = dtlsClient
        val expected = answer.fingerprint.fingerprint
        lateinit var transport: DtlsTransport
        transport = DtlsTransport(client, certificate, { expected }, { record -> loop.post { if (!stopped && dtls === transport) ice.send(record) } }, object : DtlsTransport.Listener {
            override fun onConnected(profile: SrtpProfile, keyingMaterial: ByteArray) = loop.post {
                if (stopped || dtls !== transport) return@post
                val (send, receive) = SrtpContext.fromKeyingMaterial(profile, keyingMaterial, client)
                srtpSend = send
                srtpReceive = receive
                secured = true
                step(GroupCall.Step.Secured)
                if (iceConnected) report(GroupCall.State.Connected)
                startAudio()
                startDataChannel(client)
            }

            override fun onData(data: ByteArray) = loop.post { if (!stopped && dtls === transport) sctp?.receive(data) }

            override fun onFailed(reason: String) = loop.post { if (!stopped && dtls === transport) fail() }
        })
        dtls = transport
        transport.start()
    }

    private fun resetSecurity() {
        dtls?.close()
        dtls = null
        sctp?.close()
        sctp = null
        srtpSend = null
        srtpReceive = null
        if (secured) {
            secured = false
            lastDisconnectedAt = loop.now()
            report(GroupCall.State.Reconnecting)
        }
    }

    // media

    private fun incoming(data: ByteArray) {
        if (stopped || data.isEmpty()) return
        when {
            DtlsTransport.isDtls(data) -> dtls?.receive(data)
            (data[0].toInt() and 0xff) in 128..191 && !RtpPacket.isRtcp(data) -> {
                val plain = srtpReceive?.unprotectRtp(data) ?: return
                val packet = RtpPacket.parse(plain) ?: return
                val from = packet.ssrc.toLong() and MASK
                if (from == ssrc) return
                bySsrc[from]?.let { return receiveVideo(it, from, packet) }
                if (packet.payloadType != OPUS_PAYLOAD_TYPE) return
                mixer.receive(packet, loop.now())
                step(GroupCall.Step.FirstAudio)
            }
        }
    }

    private fun startAudio() {
        if (audioStarted) return
        audioStarted = true
        val opusEncoder = runCatching { codecs.encoder(BITRATE) }.getOrNull()
        encoder = opusEncoder
        val detector = GroupAudioMixer.VoiceDetector()
        audio.start(capture = { pcm ->
            val dbov = GroupAudioMixer.dbov(pcm)
            val voice = detector.voice(dbov)
            val silent = muted
            val packets = if (silent) emptyList() else runCatching { opusEncoder?.encode(pcm) }.getOrNull().orEmpty()
            loop.post { captured(dbov, voice, silent, packets) }
        }, playout = { mixer.mix(loop.now()) })
        step(GroupCall.Step.AudioStarted)
    }

    private fun captured(dbov: Int, voice: Boolean, silent: Boolean, packets: List<ByteArray>) {
        if (stopped) return
        ownLevel = maxOf(ownLevel, 1f - dbov / 127f)
        ownVoice = ownVoice || voice
        // nothing goes out while muted, but the rtp clock runs on as webrtc's does
        if (silent) timestamp = (timestamp + AudioFormat.FRAME_SAMPLES) and 0xffffffffL
        packets.forEach { sendAudio(it, AudioLevel(dbov, voice)) }
    }

    private fun sendAudio(payload: ByteArray, level: AudioLevel) {
        val send = srtpSend ?: return
        val samples = OpusPacket.samples(payload).takeIf { it > 0 } ?: AudioFormat.FRAME_SAMPLES
        val packet = RtpPacket(OPUS_PAYLOAD_TYPE, sequence, timestamp, ssrc.toInt(), payload, extensions = listOf(level.extension()))
        sequence = (sequence + 1) and 0xffff
        timestamp = (timestamp + samples) and 0xffffffffL
        send.protectRtp(packet.encode())?.let { ice.send(it) }
    }

    // the data channel: the association from both sides at once, our channel on stream 0; the constraints once it is open

    private fun startDataChannel(client: Boolean) {
        if (sctp != null || stopped) return
        val channel = SctpDataChannel(loop, client, { packet -> dtls?.sendData(packet) }, object : SctpDataChannel.Listener {
            override fun onOpen(label: String) = sendConstraints()

            override fun onMessage(text: String) = Unit

            override fun onClosed() = Unit
        })
        sctp = channel
        channel.start()
        channel.open(DATA_LABEL, DATA_STREAM)
    }

    private fun sendConstraints() {
        val channel = sctp?.takeIf { it.isOpen } ?: return
        channel.send(Colibri.receiverConstraints(incoming.values.map { it.channel }))
    }

    // the participants' video

    /** one participant's video: every ssrc of its groups to the stream it stands for (a retransmission one to its media) */
    private inner class Incoming(var channel: GroupVideoChannel) {
        val media: Map<Long, Long> = buildMap {
            channel.sources.forEach { group -> group.ssrcs.forEach { putIfAbsent(it, it) } }
            channel.sources.filter { it.semantics == SsrcGroup.RETRANSMISSION && it.ssrcs.size == 2 }.forEach { put(it.ssrcs[1], it.ssrcs[0]) }
        }
        val receiver = VideoReceiver(
            codecOf = { answer?.video?.codecOf(it) },
            orientationIds = { setOfNotNull(answer?.video?.orientationId) },
            onFrame = ::frame,
            sendNack = { media, sequences -> feedback(RtcpPacket.nack(ssrc.toInt(), media, sequences)) },
            requestKeyFrame = { media -> feedback(RtcpPacket.pli(ssrc.toInt(), media)) },
        )
        var decoder: VideoDecoder? = null
        var codec: VideoCodec? = null
        var size: Pair<Int, Int>? = null
        var rotation = 0
        var reported: Triple<Int, Int, Int>? = null
        var released = false

        private val decoderListener = object : VideoDecoder.Listener {
            override fun onSize(width: Int, height: Int) = loop.post {
                if (stopped || released) return@post
                size = width to height
                report()
            }

            override fun onKeyFrameNeeded() = loop.post { if (!stopped && !released) receiver.needKeyFrame(loop.now()) }
        }

        fun frame(received: ReceivedFrame) {
            if (stopped || released) return
            if (decoder == null || codec != received.codec) {
                decoder?.release()
                codec = received.codec
                decoder = runCatching { video.decoder(channel.endpoint, received.codec, decoderListener) }.getOrNull()
            }
            val current = decoder ?: return
            if (received.frame.rotation != rotation) {
                rotation = received.frame.rotation
                report()
            }
            current.decode(received.frame)
        }

        fun report() {
            val (width, height) = size ?: return
            val format = Triple(width, height, rotation)
            if (format == reported) return
            reported = format
            listener.onVideoFormat(channel.endpoint, width, height, rotation)
        }

        fun release() {
            released = true
            decoder?.release()
            decoder = null
        }
    }

    private fun add(channel: GroupVideoChannel) {
        val stream = Incoming(channel)
        incoming[channel.endpoint] = stream
        stream.media.keys.forEach { bySsrc[it] = stream }
    }

    private fun drop(stream: Incoming) {
        stream.release()
        incoming.remove(stream.channel.endpoint)
        bySsrc.entries.removeIf { it.value === stream }
    }

    // a retransmission (rfc 4588: the original sequence first in its payload) goes in as the packet it stands for
    private fun receiveVideo(stream: Incoming, from: Long, packet: RtpPacket) {
        val params = answer?.video ?: return
        val carried = params.retransmitted(packet.payloadType)
        val media = stream.media[from] ?: return
        val plain = when {
            carried != null -> {
                if (packet.payload.size <= 2) return
                val original = ((packet.payload[0].toInt() and 0xff) shl 8) or (packet.payload[1].toInt() and 0xff)
                RtpPacket(carried, original, packet.timestamp, media.toInt(), packet.payload.copyOfRange(2, packet.payload.size), packet.marker, packet.extensions)
            }
            media != from -> return
            else -> packet
        }
        stream.receiver.onPacket(plain, loop.now())
    }

    private fun feedback(packet: ByteArray) {
        if (stopped) return
        srtpSend?.protectRtcp(packet)?.let { ice.send(it) }
    }

    // the nacks and key frame requests of the participants' video, every 20 ms once there is any
    private fun startVideoTimer() {
        if (videoTimer != null || stopped) return
        fun tick() {
            videoTimer = loop.schedule(VIDEO_TICK) {
                if (stopped) return@schedule
                val now = loop.now()
                incoming.values.forEach { it.receiver.tick(now) }
                tick()
            }
        }
        tick()
    }

    companion object {
        const val OPUS_PAYLOAD_TYPE = 111
        private const val MASK = 0xffffffffL
        private const val DATA_LABEL = "data"
        private const val DATA_STREAM = 0
        private const val VIDEO_TICK = 20L
        private const val WATCH_INTERVAL = 1_000L
        private const val LEVELS_INTERVAL = 100L
        private const val CONNECT_TIMEOUT = 20_000L
        private const val DISCONNECT_DEBOUNCE = 2_000L
        private const val BITRATE = 32_000
    }
}
