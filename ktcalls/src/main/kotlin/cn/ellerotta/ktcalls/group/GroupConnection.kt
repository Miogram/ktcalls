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
import cn.ellerotta.ktcalls.rtp.RtpPacket
import cn.ellerotta.ktcalls.srtp.SrtpContext
import cn.ellerotta.ktcalls.srtp.SrtpProfile
import java.security.SecureRandom
import java.util.EnumSet

/**
 * the media of one group voice chat against telegram's sfu, everything but the audio threads on [loop]: our host
 * candidates check the sfu's (an ice-lite peer, so we control and nominate), dtls in the role the sfu's fingerprint
 * setup leaves us agrees the srtp keys, our opus goes out under [ssrc] with the audio level extension (nothing while
 * muted), every participant's stream is demultiplexed by ssrc and mixed ([GroupAudioMixer]). connected means dtls done
 * on a working ice path; a break shorter than 2 s is not reported, 20 s without a connection or a dtls failure fail.
 * the steps of a join (ice, dtls, the platform's audio, the first audio in) are told once each for the app's timing
 */
internal class GroupConnection(
    private val listener: GroupCall.Listener,
    private val loop: EventLoop,
    network: UdpNetwork,
    private val audio: AudioDevice,
    private val codecs: OpusCodecs,
    random: SecureRandom = SecureRandom(),
) {
    /** our audio ssrc, unsigned and never 0 */
    val ssrc: Long = generateSequence { random.nextInt().toLong() and 0xffffffffL }.first { it != 0L }

    private val certificate = DtlsCertificate.generate(random)
    private val ice = IceAgent(loop, network, emptyList(), relayOnly = false, controlling = true, listener = iceListener(), random = random)

    /** the params of `phone.joinGroupCall` */
    val joinPayload: String = GroupJoinPayload.serialize(ssrc, ice.localUfrag, ice.localPassword, certificate.fingerprint)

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

    fun stop() {
        if (stopped) return
        stopped = true
        watchdog?.cancel()
        levelsTimer?.cancel()
        if (audioStarted) audio.stop()
        encoder?.release()
        mixer.release()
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
            }

            override fun onData(data: ByteArray) = Unit

            override fun onFailed(reason: String) = loop.post { if (!stopped && dtls === transport) fail() }
        })
        dtls = transport
        transport.start()
    }

    private fun resetSecurity() {
        dtls?.close()
        dtls = null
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
                if (packet.payloadType != OPUS_PAYLOAD_TYPE || (packet.ssrc.toLong() and 0xffffffffL) == ssrc) return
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

    companion object {
        const val OPUS_PAYLOAD_TYPE = 111
        private const val WATCH_INTERVAL = 1_000L
        private const val LEVELS_INTERVAL = 100L
        private const val CONNECT_TIMEOUT = 20_000L
        private const val DISCONNECT_DEBOUNCE = 2_000L
        private const val BITRATE = 32_000
    }
}
