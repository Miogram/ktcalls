package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.dtls.DtlsCertificate
import cn.ellerotta.ktcalls.dtls.DtlsTransport
import cn.ellerotta.ktcalls.net.EventLoop
import cn.ellerotta.ktcalls.net.FakeInternet
import cn.ellerotta.ktcalls.net.FakeInternet.Companion.ip
import cn.ellerotta.ktcalls.rtp.AudioLevel
import cn.ellerotta.ktcalls.rtp.RtcpPacket
import cn.ellerotta.ktcalls.rtp.RtpExtension
import cn.ellerotta.ktcalls.rtp.RtpPacket
import cn.ellerotta.ktcalls.sctp.SctpDataChannel
import cn.ellerotta.ktcalls.srtp.SrtpContext
import cn.ellerotta.ktcalls.srtp.SrtpProfile
import cn.ellerotta.ktcalls.stun.StunAttribute
import cn.ellerotta.ktcalls.stun.StunMessage
import cn.ellerotta.ktcalls.video.EncodedFrame
import cn.ellerotta.ktcalls.video.VideoOrientation
import cn.ellerotta.ktcalls.video.Vp8Payload
import org.json.JSONObject
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.Collections

/**
 * telegram's sfu as a group call sees it, on [loop]: ice-lite (it only answers binding requests, with its password's
 * integrity, and never checks them), the dtls client with its own certificate checking the fingerprint of the
 * [joinPayload], srtp both ways, the data channel. [answer] is what `updateGroupCallConnection` would carry, [speak]
 * sends a participant's audio, [show] a participant's video; [received] is the rtp that came from the member,
 * [feedback] its rtcp, [messages] what it said on the data channel, [arrivals] the ssrc and sequence of every rtp
 * datagram as it came, a resent one too (which srtp's replay check then drops). nacks of a video shown are answered on its
 * retransmission ssrc
 */
class FakeSfu(internet: FakeInternet, private val loop: EventLoop, joinPayload: String) {
    val ufrag = "4f9a2c1e7b3d50"
    val pwd = "1q2w3e4r5t6y7u8i9o0p1a2s"
    val received: MutableList<RtpPacket> = Collections.synchronizedList(ArrayList())
    val feedback: MutableList<RtcpPacket> = Collections.synchronizedList(ArrayList())
    val arrivals: MutableList<Pair<Int, Int>> = Collections.synchronizedList(ArrayList())
    val messages: MutableList<String> = Collections.synchronizedList(ArrayList())
    @Volatile var secured = false
        private set

    private val certificate = DtlsCertificate.generate()
    private val expected = JSONObject(joinPayload).getJSONArray("fingerprints").getJSONObject(0).getString("fingerprint")
    private val host = internet.Host(listOf(ip(IP)))
    private val socket = host.bind(PORT) { from, data -> loop.post { onPacket(from, data) } }
    private var member: InetSocketAddress? = null
    private var dtls: DtlsTransport? = null
    private var srtpSend: SrtpContext? = null
    private var srtpReceive: SrtpContext? = null
    private var sctp: SctpDataChannel? = null
    private val shown = HashMap<Int, Pair<Int, HashMap<Int, RtpPacket>>>()
    @Volatile private var stopped = false

    /** the sfu's answer with strings everywhere, as telegram sends it; [fingerprint] for a wrong one */
    fun answer(fingerprint: String = certificate.fingerprint): String =
        "{\"transport\": {\"candidates\": [" +
            "{\"generation\": \"0\", \"component\": \"1\", \"protocol\": \"udp\", \"port\": \"$PORT\", \"ip\": \"$IP\", \"foundation\": \"1\", \"id\": \"6c0b1e2f3a\", \"priority\": \"2130706431\", \"type\": \"host\", \"network\": \"0\"}, " +
            "{\"generation\": \"0\", \"component\": \"1\", \"protocol\": \"tcp\", \"port\": \"443\", \"ip\": \"$IP\", \"foundation\": \"2\", \"id\": \"6c0b1e2f3b\", \"priority\": \"1694498815\", \"type\": \"host\", \"network\": \"0\", \"tcptype\": \"passive\"}" +
            "], \"xmlns\": \"urn:xmpp:jingle:transports:ice-udp:1\", \"ufrag\": \"$ufrag\", \"rtcp-mux\": true, \"pwd\": \"$pwd\", " +
            "\"fingerprints\": [{\"fingerprint\": \"$fingerprint\", \"setup\": \"active\", \"hash\": \"sha-256\"}]}, " +
            "\"video\": {\"endpoint\": \"0a1b2c\", \"payload-types\": [" +
            "{\"id\": 100, \"name\": \"VP8\", \"clockrate\": 90000, \"channels\": 0, \"rtcp-fbs\": [{\"type\": \"nack\"}, {\"type\": \"nack\", \"subtype\": \"pli\"}]}, " +
            "{\"id\": 101, \"name\": \"rtx\", \"clockrate\": 90000, \"channels\": 0, \"parameters\": {\"apt\": \"100\"}}, " +
            "{\"id\": 104, \"name\": \"H264\", \"clockrate\": 90000, \"channels\": 0, \"parameters\": {\"packetization-mode\": \"1\", \"profile-level-id\": \"42e01f\"}}, " +
            "{\"id\": 105, \"name\": \"rtx\", \"clockrate\": 90000, \"channels\": 0, \"parameters\": {\"apt\": 104}}], " +
            "\"rtp-hdrexts\": [{\"id\": 2, \"uri\": \"http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\"}, {\"id\": 13, \"uri\": \"urn:3gpp:video-orientation\"}], \"server_sources\": [-123]}}"

    /** a participant's frames of [value] under [ssrc] every 20 ms with [level], until the returned stop */
    fun speak(ssrc: Long, value: Int, level: AudioLevel): () -> Unit {
        var running = true
        var sequence = 0
        fun next() {
            if (!running || stopped) return
            val send = srtpSend
            val to = member
            if (send != null && to != null) {
                val packet = RtpPacket(111, sequence and 0xffff, 960L * sequence, ssrc.toInt(), marker(value), extensions = listOf(level.extension()))
                sequence += 1
                send.protectRtp(packet.encode())?.let { socket.send(to, it) }
            }
            loop.schedule(20) { next() }
        }
        loop.post { next() }
        return { loop.post { running = false } }
    }

    /**
     * a participant's vp8 video under [ssrc]: [frames] of 3000 bytes of their number, the first a key frame, 30 a second,
     * turned [rotation] degrees; the packet [withheld] (its index from the first) not sent until the member nacks it,
     * then on [rtxSsrc] with payload type 101
     */
    fun show(ssrc: Long, rtxSsrc: Long, frames: Int, rotation: Int, withheld: Int? = null) {
        val format = Vp8Payload()
        var sequence = 0
        var frame = 0
        val sent = HashMap<Int, RtpPacket>()
        loop.post { shown[ssrc.toInt()] = rtxSsrc.toInt() to sent }
        fun next() {
            if (stopped || frame >= frames) return
            val send = srtpSend
            val to = member
            if (send != null && to != null) {
                frame += 1
                val data = ByteArray(3_000) { frame.toByte() }.also { if (frame == 1) it[0] = 0 else it[0] = 1 }
                val payloads = format.packetize(EncodedFrame(data, frame == 1, frame * 33_333L), 1_100)
                payloads.forEachIndexed { index, payload ->
                    val last = index == payloads.size - 1
                    val extensions = if (last) listOf(RtpExtension(13, byteArrayOf(VideoOrientation.encode(rotation)))) else emptyList()
                    val packet = RtpPacket(100, sequence, frame * 3_000L, ssrc.toInt(), payload, marker = last, extensions = extensions)
                    sent[sequence] = packet
                    if (sequence != withheld) send.protectRtp(packet.encode())?.let { socket.send(to, it) }
                    sequence += 1
                }
            }
            loop.schedule(33) { next() }
        }
        loop.post { next() }
    }

    /** an rtcp packet to the member */
    fun tell(rtcp: ByteArray) = loop.post {
        val to = member ?: return@post
        srtpSend?.protectRtcp(rtcp)?.let { socket.send(to, it) }
    }

    /** a text on the data channel to the member */
    fun say(text: String) = loop.post { sctp?.send(text) }

    fun stop() {
        stopped = true
        loop.post {
            sctp?.close()
            dtls?.close()
            srtpSend?.close()
            srtpReceive?.close()
            socket.close()
        }
    }

    private fun onPacket(from: InetSocketAddress, data: ByteArray) {
        if (stopped) return
        when {
            StunMessage.isStun(data) -> {
                val request = StunMessage.parse(data) ?: return
                if (request.method != StunMessage.BINDING || !request.isRequest) return
                val response = StunMessage(
                    StunMessage.BINDING,
                    StunMessage.SUCCESS,
                    request.transactionId,
                    listOf(StunAttribute(StunMessage.XOR_MAPPED_ADDRESS, StunMessage.encodeXorAddress(from, request.transactionId))),
                )
                socket.send(from, response.encode(pwd.toByteArray(), fingerprint = true))
                member = from
                if (dtls == null) startDtls()
            }
            DtlsTransport.isDtls(data) -> dtls?.receive(data)
            RtpPacket.isRtcp(data) -> {
                val plain = srtpReceive?.unprotectRtcp(data) ?: return
                RtcpPacket.parse(plain).forEach { packet ->
                    feedback += packet
                    if (packet is RtcpPacket.Nack) retransmit(packet)
                }
            }
            else -> {
                if (data.size >= 12) arrivals += ByteBuffer.wrap(data).getInt(8) to (ByteBuffer.wrap(data).getShort(2).toInt() and 0xffff)
                val plain = srtpReceive?.unprotectRtp(data) ?: return
                RtpPacket.parse(plain)?.let { received += it }
            }
        }
    }

    // rfc 4588: the original sequence first, then the payload, on the stream's retransmission ssrc in its own order
    private var rtxSequence = 0

    private fun retransmit(nack: RtcpPacket.Nack) {
        val (rtx, sent) = shown[nack.media] ?: return
        val send = srtpSend ?: return
        val to = member ?: return
        for (seq in nack.sequences) {
            val original = sent[seq] ?: continue
            val payload = byteArrayOf((seq shr 8).toByte(), seq.toByte()) + original.payload
            val packet = RtpPacket(101, rtxSequence, original.timestamp, rtx, payload, original.marker, original.extensions)
            rtxSequence = (rtxSequence + 1) and 0xffff
            send.protectRtp(packet.encode())?.let { socket.send(to, it) }
        }
    }

    private fun startDtls() {
        val transport = DtlsTransport(true, certificate, { expected }, { record -> loop.post { member?.let { socket.send(it, record) } } }, object : DtlsTransport.Listener {
            override fun onConnected(profile: SrtpProfile, keyingMaterial: ByteArray) = loop.post {
                val (send, receive) = SrtpContext.fromKeyingMaterial(profile, keyingMaterial, dtlsClient = true)
                srtpSend = send
                srtpReceive = receive
                secured = true
                val channel = SctpDataChannel(loop, true, { packet -> dtls?.sendData(packet) }, object : SctpDataChannel.Listener {
                    override fun onOpen(label: String) = Unit

                    override fun onMessage(text: String) {
                        messages += text
                    }

                    override fun onClosed() = Unit
                })
                sctp = channel
                channel.start()
            }

            override fun onData(data: ByteArray) = loop.post { sctp?.receive(data) }

            override fun onFailed(reason: String) = Unit
        })
        dtls = transport
        transport.start()
    }

    private companion object {
        const val IP = "203.0.113.10"
        const val PORT = 10_000
    }
}
