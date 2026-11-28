package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.dtls.DtlsCertificate
import cn.ellerotta.ktcalls.dtls.DtlsTransport
import cn.ellerotta.ktcalls.net.EventLoop
import cn.ellerotta.ktcalls.net.FakeInternet
import cn.ellerotta.ktcalls.net.FakeInternet.Companion.ip
import cn.ellerotta.ktcalls.rtp.AudioLevel
import cn.ellerotta.ktcalls.rtp.RtpPacket
import cn.ellerotta.ktcalls.srtp.SrtpContext
import cn.ellerotta.ktcalls.srtp.SrtpProfile
import cn.ellerotta.ktcalls.stun.StunAttribute
import cn.ellerotta.ktcalls.stun.StunMessage
import org.json.JSONObject
import java.net.InetSocketAddress
import java.util.Collections

/**
 * telegram's sfu as a group call sees it, on [loop]: ice-lite (it only answers binding requests, with its password's
 * integrity, and never checks them), the dtls client with its own certificate checking the fingerprint of the
 * [joinPayload], srtp both ways. [answer] is what `updateGroupCallConnection` would carry, [speak] sends a
 * participant's audio, [received] is what came from the member
 */
class FakeSfu(internet: FakeInternet, private val loop: EventLoop, joinPayload: String) {
    val ufrag = "4f9a2c1e7b3d50"
    val pwd = "1q2w3e4r5t6y7u8i9o0p1a2s"
    val received: MutableList<RtpPacket> = Collections.synchronizedList(ArrayList())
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
    @Volatile private var stopped = false

    /** the sfu's answer with strings everywhere, as telegram sends it; [fingerprint] for a wrong one */
    fun answer(fingerprint: String = certificate.fingerprint): String =
        "{\"transport\": {\"candidates\": [" +
            "{\"generation\": \"0\", \"component\": \"1\", \"protocol\": \"udp\", \"port\": \"$PORT\", \"ip\": \"$IP\", \"foundation\": \"1\", \"id\": \"6c0b1e2f3a\", \"priority\": \"2130706431\", \"type\": \"host\", \"network\": \"0\"}, " +
            "{\"generation\": \"0\", \"component\": \"1\", \"protocol\": \"tcp\", \"port\": \"443\", \"ip\": \"$IP\", \"foundation\": \"2\", \"id\": \"6c0b1e2f3b\", \"priority\": \"1694498815\", \"type\": \"host\", \"network\": \"0\", \"tcptype\": \"passive\"}" +
            "], \"xmlns\": \"urn:xmpp:jingle:transports:ice-udp:1\", \"ufrag\": \"$ufrag\", \"rtcp-mux\": true, \"pwd\": \"$pwd\", " +
            "\"fingerprints\": [{\"fingerprint\": \"$fingerprint\", \"setup\": \"active\", \"hash\": \"sha-256\"}]}, " +
            "\"video\": {\"endpoint\": \"0a1b2c\", \"payload-types\": [{\"id\": 100, \"name\": \"VP8\", \"clockrate\": 90000, \"channels\": 0}], \"rtp-hdrexts\": [{\"id\": 2, \"uri\": \"http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\"}], \"server_sources\": [-123]}}"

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

    fun stop() {
        stopped = true
        loop.post {
            dtls?.close()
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
            else -> {
                val plain = srtpReceive?.unprotectRtp(data) ?: return
                RtpPacket.parse(plain)?.let { received += it }
            }
        }
    }

    private fun startDtls() {
        val transport = DtlsTransport(true, certificate, { expected }, { record -> loop.post { member?.let { socket.send(it, record) } } }, object : DtlsTransport.Listener {
            override fun onConnected(profile: SrtpProfile, keyingMaterial: ByteArray) = loop.post {
                val (send, receive) = SrtpContext.fromKeyingMaterial(profile, keyingMaterial, dtlsClient = true)
                srtpSend = send
                srtpReceive = receive
                secured = true
            }

            override fun onData(data: ByteArray) = Unit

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
