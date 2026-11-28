package cn.ellerotta.ktcalls.sdp

import cn.ellerotta.ktcalls.ice.IceCandidate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SdpTest {
    // the offer a caller's webrtc peer connection makes in tgcalls' reference engine: the data channel first, then
    // audio track "0" in stream "0", unified plan, max bundle, renomination
    private val webrtcOffer = """
        v=0
        o=- 4611731400430051336 2 IN IP4 127.0.0.1
        s=-
        t=0 0
        a=group:BUNDLE 0 1
        a=extmap-allow-mixed
        a=msid-semantic: WMS 0
        m=application 9 UDP/DTLS/SCTP webrtc-datachannel
        c=IN IP4 0.0.0.0
        a=ice-ufrag:Kq4h
        a=ice-pwd:3pRwqgOe5UBn4X1ZhbCuyx0J
        a=ice-options:trickle renomination
        a=fingerprint:sha-256 5D:7F:84:21:45:39:5C:AD:50:2A:43:A6:C4:B5:5E:67:2E:4D:0A:BC:9F:8D:39:29:06:29:3A:2B:F7:3C:A1:01
        a=setup:actpass
        a=mid:0
        a=sctp-port:5000
        a=max-message-size:262144
        m=audio 9 UDP/TLS/RTP/SAVPF 111 63 9 0 8 13 110 126
        c=IN IP4 0.0.0.0
        a=rtcp:9 IN IP4 0.0.0.0
        a=ice-ufrag:Kq4h
        a=ice-pwd:3pRwqgOe5UBn4X1ZhbCuyx0J
        a=ice-options:trickle renomination
        a=fingerprint:sha-256 5D:7F:84:21:45:39:5C:AD:50:2A:43:A6:C4:B5:5E:67:2E:4D:0A:BC:9F:8D:39:29:06:29:3A:2B:F7:3C:A1:01
        a=setup:actpass
        a=mid:1
        a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level
        a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time
        a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01
        a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid
        a=sendrecv
        a=msid:0 0
        a=rtcp-mux
        a=rtcp-rsize
        a=rtpmap:111 opus/48000/2
        a=rtcp-fb:111 transport-cc
        a=fmtp:111 minptime=10;useinbandfec=1
        a=rtpmap:63 red/48000/2
        a=fmtp:63 111/111
        a=rtpmap:9 G722/8000
        a=rtpmap:0 PCMU/8000
        a=rtpmap:8 PCMA/8000
        a=rtpmap:13 CN/8000
        a=rtpmap:110 telephone-event/48000
        a=rtpmap:126 telephone-event/8000
        a=ssrc:3570614608 cname:4TOk42mSjXCkVIa6
        a=ssrc:3570614608 msid:0 0
        a=candidate:1467250027 1 udp 2122260223 192.168.1.4 46243 typ host generation 0 network-id 1 network-cost 10
        a=candidate:3 1 udp 41885439 reflector-2-ab12cd.reflector 1400 typ relay raddr 0.0.0.0 rport 0 generation 0
    """.trimIndent().replace("\n", "\r\n") + "\r\n"

    private val local = LocalParameters("Ab3d", "x".repeat(24), "AA:BB", 1234567890L, "miogram", 42, 2)

    @Test
    fun theOfficialOfferIsRead() {
        val remote = RemoteDescription.of(SessionDescription.parse(webrtcOffer)!!)!!
        assertEquals("1", remote.audioMid)
        assertEquals(1, remote.audioIndex)
        assertEquals(111, remote.opusPayloadType)
        assertEquals("0", remote.dataMid)
        assertEquals(0, remote.dataIndex)
        assertEquals("Kq4h", remote.ufrag)
        assertEquals("3pRwqgOe5UBn4X1ZhbCuyx0J", remote.password)
        assertEquals("5D:7F:84:21:45:39:5C:AD:50:2A:43:A6:C4:B5:5E:67:2E:4D:0A:BC:9F:8D:39:29:06:29:3A:2B:F7:3C:A1:01", remote.fingerprint)
        assertEquals("actpass", remote.setup)
        assertEquals(3570614608L, remote.ssrc)
        assertEquals("the reflector is left out", 1, remote.candidates.size)
        assertEquals(IceCandidate.Type.Host, remote.candidates[0].type)
    }

    @Test
    fun theAnswerTakesOpusAndTheDataChannelInTheOffersOrder() {
        val offer = SessionDescription.parse(webrtcOffer)!!
        val remote = RemoteDescription.of(offer)!!
        val answer = SdpWriter.answer(offer, remote, local, SdpWriter.answerSetup(remote.setup, null))
        assertTrue(answer.endsWith("\r\n"))
        val parsed = SessionDescription.parse(answer)!!
        assertEquals("0 1", parsed.sessionAttribute("group")!!.removePrefix("BUNDLE "))
        assertEquals(listOf("application", "audio"), parsed.media.map { it.kind })
        val audio = parsed.media[1]
        assertEquals(listOf("111"), audio.formats)
        assertEquals("1", audio.mid)
        assertEquals(listOf("111 opus/48000/2"), audio.values("rtpmap"))
        assertEquals(listOf("111 minptime=10;useinbandfec=1"), audio.values("fmtp"))
        assertEquals("active", audio.attribute("setup"))
        assertTrue(audio.has("rtcp-mux"))
        assertTrue(audio.has("sendrecv"))
        assertTrue(audio.values("ssrc").contains("1234567890 cname:miogram"))
        assertTrue("no header extensions, so the peer sends none", audio.values("extmap").isEmpty())
        val data = parsed.media[0]
        assertEquals("0", data.mid)
        assertEquals(9, data.port)
        assertEquals("5000", data.attribute("sctp-port"))
        // and it reads back as a remote description
        val back = RemoteDescription.of(parsed)!!
        assertEquals("AA:BB", back.fingerprint)
        assertEquals("active", back.setup)
        assertEquals(1234567890L, back.ssrc)
    }

    @Test
    fun videoAndOtherSectionsAreRejected() {
        val withVideo = webrtcOffer.replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0 1 2") +
            "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\nc=IN IP4 0.0.0.0\r\na=mid:2\r\na=rtpmap:96 VP8/90000\r\na=sendrecv\r\n"
        val offer = SessionDescription.parse(withVideo)!!
        val answer = SessionDescription.parse(SdpWriter.answer(offer, RemoteDescription.of(offer)!!, local, "active"))!!
        assertEquals(3, answer.media.size)
        assertTrue(answer.media[2].rejected)
        assertEquals("2", answer.media[2].mid)
        assertEquals("BUNDLE 0 1", answer.sessionAttribute("group"))
    }

    @Test
    fun aSecondAudioSectionThePeerOnlySendsOnIsTakenToReceive() {
        // an older official callee's re-offer: our audio in mid 0 it only receives, its own track in mid 2
        val reoffer = webrtcOffer.replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0 1 2").replace("a=sendrecv", "a=recvonly") +
            "m=audio 9 UDP/TLS/RTP/SAVPF 109\r\nc=IN IP4 0.0.0.0\r\na=mid:2\r\na=sendonly\r\na=rtpmap:109 opus/48000/2\r\na=ssrc:42 cname:x\r\n"
        val offer = SessionDescription.parse(reoffer)!!
        val remote = RemoteDescription.of(offer)!!
        assertEquals(setOf(111, 109), remote.opusPayloadTypes)
        val answer = SessionDescription.parse(SdpWriter.answer(offer, remote, local, "active"))!!
        assertEquals("BUNDLE 0 1 2", answer.sessionAttribute("group"))
        assertTrue("our stream goes where the peer receives", answer.media[1].has("sendonly"))
        assertTrue(answer.media[1].values("ssrc").isNotEmpty())
        assertTrue(answer.media[2].has("recvonly"))
        assertEquals(listOf("109"), answer.media[2].formats)
        assertTrue("one ssrc of ours", answer.media[2].values("ssrc").isEmpty())
    }

    @Test
    fun ourOfferIsOneBundleOfOpusAndData() {
        val offer = SdpWriter.offer(local)
        val parsed = SessionDescription.parse(offer)!!
        assertEquals("BUNDLE 0 1", parsed.sessionAttribute("group"))
        val remote = RemoteDescription.of(parsed)!!
        assertEquals(111, remote.opusPayloadType)
        assertEquals("0", remote.audioMid)
        assertEquals("1", remote.dataMid)
        assertEquals("actpass", remote.setup)
        assertEquals("Ab3d", remote.ufrag)
    }

    @Test
    fun theDtlsRoleOfTheAnswer() {
        assertEquals("active", SdpWriter.answerSetup("actpass", null))
        assertEquals("passive", SdpWriter.answerSetup("active", null))
        assertEquals("active", SdpWriter.answerSetup("passive", null))
        // a re-offer keeps the role the call already has
        assertEquals("passive", SdpWriter.answerSetup("actpass", current = false))
        assertEquals("active", SdpWriter.answerSetup("actpass", current = true))
    }

    @Test
    fun anOfferWithoutOpusOrCredentialsIsNotUsable() {
        assertNull(RemoteDescription.of(SessionDescription.parse(webrtcOffer.replace("opus/48000/2", "opus/16000/1"))!!))
        assertNull(RemoteDescription.of(SessionDescription.parse(webrtcOffer.replace("a=ice-pwd:", "a=x-pwd:"))!!))
        assertNull(SessionDescription.parse("v=0\r\ns=-\r\n"))
        assertNotNull(RemoteDescription.of(SessionDescription.parse(webrtcOffer.replace("\r\n", "\n"))!!))
        assertFalse(SessionDescription.parse(webrtcOffer)!!.media[0].rejected)
    }
}
