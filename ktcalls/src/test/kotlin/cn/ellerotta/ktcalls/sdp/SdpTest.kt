package cn.ellerotta.ktcalls.sdp

import cn.ellerotta.ktcalls.ice.IceCandidate
import cn.ellerotta.ktcalls.video.VideoCodec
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

    // the video section tgcalls' reference engine adds by AddTrack once the camera is on: vp8 and rtx, h.264 in three
    // profiles and modes, h.265, the orientation extension among others
    private val videoSection = """
        m=video 9 UDP/TLS/RTP/SAVPF 96 97 102 103 127 125 35
        c=IN IP4 0.0.0.0
        a=rtcp:9 IN IP4 0.0.0.0
        a=ice-ufrag:Kq4h
        a=ice-pwd:3pRwqgOe5UBn4X1ZhbCuyx0J
        a=fingerprint:sha-256 5D:7F:84:21:45:39:5C:AD:50:2A:43:A6:C4:B5:5E:67:2E:4D:0A:BC:9F:8D:39:29:06:29:3A:2B:F7:3C:A1:01
        a=setup:actpass
        a=mid:2
        a=extmap:14 urn:ietf:params:rtp-hdrext:toffset
        a=extmap:13 urn:3gpp:video-orientation
        a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01
        a=sendrecv
        a=msid:0 1
        a=rtcp-mux
        a=rtcp-rsize
        a=rtpmap:96 VP8/90000
        a=rtcp-fb:96 goog-remb
        a=rtcp-fb:96 transport-cc
        a=rtcp-fb:96 nack pli
        a=rtpmap:97 rtx/90000
        a=fmtp:97 apt=96
        a=rtpmap:102 H264/90000
        a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f
        a=rtpmap:103 rtx/90000
        a=fmtp:103 apt=102
        a=rtpmap:127 H264/90000
        a=fmtp:127 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f
        a=rtpmap:125 H264/90000
        a=fmtp:125 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640c1f
        a=rtpmap:35 H265/90000
        a=ssrc-group:FID 1111 2222
        a=ssrc:1111 cname:4TOk42mSjXCkVIa6
        a=ssrc:1111 msid:0 1
        a=ssrc:2222 cname:4TOk42mSjXCkVIa6
    """.trimIndent().replace("\n", "\r\n") + "\r\n"

    private fun videoOffer(direction: String = "sendrecv") = SessionDescription.parse(
        webrtcOffer.replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0 1 2") + videoSection.replace("a=sendrecv", "a=$direction"),
    )!!

    @Test
    fun aPeersVideoSectionIsReadForTheCodecsWeTake() {
        val video = RemoteDescription.of(videoOffer())!!.video.single()
        assertEquals("2", video.mid)
        assertEquals(2, video.index)
        assertEquals("sendrecv", video.direction)
        // h.264 constrained baseline in mode 1 first, then vp8; mode 0, high profile, rtx and h.265 left
        assertEquals(listOf(127 to VideoCodec.H264, 96 to VideoCodec.VP8), video.formats.map { it.payloadType to it.codec })
        assertEquals("level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f", video.formats[0].fmtp)
        assertEquals(13, video.orientationId)
        assertEquals(1111L, video.ssrc)
    }

    @Test
    fun withTheCameraOffTheVideoIsTakenToReceive() {
        val offer = videoOffer()
        val answer = SessionDescription.parse(SdpWriter.answer(offer, RemoteDescription.of(offer)!!, local, "active"))!!
        assertEquals("BUNDLE 0 1 2", answer.sessionAttribute("group"))
        val video = answer.media[2]
        assertEquals(9, video.port)
        assertEquals("2", video.mid)
        assertEquals(listOf("127", "96"), video.formats)
        assertTrue(video.has("recvonly"))
        assertEquals(listOf("13 urn:3gpp:video-orientation"), video.values("extmap"))
        assertEquals(listOf("127 ccm fir", "127 nack", "127 nack pli", "96 ccm fir", "96 nack", "96 nack pli"), video.values("rtcp-fb"))
        assertTrue("no rtx, so the peer resends on its own ssrc", video.values("rtpmap").none { "rtx" in it })
        assertTrue(video.values("ssrc").isEmpty())
        assertEquals("active", video.attribute("setup"))
    }

    @Test
    fun withTheCameraOnOurVideoGoesOnTheSectionThePeerTakesVideoOn() {
        val camera = local.copy(videoSsrc = 777L)
        val offer = videoOffer()
        val remote = RemoteDescription.of(offer)!!
        assertEquals("2", SdpWriter.videoSendMid(remote, current = null, wanted = true))
        assertNull(SdpWriter.videoSendMid(remote, current = null, wanted = false))
        val answer = SessionDescription.parse(SdpWriter.answer(offer, remote, camera, "active", videoSendMid = "2"))!!
        val video = answer.media[2]
        assertTrue(video.has("sendrecv"))
        assertEquals("0 1", video.attribute("msid"))
        assertEquals(listOf("777 cname:miogram", "777 msid:0 1"), video.values("ssrc"))
        assertEquals(listOf(Line.Video("2", remote.video[0].formats, 13, send = true)), SdpWriter.answeredLines(offer, remote, "2").filterIsInstance<Line.Video>())
        // a peer that only receives there gets our video send only; one that only sends cannot take ours
        val receiving = videoOffer("recvonly")
        val toReceiving = SessionDescription.parse(SdpWriter.answer(receiving, RemoteDescription.of(receiving)!!, camera, "active", videoSendMid = "2"))!!
        assertTrue(toReceiving.media[2].has("sendonly"))
        val sending = videoOffer("sendonly")
        assertNull(SdpWriter.videoSendMid(RemoteDescription.of(sending)!!, current = "2", wanted = true))
        val toSending = SessionDescription.parse(SdpWriter.answer(sending, RemoteDescription.of(sending)!!, camera, "active"))!!
        assertTrue(toSending.media[2].has("recvonly"))
    }

    @Test
    fun otherSectionsAreRejected() {
        val withText = webrtcOffer.replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0 1 2") +
            "m=text 9 UDP/TLS/RTP/SAVPF 98\r\nc=IN IP4 0.0.0.0\r\na=mid:2\r\na=rtpmap:98 t140/1000\r\na=sendrecv\r\n"
        val offer = SessionDescription.parse(withText)!!
        val answer = SessionDescription.parse(SdpWriter.answer(offer, RemoteDescription.of(offer)!!, local, "active"))!!
        assertEquals(3, answer.media.size)
        assertTrue(answer.media[2].rejected)
        assertEquals("2", answer.media[2].mid)
        assertEquals("BUNDLE 0 1", answer.sessionAttribute("group"))
        // a video section without a codec we take is refused too
        val h265Only = SessionDescription.parse(
            webrtcOffer.replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0 1 2") + "m=video 9 UDP/TLS/RTP/SAVPF 35\r\nc=IN IP4 0.0.0.0\r\na=mid:2\r\na=rtpmap:35 H265/90000\r\na=sendrecv\r\n",
        )!!
        assertTrue(SessionDescription.parse(SdpWriter.answer(h265Only, RemoteDescription.of(h265Only)!!, local, "active"))!!.media[2].rejected)
    }

    @Test
    fun ourVideoOfferAndTheLinesItsAnswerAgrees() {
        val lines = SdpWriter.initialLines(video = true)
        val offer = SessionDescription.parse(SdpWriter.offer(local.copy(videoSsrc = 777L), lines))!!
        assertEquals("BUNDLE 0 1 2", offer.sessionAttribute("group"))
        val video = RemoteDescription.of(offer)!!.video.single()
        assertEquals(listOf(100 to VideoCodec.H264, 96 to VideoCodec.VP8), video.formats.map { it.payloadType to it.codec })
        assertEquals("sendrecv", video.direction)
        assertEquals(3, video.orientationId)
        assertEquals(777L, video.ssrc)
        // the peer answers taking our video to receive, vp8 only
        val peer = LocalParameters("Zz9y", "y".repeat(24), "CC:DD", 42L, "peer", 7, 1)
        val answer = SessionDescription.parse(SdpWriter.answer(offer, RemoteDescription.of(offer)!!, peer, "active").replace("a=rtpmap:100 H264/90000\r\n", "").replace(" 100 96", " 96"))!!
        val agreed = SdpWriter.agreedLines(lines, answer)
        assertEquals(Line.Video("2", listOf(SdpWriter.VIDEO_FORMATS[1]), 3, send = true), agreed[2])
        // a re-offer writes the agreed lines again, our camera off: the section stays, receive only
        val again = SessionDescription.parse(SdpWriter.offer(local, agreed.map { if (it is Line.Video) it.copy(send = false) else it }))!!
        assertEquals(listOf("0", "1", "2"), again.media.map { it.mid })
        assertTrue(again.media[2].has("recvonly"))
        assertEquals(listOf("96"), again.media[2].formats)
        // a peer that rejects the section, or will not receive on it, leaves our camera on none
        val rejected = SessionDescription.parse(SdpWriter.answer(offer, RemoteDescription.of(offer)!!, peer, "active").replace("m=video 9 ", "m=video 0 "))!!
        assertEquals(Line.Rejected("2", "video", "UDP/TLS/RTP/SAVPF", "100"), SdpWriter.agreedLines(lines, rejected)[2])
        val inactive = SessionDescription.parse(SdpWriter.answer(offer, RemoteDescription.of(offer)!!, peer, "active").replace("a=recvonly", "a=inactive"))!!
        assertFalse((SdpWriter.agreedLines(lines, inactive)[2] as Line.Video).send)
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
