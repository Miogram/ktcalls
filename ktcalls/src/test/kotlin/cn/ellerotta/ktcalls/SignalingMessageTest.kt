package cn.ellerotta.ktcalls

import cn.ellerotta.ktcalls.video.VideoState
import kotlin.test.assertEquals
import kotlin.test.assertNull
import org.json.JSONObject
import org.junit.Test

/** the json messages of library version 10.0.0, as tgcalls' reference engine writes and reads them */
class SignalingMessageTest {
    @Test
    fun descriptionsAndCandidatesRoundTrip() {
        val offer = SignalingMessage.Description(true, "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n")
        assertEquals(offer, SignalingMessage.decode(offer.encode()))
        val answer = SignalingMessage.Description(false, "v=0\r\n")
        assertEquals(answer, SignalingMessage.decode(answer.encode()))
        val candidate = SignalingMessage.Candidate("candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host", "0", 0)
        assertEquals(candidate, SignalingMessage.decode(candidate.encode()))
    }

    @Test
    fun theyReadWhatTheReferenceEngineWrites() {
        // json11's dump of tgcalls' objects: keys sorted, numbers as numbers
        assertEquals(SignalingMessage.Description(true, "v=0\r\n"), SignalingMessage.decode("""{"@type": "offer", "sdp": "v=0\r\n"}""".toByteArray()))
        assertEquals(
            SignalingMessage.Candidate("candidate:2 1 udp 1 203.0.113.9 3478 typ relay raddr 0.0.0.0 rport 0", "0", 0),
            SignalingMessage.decode("""{"@type": "candidate", "mid": "0", "mline": 0, "sdp": "candidate:2 1 udp 1 203.0.113.9 3478 typ relay raddr 0.0.0.0 rport 0"}""".toByteArray()),
        )
        assertEquals(
            SignalingMessage.MediaState(muted = true, lowBattery = false, video = VideoState.Inactive),
            SignalingMessage.decode("""{"@type": "MediaState", "lowBattery": false, "muted": true, "screencastState": "inactive", "videoRotation": 0, "videoState": "inactive"}""".toByteArray()),
        )
        // tgcalls reads absent fields as false and inactive
        assertEquals(SignalingMessage.MediaState(muted = false), SignalingMessage.decode("""{"@type":"MediaState"}""".toByteArray()))
    }

    @Test
    fun theCamerasStateIsReadWithAScreenStandingForIt() {
        fun video(json: String) = (SignalingMessage.decode(json.toByteArray()) as SignalingMessage.MediaState).video
        assertEquals(VideoState.Active, video("""{"@type": "MediaState", "muted": false, "videoState": "active", "screencastState": "inactive"}"""))
        assertEquals(VideoState.Suspended, video("""{"@type": "MediaState", "muted": false, "videoState": "suspended"}"""))
        assertEquals(VideoState.Active, video("""{"@type": "MediaState", "muted": false, "videoState": "inactive", "screencastState": "active"}"""))
        assertEquals(VideoState.Inactive, video("""{"@type": "MediaState", "muted": false, "videoState": "sideways"}"""))
        val paused = JSONObject(String(SignalingMessage.MediaState(muted = false, video = VideoState.Suspended).encode()))
        assertEquals("suspended", paused.getString("videoState"))
    }

    @Test
    fun theMediaStateCarriesEveryFieldTheReferenceEngineReads() {
        val json = JSONObject(String(SignalingMessage.MediaState(muted = true).encode()))
        assertEquals("MediaState", json.getString("@type"))
        assertEquals(true, json.getBoolean("muted"))
        assertEquals(false, json.getBoolean("lowBattery"))
        assertEquals("inactive", json.getString("videoState"))
        assertEquals(0, json.getInt("videoRotation"))
        assertEquals("inactive", json.getString("screencastState"))
    }

    @Test
    fun otherKindsAndBrokenJsonAreNotUnderstood() {
        assertNull(SignalingMessage.decode("""{"@type":"InitialSetup","ufrag":"x"}""".toByteArray()))
        assertNull(SignalingMessage.decode("""{"sdp":"v=0"}""".toByteArray()))
        assertNull(SignalingMessage.decode("""{"@type":"candidate","sdp":"x"}""".toByteArray()))
        assertNull(SignalingMessage.decode("not json".toByteArray()))
    }
}
