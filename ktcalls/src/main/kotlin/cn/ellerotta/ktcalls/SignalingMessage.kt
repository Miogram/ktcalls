package cn.ellerotta.ktcalls

import cn.ellerotta.ktcalls.video.VideoState
import org.json.JSONException
import org.json.JSONObject

/**
 * the json messages of library version 10.0.0: session descriptions and ice candidates go over the encrypted signaling,
 * the media state over the data channel "data". each is an object with its kind in `@type`
 */
sealed interface SignalingMessage {
    /** an sdp offer or answer, `{"@type":"offer"|"answer","sdp":…}` */
    data class Description(val offer: Boolean, val sdp: String) : SignalingMessage

    /** a candidate line without its `a=`, `{"@type":"candidate","sdp":…,"mid":…,"mline":…}` */
    data class Candidate(val sdp: String, val mid: String, val mline: Int) : SignalingMessage

    /**
     * whether the microphone is off and the battery low, and the camera's state, `{"@type":"MediaState",…}`; the
     * rotation stays 0, the frames carry theirs in the video orientation extension
     */
    data class MediaState(val muted: Boolean, val lowBattery: Boolean = false, val video: VideoState = VideoState.Inactive) : SignalingMessage

    fun encode(): ByteArray {
        val json = JSONObject()
        when (this) {
            is Description -> json.put(TYPE, if (offer) "offer" else "answer").put("sdp", sdp)
            is Candidate -> json.put(TYPE, "candidate").put("sdp", sdp).put("mid", mid).put("mline", mline)
            is MediaState -> json.put(TYPE, "MediaState")
                .put("muted", muted)
                .put("lowBattery", lowBattery)
                .put("videoState", video.json)
                .put("videoRotation", 0)
                .put("screencastState", "inactive")
        }
        return json.toString().toByteArray(Charsets.UTF_8)
    }

    companion object {
        private const val TYPE = "@type"

        /** the message in [bytes], null for one of another kind or not well formed */
        fun decode(bytes: ByteArray): SignalingMessage? = try {
            val json = JSONObject(String(bytes, Charsets.UTF_8))
            when (json.optString(TYPE)) {
                "offer" -> Description(true, json.getString("sdp"))
                "answer" -> Description(false, json.getString("sdp"))
                "candidate" -> Candidate(json.getString("sdp"), json.getString("mid"), json.getInt("mline"))
                "MediaState" -> MediaState(
                    muted = json.optBoolean("muted", false),
                    lowBattery = json.optBoolean("lowBattery", false),
                    // a screen shared goes out as the camera does, and stands for it
                    video = VideoState.of(json.optString("screencastState")).takeIf { it != VideoState.Inactive } ?: VideoState.of(json.optString("videoState")),
                )
                else -> null
            }
        } catch (_: JSONException) {
            null
        }
    }
}
