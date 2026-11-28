package cn.ellerotta.ktcalls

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

    /** whether the microphone is off and the battery low, `{"@type":"MediaState",…}`; video stays inactive in a voice call */
    data class MediaState(val muted: Boolean, val lowBattery: Boolean = false, val videoActive: Boolean = false) : SignalingMessage

    fun encode(): ByteArray {
        val json = JSONObject()
        when (this) {
            is Description -> json.put(TYPE, if (offer) "offer" else "answer").put("sdp", sdp)
            is Candidate -> json.put(TYPE, "candidate").put("sdp", sdp).put("mid", mid).put("mline", mline)
            is MediaState -> json.put(TYPE, "MediaState")
                .put("muted", muted)
                .put("lowBattery", lowBattery)
                .put("videoState", if (videoActive) "active" else "inactive")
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
                    videoActive = json.optString("videoState") == "active",
                )
                else -> null
            }
        } catch (_: JSONException) {
            null
        }
    }
}
