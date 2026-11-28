package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.ice.IceCandidate
import org.json.JSONObject
import java.net.InetSocketAddress

/** a dtls fingerprint of the sfu's transport, its `setup` saying which side starts the handshake */
internal data class GroupFingerprint(val hash: String, val fingerprint: String, val setup: String)

/** what `updateGroupCallConnection` says: the sfu's ice and dtls parameters, or a stream without webrtc */
internal sealed interface GroupAnswer {
    data class Rtc(val ufrag: String, val pwd: String, val fingerprints: List<GroupFingerprint>, val candidates: List<IceCandidate>) : GroupAnswer {
        /** the sha-256 fingerprint the sfu's certificate must have */
        val fingerprint: GroupFingerprint get() = fingerprints.first { it.hash.equals("sha-256", ignoreCase = true) }
    }

    data class Stream(val rtmp: Boolean) : GroupAnswer
}

/** the json of a group call's media parameters as tgcalls writes and reads them */
internal object GroupJoinPayload {
    /**
     * the params of `phone.joinGroupCall` byte for byte as tgcalls' json11 writes them: keys sorted, `", "` and `": "`
     * between items, the ssrc as a signed int32 and our dtls side always passive
     */
    fun serialize(ssrc: Long, ufrag: String, pwd: String, fingerprint: String): String = buildString {
        append("{\"fingerprints\": [{\"fingerprint\": ").append(quote(fingerprint))
        append(", \"hash\": \"sha-256\", \"setup\": \"passive\"}], \"pwd\": ").append(quote(pwd))
        append(", \"ssrc\": ").append(ssrc.toInt())
        append(", \"ufrag\": ").append(quote(ufrag)).append('}')
    }

    /**
     * the params of `updateGroupCallConnection`; null when they are not understood or have no sha-256 fingerprint.
     * candidates other than udp of component 1 with an ip literal are left out
     */
    fun parse(params: String): GroupAnswer? {
        val json = runCatching { JSONObject(params) }.getOrNull() ?: return null
        if (json.optBoolean("stream", false)) return GroupAnswer.Stream(json.optBoolean("rtmp", false))
        val transport = json.optJSONObject("transport") ?: return null
        val ufrag = transport.optString("ufrag").ifEmpty { return null }
        val pwd = transport.optString("pwd").ifEmpty { return null }
        val fingerprints = transport.optJSONArray("fingerprints") ?: return null
        val parsed = (0 until fingerprints.length()).mapNotNull { i ->
            val item = fingerprints.optJSONObject(i) ?: return@mapNotNull null
            GroupFingerprint(item.optString("hash"), item.optString("fingerprint").ifEmpty { return@mapNotNull null }, item.optString("setup"))
        }
        if (parsed.none { it.hash.equals("sha-256", ignoreCase = true) }) return null
        val candidates = transport.optJSONArray("candidates")
        val list = (0 until (candidates?.length() ?: 0)).mapNotNull { i -> candidates?.optJSONObject(i)?.let(::candidate) }
        return GroupAnswer.Rtc(ufrag, pwd, parsed, list)
    }

    // every field a string, as the sfu sends them
    private fun candidate(json: JSONObject): IceCandidate? {
        if (!json.optString("protocol").equals("udp", ignoreCase = true) || json.optString("component", "1") != "1") return null
        val ip = IceCandidate.literal(json.optString("ip")) ?: return null
        val port = json.optString("port").toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        val type = IceCandidate.Type.entries.firstOrNull { it.sdp == json.optString("type") } ?: return null
        val priority = json.optString("priority").toLongOrNull() ?: return null
        val relatedIp = IceCandidate.literal(json.optString("rel-addr"))
        val relatedPort = json.optString("rel-port").toIntOrNull()
        val related = if (relatedIp != null && relatedPort != null) InetSocketAddress(relatedIp, relatedPort) else null
        return IceCandidate(json.optString("foundation"), priority, InetSocketAddress(ip, port), type, related)
    }

    // json11's escaping: control characters, quotes, backslashes and the two line separators
    private fun quote(text: String): String = buildString {
        append('"')
        for (ch in text) {
            when {
                ch == '\\' -> append("\\\\")
                ch == '"' -> append("\\\"")
                ch == '\b' -> append("\\b")
                ch == '\u000c' -> append("\\f")
                ch == '\n' -> append("\\n")
                ch == '\r' -> append("\\r")
                ch == '\t' -> append("\\t")
                ch.code <= 0x1f || ch == '\u2028' || ch == '\u2029' -> append("\\u%04x".format(ch.code))
                else -> append(ch)
            }
        }
        append('"')
    }
}
