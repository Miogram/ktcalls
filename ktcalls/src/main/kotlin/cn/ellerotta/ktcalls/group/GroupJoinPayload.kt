package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.ice.IceCandidate
import cn.ellerotta.ktcalls.video.VideoOrientation
import org.json.JSONObject
import java.net.InetSocketAddress

/** a dtls fingerprint of the sfu's transport, its `setup` saying which side starts the handshake */
internal data class GroupFingerprint(val hash: String, val fingerprint: String, val setup: String)

/** what `updateGroupCallConnection` says: the sfu's ice and dtls parameters, or a stream without webrtc */
internal sealed interface GroupAnswer {
    data class Rtc(
        val ufrag: String,
        val pwd: String,
        val fingerprints: List<GroupFingerprint>,
        val candidates: List<IceCandidate>,
        val video: GroupVideoParams? = null,
    ) : GroupAnswer {
        /** the sha-256 fingerprint the sfu's certificate must have */
        val fingerprint: GroupFingerprint get() = fingerprints.first { it.hash.equals("sha-256", ignoreCase = true) }
    }

    data class Stream(val rtmp: Boolean) : GroupAnswer
}

/** the json of a group call's media parameters as tgcalls writes and reads them */
internal object GroupJoinPayload {
    /**
     * the params of `phone.joinGroupCall` byte for byte as tgcalls' json11 writes them: keys sorted, `", "` and `": "`
     * between items, ssrcs as signed int32s and our dtls side always passive; our video's [ssrcGroups] when there are any
     */
    fun serialize(ssrc: Long, ufrag: String, pwd: String, fingerprint: String, ssrcGroups: List<SsrcGroup> = emptyList()): String = buildString {
        append("{\"fingerprints\": [{\"fingerprint\": ").append(quote(fingerprint))
        append(", \"hash\": \"sha-256\", \"setup\": \"passive\"}], \"pwd\": ").append(quote(pwd))
        append(", \"ssrc\": ").append(ssrc.toInt())
        if (ssrcGroups.isNotEmpty()) {
            append(", \"ssrc-groups\": [")
            ssrcGroups.forEachIndexed { index, group ->
                if (index > 0) append(", ")
                append("{\"semantics\": ").append(quote(group.semantics)).append(", \"sources\": [")
                append(group.ssrcs.joinToString(", ") { it.toInt().toString() }).append("]}")
            }
            append(']')
        }
        append(", \"ufrag\": ").append(quote(ufrag)).append('}')
    }

    /**
     * the params of `updateGroupCallConnection`; null when they are not understood or have no sha-256 fingerprint.
     * candidates other than udp of component 1 with an ip literal are left out; the `video` part when there is one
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
        return GroupAnswer.Rtc(ufrag, pwd, parsed, list, json.optJSONObject("video")?.let(::video))
    }

    // the sfu's endpoint for us, its payload types (a retransmission one with the `apt` it carries, as a string or a number) and extensions
    private fun video(json: JSONObject): GroupVideoParams {
        val types = json.optJSONArray("payload-types")
        val payloadTypes = (0 until (types?.length() ?: 0)).mapNotNull { i ->
            val item = types?.optJSONObject(i) ?: return@mapNotNull null
            if (!item.has("id")) return@mapNotNull null
            val apt = item.optJSONObject("parameters")?.opt("apt")?.toString()?.toIntOrNull()
            GroupPayloadType(item.optInt("id"), item.optString("name"), apt.takeIf { item.optString("name").equals("rtx", ignoreCase = true) })
        }
        val extensions = json.optJSONArray("rtp-hdrexts")
        val orientation = (0 until (extensions?.length() ?: 0)).firstNotNullOfOrNull { i ->
            extensions?.optJSONObject(i)?.takeIf { it.optString("uri") == VideoOrientation.URI && it.has("id") }?.optInt("id")
        }
        return GroupVideoParams(json.optString("endpoint"), payloadTypes, orientation)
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

    /** [text] as a json string, escaped as json11 does: control characters, quotes, backslashes and the two line separators */
    fun quote(text: String): String = buildString {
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
