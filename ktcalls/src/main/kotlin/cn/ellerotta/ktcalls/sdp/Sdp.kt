package cn.ellerotta.ktcalls.sdp

import cn.ellerotta.ktcalls.ice.IceCandidate

/** one `m=` section: its kind, port, protocol, formats and its `a=` attributes in order (name to value, null for flags) */
class MediaSection(
    val kind: String,
    val port: Int,
    val protocol: String,
    val formats: List<String>,
    val attributes: List<Pair<String, String?>>,
) {
    fun attribute(name: String): String? = attributes.firstOrNull { it.first == name }?.second
    fun values(name: String): List<String> = attributes.filter { it.first == name }.mapNotNull { it.second }
    fun has(name: String): Boolean = attributes.any { it.first == name }
    val mid: String? get() = attribute("mid")
    val rejected: Boolean get() = port == 0
}

/** an sdp (rfc 8866) as far as a webrtc offer or answer needs it: session attributes and the media sections */
class SessionDescription(val sessionAttributes: List<Pair<String, String?>>, val media: List<MediaSection>) {
    fun sessionAttribute(name: String): String? = sessionAttributes.firstOrNull { it.first == name }?.second

    companion object {
        fun parse(text: String): SessionDescription? {
            val session = ArrayList<Pair<String, String?>>()
            val media = ArrayList<MediaSection>()
            var current: Triple<List<String>, ArrayList<Pair<String, String?>>, Unit>? = null
            fun close() {
                val section = current ?: return
                val m = section.first
                media += MediaSection(m[0], m[1].substringBefore('/').toIntOrNull() ?: 0, m[2], m.drop(3), section.second)
                current = null
            }
            for (raw in text.split('\n')) {
                val line = raw.trimEnd('\r')
                if (line.length < 2 || line[1] != '=') continue
                val value = line.substring(2)
                when (line[0]) {
                    'm' -> {
                        close()
                        val parts = value.split(' ').filter { it.isNotEmpty() }
                        if (parts.size < 3) return null
                        current = Triple(parts, ArrayList(), Unit)
                    }
                    'a' -> {
                        val colon = value.indexOf(':')
                        val attribute = if (colon < 0) value to null else value.substring(0, colon) to value.substring(colon + 1)
                        (current?.second ?: session) += attribute
                    }
                }
            }
            close()
            if (media.isEmpty()) return null
            return SessionDescription(session, media)
        }
    }
}

/** an opus audio section of the peer: where it is, its mid, opus' payload type and the peer's direction */
data class AudioSection(val index: Int, val mid: String, val payloadType: Int, val direction: String)

/** what this engine reads of the peer's offer or answer; the first audio section carries our stream */
data class RemoteDescription(
    val audio: List<AudioSection>,
    val dataMid: String?,
    val dataIndex: Int,
    val ufrag: String,
    val password: String,
    /** the sha-256 fingerprint, uppercase with colons */
    val fingerprint: String,
    /** `actpass`, `active` or `passive` */
    val setup: String,
    val ssrc: Long?,
    val candidates: List<IceCandidate>,
) {
    val audioMid: String get() = audio[0].mid
    val audioIndex: Int get() = audio[0].index

    /** the payload type of opus/48000/2 in the first audio section, the one we send with */
    val opusPayloadType: Int get() = audio[0].payloadType

    /** opus' payload types in every audio section, the ones we take */
    val opusPayloadTypes: Set<Int> get() = audio.map { it.payloadType }.toSet()

    companion object {
        /** the voice part of [description]; null when it has no usable opus audio or no ice and dtls parameters */
        fun of(description: SessionDescription): RemoteDescription? {
            val sections = description.media.mapIndexedNotNull { index, section ->
                if (section.kind != "audio" || section.rejected) return@mapIndexedNotNull null
                val payloadType = opusOf(section) ?: return@mapIndexedNotNull null
                AudioSection(index, section.mid ?: index.toString(), payloadType, directionOf(section))
            }
            if (sections.isEmpty()) return null
            val audio = description.media[sections[0].index]
            val dataIndex = description.media.indexOfFirst {
                it.kind == "application" && !it.rejected && it.protocol.endsWith("SCTP") && "webrtc-datachannel" in it.formats
            }
            fun find(name: String) = audio.attribute(name) ?: description.sessionAttribute(name)
            val ufrag = find("ice-ufrag") ?: return null
            val password = find("ice-pwd") ?: return null
            val fingerprint = (audio.values("fingerprint") + listOfNotNull(description.sessionAttribute("fingerprint")))
                .map { it.trim().split(' ', limit = 2) }
                .firstOrNull { it.size == 2 && it[0].equals("sha-256", ignoreCase = true) }?.get(1)?.uppercase() ?: return null
            val ssrc = audio.values("ssrc").firstNotNullOfOrNull { it.substringBefore(' ').toLongOrNull() }
            val candidates = description.media.flatMap { it.values("candidate") }.mapNotNull { IceCandidate.parse("candidate:$it") }
            return RemoteDescription(
                audio = sections,
                dataMid = if (dataIndex >= 0) description.media[dataIndex].mid ?: dataIndex.toString() else null,
                dataIndex = dataIndex,
                ufrag = ufrag,
                password = password,
                fingerprint = fingerprint,
                setup = find("setup") ?: "actpass",
                ssrc = ssrc,
                candidates = candidates,
            )
        }

        private fun directionOf(section: MediaSection): String =
            listOf("sendrecv", "sendonly", "recvonly", "inactive").firstOrNull { section.has(it) } ?: "sendrecv"

        private fun opusOf(section: MediaSection): Int? = section.values("rtpmap").firstNotNullOfOrNull { map ->
            val pt = map.substringBefore(' ').toIntOrNull() ?: return@firstNotNullOfOrNull null
            val codec = map.substringAfter(' ')
            if (codec.equals("opus/48000/2", ignoreCase = true) && pt.toString() in section.formats) pt else null
        }
    }
}

/** our side of a description: ice credentials, the dtls fingerprint, our audio ssrc and cname */
data class LocalParameters(
    val ufrag: String,
    val password: String,
    val fingerprint: String,
    val ssrc: Long,
    val cname: String,
    val sessionId: Long,
    val version: Int,
)

/**
 * the descriptions this engine writes: an offer of one opus audio section (pt 111, fec) and a data channel section in
 * one bundle, or an answer to the peer's offer, in its order, that takes each opus audio section with the peer's
 * payload type and the direction mirrored (our stream in the first, the others receive only: an older official
 * callee sends on a second audio section after a re-offer), takes its data channel and rejects the rest (video) with
 * port 0
 */
object SdpWriter {
    const val OPUS_PAYLOAD_TYPE = 111
    const val SCTP_PORT = 5000

    fun offer(local: LocalParameters): String = buildString {
        header(local, listOf("0", "1"))
        audio(local, mid = "0", payloadType = OPUS_PAYLOAD_TYPE, setup = "actpass", direction = "sendrecv", ours = true)
        data(local, mid = "1", setup = "actpass")
    }

    /** our answer; [setup] is `active` or `passive` (see [answerSetup]) */
    fun answer(offer: SessionDescription, remote: RemoteDescription, local: LocalParameters, setup: String): String = buildString {
        // the bundle in the offer's order, the tagged section first
        val accepted = remote.audio.map { it.mid } + listOfNotNull(remote.dataMid)
        val grouped = offer.sessionAttribute("group")?.split(' ')?.drop(1)?.filter { it in accepted }.orEmpty()
        header(local, grouped.ifEmpty { offer.media.mapNotNull { it.mid }.filter { it in accepted } })
        offer.media.forEachIndexed { index, section ->
            val audio = remote.audio.firstOrNull { it.index == index }
            when {
                audio != null && index == remote.audioIndex -> audio(local, audio.mid, audio.payloadType, setup, mirror(audio.direction), ours = true)
                audio != null -> audio(local, audio.mid, audio.payloadType, setup, receiveOnly(audio.direction), ours = false)
                index == remote.dataIndex -> data(local, remote.dataMid!!, setup)
                else -> {
                    line("m=${section.kind} 0 ${section.protocol} ${section.formats.firstOrNull() ?: "0"}")
                    line("c=IN IP4 0.0.0.0")
                    section.mid?.let { line("a=mid:$it") }
                }
            }
        }
    }

    /** the dtls role of our answer: the client when the offer leaves it to us, else the other one */
    fun answerSetup(offerSetup: String, current: Boolean?): String = when {
        current != null -> if (current) "active" else "passive"
        offerSetup == "active" -> "passive"
        else -> "active"
    }

    private fun mirror(direction: String) = when (direction) {
        "sendonly" -> "recvonly"
        "recvonly" -> "sendonly"
        else -> direction
    }

    private fun receiveOnly(direction: String) = if (direction == "sendrecv" || direction == "sendonly") "recvonly" else "inactive"

    private fun StringBuilder.line(text: String) {
        append(text).append("\r\n")
    }

    private fun StringBuilder.header(local: LocalParameters, bundle: List<String>) {
        line("v=0")
        line("o=- ${local.sessionId} ${local.version} IN IP4 127.0.0.1")
        line("s=-")
        line("t=0 0")
        line("a=group:BUNDLE ${bundle.joinToString(" ")}")
        line("a=msid-semantic: WMS 0")
    }

    private fun StringBuilder.transport(local: LocalParameters, setup: String) {
        line("c=IN IP4 0.0.0.0")
        line("a=ice-ufrag:${local.ufrag}")
        line("a=ice-pwd:${local.password}")
        line("a=ice-options:trickle")
        line("a=fingerprint:sha-256 ${local.fingerprint}")
        line("a=setup:$setup")
    }

    private fun StringBuilder.audio(local: LocalParameters, mid: String, payloadType: Int, setup: String, direction: String, ours: Boolean) {
        line("m=audio 9 UDP/TLS/RTP/SAVPF $payloadType")
        transport(local, setup)
        line("a=rtcp:9 IN IP4 0.0.0.0")
        line("a=mid:$mid")
        line("a=$direction")
        if (ours) line("a=msid:0 0")
        line("a=rtcp-mux")
        line("a=rtcp-rsize")
        line("a=rtpmap:$payloadType opus/48000/2")
        line("a=fmtp:$payloadType minptime=10;useinbandfec=1")
        if (ours) {
            line("a=ssrc:${local.ssrc} cname:${local.cname}")
            line("a=ssrc:${local.ssrc} msid:0 0")
        }
    }

    private fun StringBuilder.data(local: LocalParameters, mid: String, setup: String) {
        line("m=application 9 UDP/DTLS/SCTP webrtc-datachannel")
        transport(local, setup)
        line("a=mid:$mid")
        line("a=sctp-port:$SCTP_PORT")
        line("a=max-message-size:262144")
    }
}
