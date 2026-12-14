package cn.ellerotta.ktcalls.sdp

import cn.ellerotta.ktcalls.ice.IceCandidate
import cn.ellerotta.ktcalls.video.VideoCodec
import cn.ellerotta.ktcalls.video.VideoOrientation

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

/** a video codec in a description: its payload type and its fmtp line's parameters */
data class VideoFormat(val payloadType: Int, val codec: VideoCodec, val fmtp: String?)

/**
 * a video section of the peer: where it is, its mid, the peer's direction, the codecs of it this engine takes (h.264
 * first, then vp8), the video orientation extension's id and the peer's ssrc when it sends
 */
data class VideoSection(val index: Int, val mid: String, val direction: String, val formats: List<VideoFormat>, val orientationId: Int?, val ssrc: Long?) {
    /** whether the peer takes video on it */
    val peerReceives: Boolean get() = direction == "sendrecv" || direction == "recvonly"
}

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
    val video: List<VideoSection> = emptyList(),
) {
    val audioMid: String get() = audio[0].mid
    val audioIndex: Int get() = audio[0].index

    /** the payload type of opus/48000/2 in the first audio section, the one we send with */
    val opusPayloadType: Int get() = audio[0].payloadType

    /** opus' payload types in every audio section, the ones we take */
    val opusPayloadTypes: Set<Int> get() = audio.map { it.payloadType }.toSet()

    companion object {
        /** the voice and video parts of [description]; null when it has no usable opus audio or no ice and dtls parameters */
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
                video = description.media.mapIndexedNotNull { index, section ->
                    if (section.kind != "video" || section.rejected) return@mapIndexedNotNull null
                    VideoSection(
                        index = index,
                        mid = section.mid ?: index.toString(),
                        direction = directionOf(section),
                        formats = videoFormatsOf(section),
                        orientationId = orientationIdOf(section),
                        ssrc = section.values("ssrc").firstNotNullOfOrNull { it.substringBefore(' ').toLongOrNull() },
                    )
                },
            )
        }

        /**
         * the codecs of a video section this engine takes, h.264 first, then vp8, one payload type each: vp8, and h.264
         * in packetization mode 1 in the baseline profiles (profile_idc 0x42), which every platform encoder makes
         */
        fun videoFormatsOf(section: MediaSection): List<VideoFormat> {
            val fmtps = section.values("fmtp").associate { it.substringBefore(' ') to it.substringAfter(' ', "") }
            val offered = section.values("rtpmap").mapNotNull { map ->
                val pt = map.substringBefore(' ').toIntOrNull() ?: return@mapNotNull null
                val parts = map.substringAfter(' ').split('/')
                val codec = VideoCodec.of(parts[0]) ?: return@mapNotNull null
                if (parts.getOrNull(1) != VideoCodec.CLOCK_RATE.toString() || pt.toString() !in section.formats) return@mapNotNull null
                VideoFormat(pt, codec, fmtps[pt.toString()]?.takeIf { it.isNotEmpty() })
            }
            val h264 = offered.firstOrNull { it.codec == VideoCodec.H264 && h264Usable(it.fmtp) }
            val vp8 = offered.firstOrNull { it.codec == VideoCodec.VP8 }
            return listOfNotNull(h264, vp8)
        }

        internal fun orientationIdOf(section: MediaSection): Int? = section.values("extmap").firstNotNullOfOrNull { map ->
            val parts = map.split(' ')
            if (parts.size >= 2 && parts[1] == VideoOrientation.URI) parts[0].substringBefore('/').toIntOrNull() else null
        }

        internal fun directionOf(section: MediaSection): String =
            listOf("sendrecv", "sendonly", "recvonly", "inactive").firstOrNull { section.has(it) } ?: "sendrecv"

        private fun h264Usable(fmtp: String?): Boolean {
            val parameters = fmtp.orEmpty().split(';').associate { it.trim().substringBefore('=').lowercase() to it.trim().substringAfter('=', "") }
            if (parameters["packetization-mode"] != "1") return false
            val profile = parameters["profile-level-id"] ?: return true
            return profile.length == 6 && profile.substring(0, 2).equals("42", ignoreCase = true)
        }

        private fun opusOf(section: MediaSection): Int? = section.values("rtpmap").firstNotNullOfOrNull { map ->
            val pt = map.substringBefore(' ').toIntOrNull() ?: return@firstNotNullOfOrNull null
            val codec = map.substringAfter(' ')
            if (codec.equals("opus/48000/2", ignoreCase = true) && pt.toString() in section.formats) pt else null
        }
    }
}

/** our side of a description: ice credentials, the dtls fingerprint, our audio and video ssrcs and cname */
data class LocalParameters(
    val ufrag: String,
    val password: String,
    val fingerprint: String,
    val ssrc: Long,
    val cname: String,
    val sessionId: Long,
    val version: Int,
    val videoSsrc: Long = 0,
)

/** an m-line of the call as both sides last agreed it, in order: our next offer writes them all again */
sealed interface Line {
    val mid: String

    /** an opus section: [ours] the one our microphone goes out on, the others receive only */
    data class Audio(override val mid: String, val payloadType: Int, val ours: Boolean) : Line

    data class Data(override val mid: String) : Line

    /** a video section with its agreed codecs, our camera on it when [send] */
    data class Video(override val mid: String, val formats: List<VideoFormat>, val orientationId: Int?, val send: Boolean) : Line

    /** a section one side refused, kept in its place with port 0 */
    data class Rejected(override val mid: String, val kind: String, val protocol: String, val format: String) : Line
}

/**
 * the descriptions this engine writes. an offer: the agreed m-lines ([Line]) in their order, at first our opus audio
 * (pt 111, fec) and the data channel in one bundle, and a video section when the camera is on (h.264 constrained baseline
 * and vp8, nack, pli and fir feedback, the video orientation extension). an answer to the peer's offer, in its order:
 * each opus audio section with the peer's payload type and the direction mirrored (our stream in the first, the others
 * receive only: an older official callee sends on a second audio section after a re-offer), its data channel, each video
 * section with the codecs of it we take and our camera on the one [answer]'s `videoSendMid` names; the rest rejected
 * with port 0
 */
object SdpWriter {
    const val OPUS_PAYLOAD_TYPE = 111
    const val SCTP_PORT = 5000
    const val ORIENTATION_ID = 3

    /** the video codecs of our offers: h.264 constrained baseline in packetization mode 1, then vp8 */
    val VIDEO_FORMATS = listOf(
        VideoFormat(100, VideoCodec.H264, "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"),
        VideoFormat(96, VideoCodec.VP8, null),
    )

    /** a call's first m-lines: our audio and the data channel, and a video section with our camera on when [video] */
    fun initialLines(video: Boolean): List<Line> = listOfNotNull(
        Line.Audio("0", OPUS_PAYLOAD_TYPE, ours = true),
        Line.Data("1"),
        if (video) Line.Video("2", VIDEO_FORMATS, ORIENTATION_ID, send = true) else null,
    )

    fun offer(local: LocalParameters, lines: List<Line> = initialLines(false)): String = buildString {
        header(local, lines.filter { it !is Line.Rejected }.map { it.mid })
        for (line in lines) {
            when (line) {
                is Line.Audio -> audio(local, line.mid, line.payloadType, "actpass", if (line.ours) "sendrecv" else "recvonly", line.ours)
                is Line.Data -> data(local, line.mid, "actpass")
                is Line.Video -> video(local, line.mid, line.formats, line.orientationId, "actpass", if (line.send) "sendrecv" else "recvonly")
                is Line.Rejected -> rejected(line.kind, line.protocol, line.format, line.mid)
            }
        }
    }

    /** our answer; [setup] is `active` or `passive` (see [answerSetup]), our camera on the video section [videoSendMid] */
    fun answer(offer: SessionDescription, remote: RemoteDescription, local: LocalParameters, setup: String, videoSendMid: String? = null): String = buildString {
        val lines = answeredLines(offer, remote, videoSendMid)
        // the bundle in the offer's order, the tagged section first
        val accepted = lines.filter { it !is Line.Rejected }.map { it.mid }
        val grouped = offer.sessionAttribute("group")?.split(' ')?.drop(1)?.filter { it in accepted }.orEmpty()
        header(local, grouped.ifEmpty { accepted })
        offer.media.forEachIndexed { index, section ->
            val audio = remote.audio.firstOrNull { it.index == index }
            when (val line = lines[index]) {
                is Line.Audio -> audio(local, line.mid, line.payloadType, setup, if (line.ours) mirror(audio!!.direction) else receiveOnly(audio!!.direction), line.ours)
                is Line.Data -> data(local, line.mid, setup)
                is Line.Video -> video(local, line.mid, line.formats, line.orientationId, setup, videoAnswerDirection(remote.video.first { it.index == index }.direction, line.send))
                is Line.Rejected -> rejected(section.kind, section.protocol, section.formats.firstOrNull() ?: "0", section.mid)
            }
        }
    }

    /** the m-lines our answer to [offer] agrees, one for each of its sections in order */
    fun answeredLines(offer: SessionDescription, remote: RemoteDescription, videoSendMid: String?): List<Line> = offer.media.mapIndexed { index, section ->
        val audio = remote.audio.firstOrNull { it.index == index }
        val video = remote.video.firstOrNull { it.index == index }
        val mid = section.mid ?: index.toString()
        when {
            audio != null -> Line.Audio(audio.mid, audio.payloadType, ours = index == remote.audioIndex)
            index == remote.dataIndex -> Line.Data(remote.dataMid!!)
            video != null && video.formats.isNotEmpty() -> Line.Video(video.mid, video.formats, video.orientationId, send = video.mid == videoSendMid && video.peerReceives)
            else -> Line.Rejected(mid, section.kind, section.protocol, section.formats.firstOrNull() ?: "0")
        }
    }

    /** the m-lines both sides agree once the peer answered our [offered] ones with [answer] */
    fun agreedLines(offered: List<Line>, answer: SessionDescription): List<Line> = offered.mapIndexed { index, line ->
        val section = answer.media.getOrNull(index)
        if (line is Line.Rejected) return@mapIndexed line
        if (section == null || section.rejected) {
            val kind = when (line) {
                is Line.Audio -> "audio"
                is Line.Data -> "application"
                else -> "video"
            }
            return@mapIndexed Line.Rejected(line.mid, kind, section?.protocol ?: if (line is Line.Data) "UDP/DTLS/SCTP" else "UDP/TLS/RTP/SAVPF", section?.formats?.firstOrNull() ?: "0")
        }
        if (line !is Line.Video) return@mapIndexed line
        val taken = RemoteDescription.videoFormatsOf(section).map { it.payloadType }
        val formats = line.formats.filter { it.payloadType in taken }.sortedBy { taken.indexOf(it.payloadType) }
        if (formats.isEmpty()) return@mapIndexed Line.Rejected(line.mid, "video", section.protocol, section.formats.firstOrNull() ?: "0")
        val peerReceives = RemoteDescription.directionOf(section).let { it == "sendrecv" || it == "recvonly" }
        line.copy(formats = formats, orientationId = RemoteDescription.orientationIdOf(section), send = line.send && peerReceives)
    }

    /**
     * the video section our camera goes out on in an answer to [remote]: [current] while the peer still takes video
     * there, else the first section that takes it when [wanted]; null when there is none
     */
    fun videoSendMid(remote: RemoteDescription, current: String?, wanted: Boolean): String? {
        if (!wanted) return null
        val usable = remote.video.filter { it.peerReceives && it.formats.isNotEmpty() }
        return usable.firstOrNull { it.mid == current }?.mid ?: usable.firstOrNull()?.mid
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

    private fun videoAnswerDirection(offered: String, sending: Boolean) = when (offered) {
        "sendrecv" -> if (sending) "sendrecv" else "recvonly"
        "recvonly" -> if (sending) "sendonly" else "inactive"
        "sendonly" -> "recvonly"
        else -> "inactive"
    }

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

    private fun StringBuilder.video(local: LocalParameters, mid: String, formats: List<VideoFormat>, orientationId: Int?, setup: String, direction: String) {
        val sending = direction == "sendrecv" || direction == "sendonly"
        line("m=video 9 UDP/TLS/RTP/SAVPF ${formats.joinToString(" ") { it.payloadType.toString() }}")
        transport(local, setup)
        line("a=rtcp:9 IN IP4 0.0.0.0")
        line("a=mid:$mid")
        if (orientationId != null) line("a=extmap:$orientationId ${VideoOrientation.URI}")
        line("a=$direction")
        if (sending) line("a=msid:0 1")
        line("a=rtcp-mux")
        line("a=rtcp-rsize")
        for (format in formats) {
            line("a=rtpmap:${format.payloadType} ${format.codec.sdpName}/${VideoCodec.CLOCK_RATE}")
            line("a=rtcp-fb:${format.payloadType} ccm fir")
            line("a=rtcp-fb:${format.payloadType} nack")
            line("a=rtcp-fb:${format.payloadType} nack pli")
            if (format.fmtp != null) line("a=fmtp:${format.payloadType} ${format.fmtp}")
        }
        if (sending) {
            line("a=ssrc:${local.videoSsrc} cname:${local.cname}")
            line("a=ssrc:${local.videoSsrc} msid:0 1")
        }
    }

    private fun StringBuilder.data(local: LocalParameters, mid: String, setup: String) {
        line("m=application 9 UDP/DTLS/SCTP webrtc-datachannel")
        transport(local, setup)
        line("a=mid:$mid")
        line("a=sctp-port:$SCTP_PORT")
        line("a=max-message-size:262144")
    }

    private fun StringBuilder.rejected(kind: String, protocol: String, format: String, mid: String?) {
        line("m=$kind 0 $protocol $format")
        line("c=IN IP4 0.0.0.0")
        if (mid != null) line("a=mid:$mid")
    }
}
