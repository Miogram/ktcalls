package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.video.VideoCodec
import cn.ellerotta.ktcalls.video.VideoDecoder
import cn.ellerotta.ktcalls.video.VideoEncoder
import cn.ellerotta.ktcalls.video.EncodedFrame

/**
 * ssrcs of one video source as telegram lists them (`groupCallParticipantVideoSourceGroup`, the join payload's
 * `ssrc-groups`): [SIMULCAST] the layers of a camera, [RETRANSMISSION] a stream and the one its packets are resent on.
 * ssrcs unsigned
 */
data class SsrcGroup(val semantics: String, val ssrcs: List<Long>) {
    companion object {
        const val SIMULCAST = "SIM"
        const val RETRANSMISSION = "FID"
    }
}

/** how large a participant's video shows, the most the sfu sends of it (tgcalls' qualities and their heights) */
enum class VideoQuality(val maxHeight: Int) {
    Thumbnail(180),
    Medium(360),
    Full(720),
}

/**
 * a participant's video to receive (`groupCallParticipant.video` or `.presentation`): its [endpoint], its [sources] and
 * the [quality] it shows at
 */
data class GroupVideoChannel(val endpoint: String, val sources: List<SsrcGroup>, val quality: VideoQuality)

/** a video payload type the sfu uses (`payload-types`): [apt] names the one a retransmission type carries */
internal data class GroupPayloadType(val id: Int, val name: String, val apt: Int? = null) {
    val codec: VideoCodec? get() = VideoCodec.of(name)
}

/** the video part of the sfu's answer: our [endpoint], its payload types and the video orientation extension's id */
internal data class GroupVideoParams(val endpoint: String, val payloadTypes: List<GroupPayloadType>, val orientationId: Int?) {
    /** the codec of a media payload type, null for a retransmission one or one this engine does not take */
    fun codecOf(payloadType: Int): VideoCodec? = payloadTypes.firstOrNull { it.id == payloadType && it.apt == null }?.codec

    /** the media payload type a retransmission one carries */
    fun retransmitted(payloadType: Int): Int? = payloadTypes.firstOrNull { it.id == payloadType }?.apt

    /** the payload type we send [codec] with */
    fun payloadTypeOf(codec: VideoCodec): Int? = payloadTypes.firstOrNull { it.apt == null && it.codec == codec }?.id
}

/** a group call's video codecs: one encoder for what we send, a decoder per participant's endpoint drawing on that endpoint's surface */
internal interface GroupVideoCodecs {
    /** an encoder of [codec] for our camera or screen; null when the device has none */
    fun encoder(codec: VideoCodec, bitrate: Int, onFrame: (EncodedFrame) -> Unit): VideoEncoder?

    /** a decoder of [codec] for [endpoint]'s video; null when the device has none */
    fun decoder(endpoint: String, codec: VideoCodec, listener: VideoDecoder.Listener): VideoDecoder?

    /** no video: an audio-only member */
    object None : GroupVideoCodecs {
        override fun encoder(codec: VideoCodec, bitrate: Int, onFrame: (EncodedFrame) -> Unit): VideoEncoder? = null

        override fun decoder(endpoint: String, codec: VideoCodec, listener: VideoDecoder.Listener): VideoDecoder? = null
    }
}

/** the colibri messages of the sfu's data channel, as tgcalls writes and reads them */
internal object Colibri {
    /**
     * `ReceiverVideoConstraints` for [channels]: nothing by default, each endpoint up to its quality's height, those at
     * full quality on stage. keys sorted as json11 writes them
     */
    fun receiverConstraints(channels: Collection<GroupVideoChannel>): String = buildString {
        append("{\"colibriClass\": \"ReceiverVideoConstraints\", \"constraints\": {")
        channels.sortedBy { it.endpoint }.forEachIndexed { index, channel ->
            if (index > 0) append(", ")
            append(GroupJoinPayload.quote(channel.endpoint)).append(": {\"maxHeight\": ").append(channel.quality.maxHeight).append('}')
        }
        append("}, \"defaultConstraints\": {\"maxHeight\": 0}, \"onStageEndpoints\": [")
        append(channels.filter { it.quality == VideoQuality.Full }.sortedBy { it.endpoint }.joinToString(", ") { GroupJoinPayload.quote(it.endpoint) })
        append("]}")
    }
}
