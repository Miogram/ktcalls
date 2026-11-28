# 0003. live streams: stream mode's parts and their player

## what

the sound of telegram's stream mode (https://core.telegram.org/api/group-calls#stream-mode): channel live streams
and big voice chats, audio only, for miogram's live streams (miogram's journal 1128, where the app downloads the
parts a second at a time): package `stream`

- `BroadcastPart`: an rtmp stream's unified part as tgcalls' `VideoStreamingPart` reads its header: the signature
  `0xa12e810d`, the container in tl's string format, the active mask, one event, the audio slice
- `OggOpus`: ogg pages and packets, `OpusHead`, `OpusTags` with `TG_META`'s channel updates, `ACTIVE_MASK` and
  `ENDPOINTS`, the duration
- `StreamPlayer`: the platform's `MediaExtractor` over the bytes and `MediaCodec` into one `AudioTrack` (media
  usage), a fallback that feeds the ogg's opus packets to the platform decoder; channels mixed to mono, parts older
  than 10 s dropped

## verification

through miogram's build on the build pc: `BroadcastPartTest` and `OggOpusTest` in
`:ktcalls:ktcalls:testDebugUnitTest`. not run: the player on a device (miogram's journal 1129)

## left

the player is only verified on the jvm for its parsers
