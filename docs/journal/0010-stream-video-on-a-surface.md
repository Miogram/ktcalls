# 0010. live streams: the picture on a surface

## asked

miogram's live stories (its journal 1679): watching a live story shows its picture. a live story plays like a channel's
live stream: in stream mode (https://core.telegram.org/api/group-calls#stream-mode) for an rtmp story or a big audience,
over webrtc otherwise. the webrtc side's video (the sfu's, `group/`) is another branch's work (0009); this is stream
mode's, kept to `stream/` so the two meet without touching each other

## what

- `StreamPlayer` takes a surface (`setVideoSurface`) and, with one, decodes video: an rtmp stream's unified part gives its
  video as well as its sound (the same part, its first video track), stream mode's part of one video channel comes
  through `enqueueVideo`. `Listener.onVideoSize` tells the picture's size as it shows (turned), a default method so
  the app's listeners keep compiling. without a surface nothing of the video is decoded, as before
- `StreamVideo`: the video's own thread, made with the first surface: parts in timestamp order (older than 10 s
  dropped), `BroadcastPart`'s header, the container through the platform's `MediaExtractor` over the bytes, one
  `MediaCodec` decoder onto the surface, kept across parts while the codec, size, rotation and surface hold. samples
  are timed in the stream's time (the part's timestamp plus the sample's time in it), so the decoder runs on across
  parts. the part's event rotation (0, 90, 180, 270) is the decoder's `KEY_ROTATION`
- `StreamClock`: where the sound is in the stream's time: each part's timestamp marked at the track frame its first sound
  went in at, read against the track's playback head. a frame shows when the clock reaches it, is dropped when more
  than 120 ms behind, waits otherwise (at most 20 ms at a time, so a new surface or a stop is seen soon), as tgcalls'
  `StreamingMediaContext` shows its frames by the audio it played (`FrameStep`). before any sound, the first frame
  shows at once and the rest follow the wall clock from it
- `BroadcastPart.audio` is `media`: the slice is the event's media, audio, video or both

## verification

through miogram's build on the build pc (`/tmp/wt-livestories-gradle.sh`): `StreamClockTest` (new, 4) and
`BroadcastPartTest`, `OggOpusTest` in `:ktcalls:ktcalls:testDebugUnitTest --tests 'cn.ellerotta.ktcalls.stream.*'`,
14 tests, 0 failures. not run: the decoders and the surface on a device, which only a live story on a phone shows

## left

stream mode's video parts of several channels at once (a video chat's grid in stream mode): the player shows one
channel, the app picks which (the one publisher of a live story)
