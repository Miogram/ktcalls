# 0002. voice chats: a member's media against telegram's sfu

## what

the media of telegram's voice chats (group calls) for miogram's voice chats (miogram's journal 1126, where the
controller that drives it is): package `group`, all kotlin, on the 1:1 engine's parts (`ice/`, `dtls/`, `srtp/`,
`rtp/`, `audio/`)

- `GroupJoinPayload`: the join payload byte for byte as tgcalls' json11 writes it (keys sorted, `", "` and `": "`,
  the ssrc as a signed int32, setup `passive`); the answer parsed with every candidate field a string; stream mode
  (`{"stream": true}`, with `"rtmp": true`) told apart
- `GroupConnection`: one ice agent without stun or turn (the sfu is ice-lite: we control and nominate, as browsers
  do; tgcalls itself runs controlled), dtls in the role the sfu's fingerprint setup leaves (`active`: we are the
  server, as tgcalls' `SSL_SERVER`), srtp; our opus (payload type 111) with the audio level extension (id 1, the
  level in dbov from the frame's rms, the v bit from a -45 dbov voice detector, held 200 ms); nothing sent while muted,
  the rtp clock runs on. connected, reconnecting after 2 s without the path, failed after 20 s or on a dtls failure
- `GroupAudioMixer`: incoming rtp by ssrc into a jitter buffer, an opus decoder and a concealer each, made on the
  first packet and freed after 5 s without one; one mixed frame with each participant's gain, saturated; levels as
  tgcalls maps them (`1 - level/127`, the highest of 100 ms, any v bit), the own microphone under ssrc 0; an ssrc no
  participant has is told once
- `RtpPacket` carries one-byte header extensions (`0xBEDE`); a packet without them encodes as before
- `GroupCall`: the android wrapper (its own thread, the platform's recorder, player and opus)

## verification

through miogram's build on the build pc: `:ktcalls:ktcalls:testDebugUnitTest` with `GroupJoinPayloadTest`,
`AudioLevelExtensionTest`, `GroupAudioMixerTest` and `GroupConnectionTest` against `FakeSfu` (ice-lite, a dtls client
checking our fingerprint, two participants' streams heard mixed with their levels, ours with the extension, nothing
while muted, a wrong fingerprint failing)

## left

real interop needs a phone in a real voice chat (miogram's journal 1129); no rtcp is sent or read; ice failure is not
restarted in place (the app joins again with new media)
