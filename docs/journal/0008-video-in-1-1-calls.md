# 0008. video in 1:1 calls

## asked

miogram's wave 3 (its journals 1671 and on): video in 1:1 calls, both ways and at any time, on the stack already in use;
a big native dependency only after asking. none is needed: the media path stays kotlin, the codecs are the platform's
`MediaCodec` (hardware h.264 everywhere, vp8 in hardware or the platform's own software vp8), the camera is the app's

## how the peer does it

tgcalls' reference engine (`InstanceV2ReferenceImpl`, library 10.0.0) is a webrtc peer connection in unified plan: a
camera turned on is `AddTrack`, which takes a video section the peer offered and never sent on or adds a fresh one, and
either side then offers again once the exchange is quiet (the callee not before the caller's first offer was answered);
a camera turned off is `RemoveTrack`, the section staying, receive only. crossing offers: the callee ignores the caller's,
the caller rolls back its own. the media state over the data channel says `videoState` `active`, `suspended` or
`inactive` (a shared screen in `screencastState` stands for the camera). its codec preference is h.265, h.264, then vp8,
vp9 and av1; the video orientation extension carries each frame's rotation

## what changed

- `sdp/`: `RemoteDescription.video`, the peer's video sections with the codecs this engine takes (`VideoFormat`: h.264
  in packetization mode 1 with a baseline `profile_idc` 0x42, and vp8; rtx, red, fec, h.265, vp9 and av1 left out), the
  orientation extension's id and its ssrc. `Line`, the m-lines both sides agreed, in order: `SdpWriter.offer` writes them
  all again (at first audio, data and a video section when the camera is on), `answer` takes each video section with
  our camera on the one `videoSendMid` names (sendrecv, sendonly, recvonly or inactive from the peer's direction),
  `answeredLines` and `agreedLines` keep what an exchange agreed. video sections have nack, pli and fir feedback and no
  rtx, so the peer resends lost packets on its own ssrc as webrtc does without rtx
- `CallConnection`: renegotiation both ways (`setVideo`, `renegotiate`, `withVideoIntent`: our camera on a section we
  send on, else the first video section there is, else a new one; off by sending on none); crossing offers as tgcalls'
  engine; a peer that will not take our video is not asked again until the camera turns off and on. the encoder runs for
  the section we send on once the path is secured; the peer's video goes by payload type to `VideoReceiver`, then the
  decoder; nacks resend from `VideoSender`'s history, pli and fir ask the encoder for a key frame (one a third of a second
  at most); a sender report of our video and a receiver report about theirs every second; the bitrate starts at 500 kbps
  and follows the loss the peer reports (over 10 %: down by half of it, under 2 %: up 8 %, 150 kbps to 1.2 mbps, tgcalls'
  cap); the media state carries the camera (`active`, `suspended` while paused, `inactive`); the debug log counts video
  packets, resends, frames, nacks and key frames asked
- `video/`: `VideoCodec`, `VideoState`, `EncodedFrame`, the `VideoCodecs` interfaces; `H264Payload` (single nal units and
  fu-a out, also stap-a in) and `Vp8Payload` (15 bit picture ids out, every optional descriptor field in); `VideoReceiver`
  (frames put together in order across the sequence wrap, nacks every 100 ms ten times, a gap given up after 1 s waits for
  a key frame, asked for at once and every second, a whole key frame further on taken at once, a new ssrc starting over);
  `VideoSender` (packets of 1100 bytes paced at 2.5 times the bitrate, the last 1024 kept 1 s for nacks, the orientation
  on each frame's last packet)
- `rtp/`: `RtcpPacket.Nack` and `KeyFrameRequest` (pli and fir) parsed, `nack` and `pli` written (reduced size)
- `android/`: `VideoInput`, the camera's way into the encoder (a `SurfaceTexture` the camera draws into, drawn on its own
  gl thread into the encoder's surface, the platform's rotation and front mirror undone as webrtc's camera2 session does,
  the upright rotation from the sensor and the display); `AndroidVideoCodecs` (asynchronous `MediaCodec`s, hardware ones
  first, a software encoder at 640 on the long side, h.264 constrained baseline with the parameter sets on every key
  frame, cbr where it can; the decoder onto the app's surface, waiting for a key frame without one or after an error)
- `KtCall`: `setVideoInput`, `setVideoPaused`, `setRemoteVideoSurface`; `Listener.onRemoteVideo` and
  `onRemoteVideoFormat` (empty by default)

## left

- no bandwidth estimate beyond the reported loss (no transport-cc, no remb): the peer's sender ramps by loss alone
- no audio and video sync: frames are drawn as they are decoded
- h.265, vp9 and av1 are never negotiated; a peer offering only those gets its video section refused

## verification

through miogram's build on the build pc (`/tmp/wt-videocalls-gradle.sh`, this worktree as `../ktcalls`):
`:ktcalls:ktcalls:testDebugUnitTest`, 126 tests, 0 failures (counts from the junit xml), and `:ktcalls:ktcalls:lintRelease`. the new tests did not compile
against `main` (the api they test is new): `PayloadsTest`, `VideoReceiverTest`, `SdpTest`'s video cases,
`RtpTest.videoFeedbackRoundTrips`, `SignalingMessageTest.theCamerasStateIsReadWithAScreenStandingForIt`, and
`CallConnectionTest`'s two video calls (a voice call turned to video both ways, paused, off and on again; a video call
from the start through 5 % loss, its frames in order and resends counted)
