# 0009. video in voice chats

## asked

miogram's wave 4 (its journal 1677): video chats, the participants' cameras and shared screens received, the own camera
and screen sent, on the group call engine already in use and the video path of 1:1 calls (journal 0008), no native code

## how tgcalls does it

a member of a group call (tgcalls' `GroupInstanceCustomImpl`) names its video in the join payload's `ssrc-groups`
(`SIM` for a camera's simulcast layers, `FID` pairing each with its retransmission ssrc; a single layer, as a shared
screen, is one `FID` group). the sfu's answer has a `video` part: our `endpoint`, the `payload-types` (vp8 100 with
rtx 101, vp9, h.264, each rtx naming its `apt`) and the `rtp-hdrexts`. which participants' video comes, and how large,
is asked over a data channel (sctp in dtls, the channel opened by the member on stream 0) as colibri's
`ReceiverVideoConstraints`: `defaultConstraints` with a `maxHeight` of 0, each endpoint up to 180, 360 or 720 by the
quality it shows at, those at full quality `onStageEndpoints`. the sfu forwards a participant's layers on the first ssrc
of their group, retransmissions on its pair (rfc 4588, the original sequence first in the payload)

## what changed

- `GroupJoinPayload`: `serialize` writes our video's `ssrc-groups` (between `ssrc` and `ufrag`, ssrcs signed as
  json11 sorts and writes them); `parse` reads the answer's `video` part (`GroupVideoParams`: the endpoint, the payload
  types with each retransmission's `apt`, as a string or a number, and the video orientation extension's id)
- `GroupVideo.kt`: the public `SsrcGroup` (`SIM`, `FID`), `VideoQuality` (thumbnail 180, medium 360, full 720) and
  `GroupVideoChannel` (an endpoint, its groups and the quality it shows at), the colibri constraints as tgcalls writes them
- `GroupConnection`: our video's ssrc and its retransmission ssrc named in the join payload (one `FID` group); the data
  channel started with dtls and opened on stream 0 (`SctpDataChannel.open` takes a stream); `setVideoChannels` keeps a
  `VideoReceiver` per endpoint for every ssrc of its groups, tells the sfu the constraints whenever they change and once
  the channel opens, unwraps retransmissions onto the stream they stand for, sends the receivers' nacks and picture loss
  indications, and decodes each endpoint on its own decoder; an endpoint left out frees its decoder
- `GroupCall`: `setVideoChannels`, `setVideoSurface(endpoint, surface)` (the platform's decoder per endpoint, on that
  endpoint's surface, nothing decoded while it has none) and `Listener.onVideoFormat(endpoint, width, height, rotation)`
  on an endpoint's first picture and every change

### sending (second step)

- `GroupConnection.setVideoSending`: our camera or screen goes out on our video ssrc in vp8 as tgcalls sends it (h.264
  where the device has no vp8 encoder), the sfu's payload type and orientation extension, through the 1:1 call's
  `VideoSender`; the sfu's nacks resent from its history, picture loss and full intra requests a key frame (one a third
  of a second at most), the bitrate following the loss its reports give as in a 1:1 call (500 kbps at first, 150 kbps
  to 1.2 mbps), a sender report of our video every second. one layer, no simulcast: the sfu forwards it to every height
- a member without an `AudioDevice` sends video only and never opens the microphone: a shared screen's own connection
  (`phone.joinGroupCallPresentation`), as tgcalls runs a screencast as a second instance
- `GroupCall(context, listener, presentation)`, `setVideoInput(VideoInput?)` (the 1:1 call's camera input, or a virtual
  display drawing into it), `videoSources`; a presentation's encoder repeats a still screen's last frame every 100 ms
  (`AndroidVideoCodecs(repeatFrameUs)`, `KEY_REPEAT_PREVIOUS_FRAME_AFTER`), so a key frame asked for comes

## left

- no receiver reports, transport-wide congestion control or remb about the video received: the sfu forwards at the
  heights asked for without our bandwidth estimate
- vp9 is never decoded (the platform's vp9 decoder is not wired): a participant sending vp9 shows no picture
- the sfu's messages on the data channel (`SenderVideoConstraints`, dominant speaker) are not read: our video goes out
  at the camera's size whatever the receivers show it at
- no simulcast: the one layer we send reaches thumbnails at its full size
- a shared screen carries no sound

## verification

through miogram's build on the build pc (`/tmp/wt-videocalls-gradle.sh`, this worktree as `../ktcalls`):
`:ktcalls:ktcalls:testDebugUnitTest --tests 'cn.ellerotta.ktcalls.group.*' --tests 'cn.ellerotta.ktcalls.sctp.*'`,
`GroupJoinPayloadTest` 5, `GroupConnectionTest` 5, `SctpDataChannelTest` 6, `AudioLevelExtensionTest` 4,
`GroupAudioMixerTest` 6, 0 failures (counts from the junit xml). the new tests did not compile against `main` (the api
they drive is new): `GroupJoinPayloadTest`'s ssrc groups, the answer's video and the constraints as written, and
`GroupConnectionTest.aParticipantsVideoIsAskedForOverTheDataChannelAndDecodedWithItsLossResent` (`FakeSfu` with a data
channel: the constraints as the sfu reads them, 30 vp8 frames of a participant decoded in order with one packet held
back until nacked and then sent on the retransmission ssrc, its picture's size and rotation told once, on stage at full
quality, its decoder freed when left out). the second step: `GroupConnectionTest` 7 with
`ourCameraGoesOutOnItsSsrcInVp8WithKeyFramesAndResendsAsked` (the payload's `FID` group naming our video ssrc, vp8 on
payload type 100 starting at a key frame, the turn on each frame's last packet, a pli asking a key frame, a nack resending
the packet, nothing after the camera is off and the encoder freed) and `aSharedScreenSendsVideoAloneWithoutTheMicrophone`;
the whole `:ktcalls:ktcalls:testDebugUnitTest` 131 tests, 0 failures, and `:ktcalls:ktcalls:lintRelease`
