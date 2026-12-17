# ktcalls

[![licence: gpl-3.0-only](https://img.shields.io/badge/licence-GPL--3.0--only-475d92)](LICENSE)

telegram's 1:1 call protocol (library version 10.0.0) as a webrtc peer in kotlin for android (minSdk 31), with no
google webrtc: the media path is kotlin on the platform's audio recorder, player, opus codec and h.264 and vp8 video
codecs, and bouncy castle's dtls 1.2; srtp is a small rust library (`src/main/rust`, `libktcalls.so`, rustcrypto)

- `KtCall`: the android wrapper an app drives (`KtCallConfig`, `RtcServer`)
- `CallConnection`: negotiation (renegotiated as either side's camera turns on or off), ice, dtls-srtp, the data channel,
  audio and video of one call
- `SignalingConnection`, `SignalingCrypto`: the encrypted, acked signaling telegram's apps exchange through
  `phone.sendSignalingData`; `SignalingMessage`: its json
- the media path: `srtp/` (srtp and srtcp), `rtp/` (rtp, rtcp, the adaptive jitter buffer), `stun/` (stun and a turn
  client), `ice/` (the ice agent), `dtls/` (dtls-srtp on bctls), `sctp/` (the data channel over a minimal sctp),
  `sdp/` (a webrtc peer's sdp), `audio/`, `video/` (h.264 and vp8 in rtp, the frames put together with nacks and key
  frame requests, the paced sender), `net/`, `android/` (the recorder, player and `MediaCodec` opus; `VideoInput`, the
  camera's way into the encoder, and the `MediaCodec` video codecs)
- `group/`: a member of telegram's voice chats against its sfu (`GroupCall`, the android wrapper; `GroupConnection`,
  `GroupAudioMixer`, `GroupJoinPayload`)
- `stream/`: the parts of telegram's stream mode (live streams) and their player (`BroadcastPart`, `OggOpus`,
  `StreamPlayer`)

no ktproto and no app types: the app (miogram) adapts it as `calls/KtCallsEngine` and `calls/GroupCallEngine`

## use

miogram includes this repository as a gradle included build: the two repositories are siblings and the folder is
named `ktcalls`

```
some-dir/
  ktproto/       the mtproto library, includeBuild("../ktproto")
  ktcalls/       this repository, includeBuild("../ktcalls")
  ktproto-poc/   the app (Miogram)
```

the app depends on `cn.ellerotta.ktcalls:ktcalls`, which gradle substitutes with the module `:ktcalls` of this
build. `version` is in `gradle.properties`, `group` in `ktcalls/build.gradle.kts` (the root project, also named
ktcalls, has none, else the coordinates are not unique in the app's composite); agp and kotlin in
`gradle/libs.versions.toml` stay on the app's versions (one agp across the included builds)

## build and test

needs jdk 17, the android sdk with platform 37 and ndk 29.0.14206865 (`sdk.dir` in `local.properties` or
`ANDROID_HOME`), python 3 and rust with cargo and the targets `aarch64-linux-android`, `armv7-linux-androideabi`,
`x86_64-linux-android` and `i686-linux-android` (rust-android-gradle builds them into the aar; the jvm tests build
the library for the host too, never into the aar)

```
./gradlew :ktcalls:testDebugUnitTest      # everything, jvm only (docs/TESTING.md)
./gradlew :ktcalls:lintRelease            # NewApi and WrongConstant against minSdk 31
./gradlew :ktcalls:assembleRelease        # the aar
```

from the app's build the same tasks are `:ktcalls:ktcalls:<task>`

third party: bouncy castle 1.87 (`bctls`, `bcprov`, `bcutil`, the bouncy castle licence, mit; maven central
`org.bouncycastle`); in the native library rustcrypto's `aes`, `ctr`, `hmac`, `sha1`, `aes-gcm` and the `jni` crate
(mit or apache 2.0; versions in `src/main/rust/Cargo.lock`)

## history

ktcalls was written as the module `:ktcalls` of miogram (its journals 1101 and 1112 to 1121) and split into this
repository with its history (`docs/journal/0001-split-from-miogram.md`); journal numbers in the commits before the
split are miogram's

commits: one lowercase conventional commit subject per change, `type(scope): subject (journal NNNN)`, a journal in
`docs/journal/NNNN-*.md` and a line in `CHANGELOG.md`

## licence

ktcalls is free software under the [gnu general public license, version 3 only](LICENSE) (`GPL-3.0-only`). an
app that ships ktcalls is a combined work and must be distributed under terms compatible with the gpl version 3,
with its corresponding source. code under the gpl version 2 "or later" may be combined with it (used under
version 3); code under "gpl version 2 only" may not. bouncy castle's mit licence is compatible, as are the rust
crates' mit and apache 2.0
