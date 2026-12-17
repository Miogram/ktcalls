# changelog

all notable changes to this project are documented in this file

the format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)

## [Unreleased]

### Added

- voice chats: our camera and a shared screen: vp8 (h.264 without a vp8 encoder) on our video ssrc with the sfu's nacks, picture loss and full intra requests answered, the bitrate following the reported loss and sender reports; a presentation connection sends video alone without the microphone, a still screen's last frame repeated (`GroupCall(presentation)`, `setVideoInput`, `videoSources`) (journal 0009, miogram's journal 1677)
- voice chats: the participants' video: the join payload names our video's ssrc groups, the sfu's answer's video part is read, the participants asked for are requested over the data channel as colibri's receiver video constraints at the quality each shows at, put together with nacks and picture loss indications, retransmissions unwrapped, and decoded per endpoint onto its own surface (`GroupCall.setVideoChannels`, `setVideoSurface`, `Listener.onVideoFormat`, `GroupVideoChannel`, `SsrcGroup`, `VideoQuality`) (journal 0009, miogram's journal 1677)
- live streams: the picture. `StreamPlayer.setVideoSurface` decodes an rtmp stream's unified parts' video and stream mode's video parts of one channel (`enqueueVideo`) onto a surface with the platform's extractor and decoder, each frame shown when the sound reaches its time (`StreamClock`), late ones dropped; `Listener.onVideoSize` tells its size. `BroadcastPart.audio` is now `media` (journal 0010, miogram's journal 1679)
- video in 1:1 calls: either side's camera turns on and off at any time and the call negotiates its video sections again as tgcalls' reference engine does; h.264 (packetization mode 1, baseline) and vp8 through the platform's `MediaCodec`, frames from the app's camera through `VideoInput`, the peer's video drawn on the app's surface; nacks, picture loss and full intra requests, the bitrate following the reported loss, the video orientation extension, the camera's state in the media state (`KtCall.setVideoInput`, `setVideoPaused`, `setRemoteVideoSurface`, `Listener.onRemoteVideo`, `onRemoteVideoFormat`) (journal 0008, miogram's journal 1671)
- licence: ktcalls is free software under the gnu general public license, version 3 only (`GPL-3.0-only`): the `LICENSE` file, a licence section in the readme and the licence in the published pom (journal 0007)
- voice chats: `GroupCall.Listener.onStep` tells each step of a join once (`IceConnected`, `Secured`, `AudioStarted`, `FirstAudio`), for the app's timing of how long joining takes (journal 0006, miogram's journal 1141)

### Changed

- srtp is native: `SrtpContext`'s aes-cm/hmac-sha1-80 and aes-128-gcm srtp and srtcp, key derivation, rollover counters and replay windows are rust (`src/main/rust`, rustcrypto's `aes`, `ctr`, `hmac`, `sha1`, `aes-gcm`), with the keys expanded once per context and one native call per packet; the aar carries `libktcalls.so` for arm64-v8a, armeabi-v7a, x86_64 and x86 and building it needs cargo with those android targets. `SrtpContext` is `AutoCloseable`: `close` frees it, a closed context refuses packets; the engines close theirs. a panic in the native code does not end the app: it is thrown into java as an `IllegalStateException` and the packet is refused like a damaged one. the kotlin (jca) srtp is gone (journal 0011, miogram's journal 1736)
- dtls keeps only what webrtc negotiates, so r8 drops the rest of bouncy castle (about 440 kB of an app's dex): ecdhe on x25519, p-256 and p-384 (no longer x448), the peer's certificate an ecdsa key on p-256 or p-384 or an rsa key (no eddsa, dsa or post-quantum signatures offered), records in aes-gcm or chacha20-poly1305; as the dtls server the group is the first of the client's that we have. p-256 and p-384 are built directly instead of through bouncy castle's tables of every named curve (journal 0012, miogram's journal 1744)

## [0.2.1] - 2026-11-29

### Security

- relay-only calls (`p2p_allowed` false) no longer tell the peer the device's public address: a relay candidate's related address was the turn-mapped address (`raddr <public ip> rport <port>`); it is now `0.0.0.0` port 0 for every relay candidate, as telegram's clients and libwebrtc write it (journal 0004)
- dtls: no srtp keys are exported unless the peer's certificate was checked against the signalled fingerprint in this handshake (a `verified` flag set by `verify`, the handshake fails with `bad_certificate` otherwise); not reachable with bctls 1.87, which refuses a client that leaves out or empties its certificate, as the new tests pin (journal 0005)

## [0.2.0] - 2026-11-29

### Added

- voice chats: `group/`, a member of telegram's voice chats against its ice-lite sfu: the join payload as tgcalls writes it and the sfu's answer (stream mode told apart), ice without stun or turn, dtls-srtp, our opus with the audio level extension (rtp's one-byte header extensions), the participants' streams mixed with their gains and their levels, `GroupCall` on the platform's audio (journal 0002, miogram's journal 1126)
- live streams: `stream/`, the parts of telegram's stream mode: an rtmp stream's unified part (`BroadcastPart`) and ogg opus with telegram's tags (`OggOpus`), played by `StreamPlayer` on the platform's extractor, codec and one `AudioTrack`, channels mixed to mono (journal 0003, miogram's journal 1128)

## [0.1.0] - 2026-11-29

### Added

- ktcalls is its own repository, split from miogram with its history: a gradle build of its own (`settings.gradle.kts`, the wrapper, `gradle/libs.versions.toml` on miogram's agp and kotlin), `group` `cn.ellerotta.ktcalls` and `version` 0.1.0, a `release` maven publication of the aar, and the lint checks miogram ran over it (`NewApi`, `WrongConstant`) as `:ktcalls:lintRelease` (journal 0001)

### Before the split (miogram, journals 1101 and 1112 to 1121)

- telegram's call protocol 10.0.0 as a webrtc peer: the encrypted, acked signaling and its json; srtp and srtcp; rtp, rtcp and an adaptive jitter buffer; stun and a turn client; an ice agent; dtls-srtp on bouncy castle; the data channel over a minimal sctp; the sdp of a webrtc peer; audio on the platform's recorder, player and opus codec; `KtCall` on that kotlin media path, without google's webrtc
