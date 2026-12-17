# 0011. srtp in rust, one native call per packet

## asked

miogram 0.3.8 (its journal 1736): the cpu hot paths ktbench 1.2.0 measured slow in kotlin move to rust. srtp was one:
on a redmi 5 plus `SrtpContext.protectRtp`/`unprotectRtp` took 60 to 88 µs a packet in kotlin and 3.4 to 6.9 µs in
rust. every packet re-keyed the jca cipher (`Cipher.init` recomputes the aes key schedule), made 4 to 6 jca calls and
copied the packet two or three times; audio is about 50 packets a second each way, video 100 to 300. once in rust, the
kotlin implementation goes, with no fallback. rustcrypto crates only, the four android abis, a host build for the jvm
tests that never ships

## what

- `src/main/rust`, the crate `ktcalls` (`libktcalls.so`): rustcrypto's `aes` 0.9.4, `ctr` 0.10.1, `hmac` 0.13.0,
  `sha1` 0.11.0, `aes-gcm` 0.11.1 and `jni` 0.22.5, each pinned, `Cargo.lock` committed. release profile at
  `opt-level` 3, fat lto, one codegen unit, `panic = "unwind"` (as miogram's libyoshi); a bad key length or a refused
  packet comes back as 0 or null
- srtp reads what the network sends, so a panic (a parser bug, an index out of bounds) must not end the app mid-call:
  every jni entry runs inside `entry` (`lib.rs`), which catches the unwind (`catch_unwind`, in `guarded`) and throws
  it into java as an `IllegalStateException` with the panic's message, the entry returning 0 or null. `SrtpContext`'s
  four packet calls take that exception as a refused packet (null), the path a damaged packet or a closed context
  already takes; the context stays usable, its state is rust's and memory safe after an unwind. a panic while making a
  context or deriving a key leaves as the exception, like the key checks' own. a jni failure stays jni's
  `RuntimeException`
- `srtp.rs`: one direction of srtp and srtcp under aes_cm_128_hmac_sha1_80 and aead_aes_128_gcm, ported from the
  kotlin it replaces (and ktbench's `srtp.rs`) with the same behaviour: the rfc 3711 4.3.3 key derivation, the
  rollover counter of each ssrc (appendix a's estimate when receiving, a wrap of our own sequence when sending), the 64
  packet replay window for rtp and for srtcp, srtcp's index with the e flag, gcm's rtcp without encryption. the
  context keeps what the keys make: the two aes-128 key schedules, the keyed hmac-sha1 states and the two aes-gcm
  instances; a packet clones a key schedule or hmac state on the stack, no heap
- one jni call per packet: the packet is copied into the context's buffer (grown once to the largest packet plus 20
  bytes, then reused), protected or opened there in place and comes back as a new array of its exact length, the only
  allocation per packet. `SrtpNative` (private, in `Srtp.kt`) holds the static natives; `consumer-rules.pro` keeps it
  and its native methods' names for the app's r8
- `SrtpContext` keeps its api (`SrtpProfile`, `SrtpKeys`, `fromMaster`, `fromKeyingMaterial`, the four calls) and is
  now `AutoCloseable`: `close` frees the native state, a closed context refuses every packet (null), a second close
  does nothing. each call holds the context's lock, so a close from another thread cannot free the state under a
  packet. the key lengths are checked in kotlin before the native side sees them. `CallConnection.stop`,
  `GroupConnection.stop` and its `resetSecurity` (and the tests' `FakeSfu`) close their contexts. no cleaner: minSdk 31
  has no `java.lang.ref.Cleaner`, and every owner closes
- deleted: the jca srtp (`Cipher`/`Mac` per context, `ctr`, the kotlin `derive`, `cmIv`, `gcmIv`, `gcmRtcpIv`,
  `rtpHeaderLength`, the roc and replay helpers); `derive` stays an internal function over the native one, for the
  rfc 3711 b.3 test
- the build: rust-android-gradle 0.11.0 (miogram's version) builds `arm`, `arm64`, `x86` and `x86_64` into
  `build/rustJniLibs/android`, which goes into the aar and so the app's apk; cargo's target directory is
  `ktcalls/build/cargo`, never a `target/` in the sources. ndk 29.0.14206865 as miogram's modules. the host library
  for the jvm tests is `cargoHostLibrary`, an `Exec` of `cargo build --release` for the machine running gradle, which
  only the `Test` tasks depend on; they get its path as the `ktcalls.library` system property, and `SrtpNative` loads
  it from there, `System.loadLibrary("ktcalls")` otherwise. unlike miogram's `core/pixels` it is not behind a gradle
  property: every engine test (calls, voice chats, dtls) runs srtp, so the tests cannot go without it, and as its
  own task it is never a target of rust-android-gradle's `cargoBuild`, so no apk, aar or publication builds or carries
  it

## verification

`cargo test` on the mac, in the test profile and with `--release` (unwinding as shipped): the 9 rust tests (rfc 3711
b.3 key derivation, b.2 keystream, the aes-cm rtp and srtcp reference vectors, rfc 7714 16.1.1 and 17.1, round trips
at 160 and 1,100 bytes under both profiles with a damaged tag and a replay refused each time, the rollover counter
across a wrap with reordering and a packet of the old counter refused, wrong key lengths and non-rtp refused, a panic
in the entries' guard an error with its message, not an abort) pass, `cargo clippy --all-targets` is clean

on the build pc, `./gradlew :ktcalls:testDebugUnitTest :ktcalls:assembleRelease --rerun-tasks`: 137 tests, 0 failures, every engine
test (calls, voice chats, dtls) through the host library; `SrtpTest` 10 (2 new). the release aar carries
`jni/<abi>/libktcalls.so` for the four abis and nothing of the host. through miogram's build
(`/tmp/wt-srtpnative-gradle.sh :app:assembleProdDebug :app:testProdDebugUnitTest --tests app.miogram.KtCallsEngineTest`)
the debug apk has `lib/arm64-v8a`, `lib/armeabi-v7a`, `lib/x86_64` and `lib/x86/libktcalls.so` (stored), no host
library; miogram's jvm tests touch no srtp, so it needs no wiring

sizes, stripped, with `panic = "unwind"`: arm64-v8a 485,408 bytes, armeabi-v7a 349,688, x86_64 551,112, x86 571,708
(2.0 MB stored in the apk across the four); with `abort` they were 445,752, 327,216, 514,880 and 531,608, so unwinding
costs 39,656, 22,472, 36,232 and 40,100 bytes (138 kB across the four). seven exported symbols, the jni functions;
most of each is code (rustcrypto's aes and polyval carry both their armv8 and their portable code, chosen at run time)

not measured here: the time per packet on a phone (ktbench's 3.4 to 6.9 µs is the same code), a real call

## left

nothing
