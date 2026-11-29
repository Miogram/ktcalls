# 0006. a join's steps for the app's timing

## what

`GroupCall.Listener.onStep(GroupCall.Step)` (empty by default): `GroupConnection` tells each step of a voice chat's
connection once, as it happens, on the call's thread

- `IceConnected`: the first working ice path to the sfu
- `Secured`: dtls done, the srtp keys agreed
- `AudioStarted`: the platform's microphone and player started (`AudioDevice.start` returned)
- `FirstAudio`: the first audio packet of a participant came in and went to the mixer

## why

the owner found joining a voice chat slow (miogram's journal 1141) and his log had nothing of the media between
`updateGroupCallConnection` and the first sound: the app now logs each step with the time since the sfu's answer and
since the tap. the engine itself never held the join back: the join payload (ssrc, ice ufrag and password, the dtls
fingerprint) is made at once, before any gathering, and the ice agent gathers host candidates only (no stun or turn
for the ice-lite sfu), so `phone.joinGroupCall` goes out without waiting for the network

## verification

through miogram's build on the build pc (the app's runner syncing this worktree as `wt-vcspeed-ktcalls`):
`:ktcalls:ktcalls:testDebugUnitTest --tests 'cn.ellerotta.ktcalls.group.GroupConnectionTest'`, red first with
`theStepsOfAJoinAreToldOnceEachInOrder` failing (no step told: 4 tests, 1 failure), then green with the whole
`:ktcalls:ktcalls:testDebugUnitTest`: 106 tests, 0 failures (counts from the junit xml)

## left

the platform's audio stop (`AndroidAudioDevice.stop`, the threads joined, the recorder and player released) took about
0.45 to 0.5 s in the owner's log; the app now runs it after the screen closed, so it no longer delays leaving
