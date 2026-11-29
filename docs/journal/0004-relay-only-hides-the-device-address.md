# 0004. security: relay-only calls never tell the peer the device's address

## what

a tester's review (medium): a relay-only call (`p2p_allowed` false, telegram's "peer-to-peer" privacy setting,
`relayOnly` in `CallConnection`) still sent the device's public ip and port to the other side. `IceAgent` held back
host candidates and the turn-mapped address as srflx, but built the relay candidate with `related = mapped`, the
device's own public address from the allocate response's `XOR-MAPPED-ADDRESS`; `IceCandidate.toSdp` wrote it as
`raddr <ip> rport <port>` and `CallConnection.sendCandidate` sent it over the signaling. confirmed: the red run
below has the mapped addresses in every relay candidate line, `IceAgentTest`'s round trip even pinned that format

- `IceAgent`: a relay candidate's related address is always `0.0.0.0` (the unspecified ipv6 address for ipv6) port
  0 (`IceCandidate.maskedRelated`), what telegram's clients send (the reflector candidates in `SdpTest` and
  `SignalingMessageTest`) and what libwebrtc's `Candidate::ToSanitizedCopy` writes when the candidate filter has no
  reflexive candidates. always, not only relay only: ice never reads the related address (rfc 8445 b.3: diagnostics
  and off-path qos), the peer gets the mapped address as a srflx candidate anyway when p2p is allowed, and one rule
  leaves no branch to get wrong. rfc 8839 5.1 lets an agent hide it for privacy (it names port 9; port 0 is what the
  peers in practice write and read)
- the srflx candidate keeps its base as related address: it only exists with p2p allowed, where the host candidates
  are told too

## verification

on the build pc, `./gradlew :ktcalls:testDebugUnitTest`:

- red (the tests only, on main's code; `IceAgentTest`, `CallConnectionTest`, `DtlsTransportTest`): 21 tests, 3
  failed. `IceAgentTest.relayOnlyGoesThroughTurn` on `typ relay raddr 198.51.100.1 rport 50000` and
  `… raddr 198.51.100.2 …` (each host's own public address), `blockedDirectPathsFallBackToTheRelay` on
  `raddr 198.51.100.7 rport 40000` (the nat's public address and port), `CallConnectionTest.relayOnlyCallsGoThroughTurn`
  on the caller's candidate message with `raddr 198.51.100.7 rport 40000` as the signaling carried it
- green: the whole suite, 107 tests in 18 classes, 0 failures (`IceAgentTest` 10, `CallConnectionTest` 4)

the tests: `IceAgentTest`'s relay-only agents tell only `typ relay raddr 0.0.0.0 rport 0` lines with neither
host's address; with p2p allowed behind a firewall the relay lines are masked too; the round trip of our relay
line has the masked address. `CallConnectionTest` reads each side's signaling back as the peer decrypts it: in a
relay-only call behind nats every candidate message is a masked relay line, and no message (offer, answer,
candidates, media state) has either side's nat or private address

## left

the turn server still sees the device's address, as it must; group calls (`group/`) use no turn and tell the sfu
no candidates of ours
