# 0005. security: dtls keys only after the peer's certificate was checked

## what

the same review (unconfirmed): as the dtls server, `DtlsTransport` exported the srtp keys in
`notifyHandshakeComplete` without knowing that `verify` (the peer's certificate against the signalled fingerprint)
had run; safe only if bctls refuses a client that leaves its certificate out

not reachable with bctls 1.87, read in its sources and pinned by the tests below: our `Server` always sends a
`CertificateRequest`, `DTLSServerProtocol` answers a dtls 1.2 client without a `Certificate` message with
`unexpected_message`, and an empty certificate list still reaches `notifyClientCertificate`, where `verify` fails
it with `bad_certificate`. the one path of bctls that completes without the callback is a resumed session, off
since `DefaultTlsServer` resumes none

- `DtlsTransport`: `verify` sets `verified` once the fingerprint matched; `connected`, on either role, fails the
  handshake (`bad_certificate`) before exporting any keying material when it is not set, so no bctls path (a resumed
  session, an upgrade that changes the checks) keys srtp for an unchecked peer

## verification

on the build pc, `DtlsTransportTest` in `./gradlew :ktcalls:testDebugUnitTest --tests …`: a filter on the client's
records rewrites its plaintext flight. a client that leaves its `Certificate` out (the messages after it renumbered)
fails the server with `unexpected_message`, one with an empty certificate list with `bad_certificate`; neither
server connects or exports keys. both pass on main's `DtlsTransport` too (the red run of journal 0004: 7 of 7), so
they confirm bctls refuses; with the check the whole suite passes (107 tests, 0 failures, `DtlsTransportTest` 7). the
new check is defence in depth that no test can reach without a bctls path that skips the callback

## left

nothing; released with journal 0004 as 0.2.1
