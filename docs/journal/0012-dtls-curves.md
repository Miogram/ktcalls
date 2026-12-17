# 0012. dtls with only the curves webrtc uses

## asked

miogram's journal 1744 measured the app's dex: bouncy castle is 0.74 MB of it, `org.bouncycastle.math` (every named
curve) 0.27 MB, all of it through this library's dtls. cut bouncy castle to what dtls-srtp with telegram's calls and
voice chats needs, so that r8 can leave the rest out, without changing a handshake with the same peers

## why every curve was there

bctls' lightweight crypto (`BcTlsCrypto`) finds a group's curve by name through `CustomNamedCurves` and
`ECNamedCurveTable` (`BcTlsECDomain.getDomainParameters`), and reads a certificate's key through `PublicKeyFactory`,
which knows every key type and finds a named curve through the same tables (`ECNamedDomainParameters.lookup`). those
tables are static maps filled with every curve bouncy castle has (sec, nist, x9.62, brainpool, anssi, gost, sm2), so
r8 keeps them all. `PublicKeyFactory` keeps the eddsa, dsa, gost, dstu 4145 and post-quantum keys too, and
`BcTlsCrypto` keeps finite field dh, ml-kem, srp, and every cipher of tls (cbc, ccm, aria, camellia, seed, sm4, 3des)
because any of them may be negotiated as far as r8 can tell. our own certificate (`DtlsCertificate`) took p-256 from
`CustomNamedCurves` and its key info from `SubjectPublicKeyInfoFactory` (every key type again)

## what

- `DtlsCrypto` (`dtls/`, internal), a `BcTlsCrypto` cut to what a webrtc peer (boringssl) negotiates:
  - ecdhe on x25519, p-256 and p-384 (`GROUPS`, boringssl's own groups and order); x25519 is bctls' `BcX25519Domain`,
    p-256 and p-384 are built here from `SecP256R1Curve`/`SecP384R1Curve` and their base points as
    `CustomNamedCurves` makes them (the same fast field arithmetic, the base point set up for fixed point
    multiplication), with an ecdh agreement as bctls' `BcTlsECDH` does it. no x448, no p-521 or other curves, no finite
    field dh, no kem, no srp, no rsa key exchange
  - the peer's certificate: its key read here, an ec key on p-256 or p-384 (a named curve; boringssl writes no other)
    or an rsa key (rsaEncryption or rsassa-pss), verified with ecdsa, rsa pkcs#1 or rsa-pss, the signatures offered
    in signature_algorithms; no eddsa, dsa, ml-dsa, slh-dsa or sm2, which no webrtc peer signs with
  - records in aes-128-gcm, aes-256-gcm or chacha20-poly1305, the ciphers of `DtlsTransport`'s suites
- `DtlsTransport`: `DtlsCrypto` instead of `BcTlsCrypto`; our signature is the same `BcTlsECDSA13Signer` that bctls'
  `BcDefaultTlsCredentialedSigner` picked for an ecdsa key with ecdsa_secp256r1_sha256, without that class's other key
  types. as the server, ecdhe runs on the first of the client's groups we have (p-256 for a client that names none):
  bctls' own server takes the first curve the client names, whatever it is, and only the client's offer decided
  before
- `DtlsCertificate`: p-256 from `DtlsCrypto`, the key info written as `SubjectPublicKeyInfoFactory` writes a key on a
  named curve (the same bytes)

what a peer sees: our client offers x25519, p-256, p-384 (it offered x448 too, second) and signature algorithms
without ed25519, ed448, dsa and ml-dsa; as the server we pick the same group as before from any client whose first
group is one of ours, as every webrtc's is. webrtc's boringssl offers x25519, p-256, p-384 and picks x25519, and its
certificates are ecdsa p-256 (rsa 2048 on request), so a handshake with telegram's apps runs as it did. a peer with a
certificate on another curve (p-521, brainpool) or an ed25519 key would now fail; no webrtc makes one

## verification

`DtlsPeerTest` (new): our dtls against a stock bctls peer with its whole crypto, standing in for boringssl. every group
our client offers works when the server picks it (x25519 and p-256 among them); as the server we take x25519 from
boringssl's offer, p-256 or p-384 from a client of only that group, one of the client's own when it leads with x448
and p-521; a peer certificate on p-256, p-384 or rsa 2048 (made by the jdk) is verified with us as client and as
server; both ends export the same srtp keys each time. the three tests pass on the tree before the change (the guard,
980722e) and after it, compiled with kotlin 2.4.21 and run with junit on the mac's jdk (no gradle). a mutation offering
p-521 without supporting it fails `weTakeAGroupTheClientOffers` with `internal_error`

on the build pc, `./gradlew :ktcalls:testDebugUnitTest :ktcalls:assembleRelease :ktcalls:lintRelease`: 140 tests, 0
failures, 0 skipped (`DtlsTransportTest` 7, `DtlsPeerTest` 3, `CallConnectionTest` 6, `GroupConnectionTest` 7), lint
clean

size: r8 9.2.4 (`--release`, min api 31, full mode, obfuscated) over the release aar's `classes.jar` built on the build
pc, bctls, bcprov, bcutil 1.87 and kotlin's stdlib 2.4.21, keeping the public members of what miogram uses (`KtCall`,
`KtCallConfig`, `RtcServer`, `VideoInput`, `VideoState`, `StreamPlayer`, `OggOpus`, `GroupCall`, `VideoQuality`,
`SsrcGroup`, `GroupVideoChannel` and their nested classes) plus the aar's consumer rules:

| build | dex bytes | bouncy castle classes | of them `org.bouncycastle.math` |
|---|---|---|---|
| before (980722e) | 1,065,296 | 501 | 100 |
| this change | 627,784 | 283 | 20 |

437,512 bytes less (41 %). p-384 costs 12,876 of what is left (the tree compiled locally: 627,800 with it, 614,924
without, 278 bouncy castle classes); it stays for a peer whose certificate or offer is on it. miogram itself uses
bouncy castle only for argon2 (`BadgeKeys`), none of what goes here

## left

nothing
