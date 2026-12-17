//! one direction of srtp and srtcp (rfc 3711, rfc 7714) under aes_cm_128_hmac_sha1_80 or aead_aes_128_gcm, with the
//! rollover counter of each ssrc and a 64 packet replay window. the cipher state is made once per context: the aes-128
//! key schedules, the keyed hmac-sha1 and the aes-128-gcm instances. a packet is worked on in place in the context's
//! buffer, which grows to the largest packet once and is reused

use aes::Aes128;
use aes::cipher::{InnerIvInit, KeyInit, KeyIvInit, StreamCipher};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInOut;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::collections::HashMap;

const REPLAY_WINDOW: i64 = 64;
const CM_TAG: usize = 10;
const GCM_TAG: usize = 16;
const E_FLAG: u32 = 1 << 31;
/// the most a packet grows by: a gcm tag and the srtcp index
const MAX_GROWTH: usize = GCM_TAG + 4;

/// the session keys of one direction for srtp or srtcp (rfc 3711 4.3): 16 bytes of key, a 14 byte salt and a 20 byte
/// auth key for aes-cm, a 12 byte salt and no auth key for gcm
pub struct SessionKeys<'a> {
    pub encryption: &'a [u8],
    pub salt: &'a [u8],
    pub auth: &'a [u8],
}

enum Cipher {
    Cm { aes: Aes128, mac: Hmac<Sha1>, salt: [u8; 14] },
    Gcm { aead: Aes128Gcm, salt: [u8; 12] },
}

impl Cipher {
    fn new(gcm: bool, keys: &SessionKeys) -> Option<Cipher> {
        let key: &[u8; 16] = keys.encryption.try_into().ok()?;
        Some(if gcm {
            Cipher::Gcm { aead: Aes128Gcm::new(key.into()), salt: keys.salt.try_into().ok()? }
        } else {
            if keys.auth.len() != 20 {
                return None;
            }
            Cipher::Cm {
                aes: Aes128::new(key.into()),
                mac: Hmac::<Sha1>::new_from_slice(keys.auth).ok()?,
                salt: keys.salt.try_into().ok()?,
            }
        })
    }
}

/// the 64 packet window behind the highest index taken (rfc 3711 3.3.2)
#[derive(Clone, Copy)]
struct Replay {
    top: i64,
    mask: u64,
}

impl Replay {
    const EMPTY: Replay = Replay { top: -1, mask: 0 };

    fn fresh(&self, index: i64) -> bool {
        if self.top < 0 || index > self.top {
            return true;
        }
        let behind = self.top - index;
        behind < REPLAY_WINDOW && self.mask & (1u64 << behind) == 0
    }

    fn add(&mut self, index: i64) {
        if self.top < 0 {
            *self = Replay { top: index, mask: 1 };
        } else if index > self.top {
            let shift = index - self.top;
            let shifted = if shift >= REPLAY_WINDOW { 0 } else { self.mask << shift };
            *self = Replay { top: index, mask: shifted | 1 };
        } else {
            self.mask |= 1u64 << (self.top - index);
        }
    }
}

struct Stream {
    roc: i64,
    highest_seq: i32,
    replay: Replay,
    rtcp_index: u32,
    rtcp_replay: Replay,
}

impl Stream {
    const NEW: Stream = Stream { roc: 0, highest_seq: -1, replay: Replay::EMPTY, rtcp_index: 1, rtcp_replay: Replay::EMPTY };

    // rfc 3711 appendix a: the rollover counter that puts seq closest to the highest one seen
    fn estimate_roc(&self, seq: i32) -> i64 {
        if self.highest_seq < 0 {
            return self.roc;
        }
        let s = self.highest_seq;
        if s < 0x8000 {
            if seq - s > 0x8000 && self.roc > 0 { self.roc - 1 } else { self.roc }
        } else if s - 0x8000 > seq {
            self.roc + 1
        } else {
            self.roc
        }
    }
}

/// one direction of srtp and srtcp; not thread safe
pub struct Context {
    rtp: Cipher,
    rtcp: Cipher,
    streams: HashMap<u32, Stream>,
    buffer: Vec<u8>,
}

/// the session key of [label] (rfc 3711 4.3.3): aes-cm of zeros under the master key, the salt at the left of the counter
/// block, the label xored into byte 7 (index div kdr is 0). None when the key is not 16 bytes or the salt is over 16
pub fn derive(master_key: &[u8], master_salt: &[u8], label: u8, out: &mut [u8]) -> Option<()> {
    let key: &[u8; 16] = master_key.try_into().ok()?;
    let mut iv = [0u8; 16];
    iv.get_mut(..master_salt.len())?.copy_from_slice(master_salt);
    iv[7] ^= label;
    out.fill(0);
    ctr::Ctr128BE::<Aes128>::new(key.into(), (&iv).into()).apply_keystream(out);
    Some(())
}

/// aes-128-ctr from [iv] over the already expanded key [aes]
fn keystream(aes: &Aes128, iv: &[u8; 16]) -> ctr::Ctr128BE<Aes128> {
    ctr::Ctr128BE::<Aes128>::from_core(ctr::CtrCore::inner_iv_init(aes.clone(), iv.into()))
}

/// the hmac-sha1-80 tag of [parts] under the keyed [mac]
fn cm_tag(mac: &Hmac<Sha1>, parts: &[&[u8]]) -> [u8; CM_TAG] {
    let mut mac = mac.clone();
    for part in parts {
        mac.update(part);
    }
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; CM_TAG];
    tag.copy_from_slice(&full[..CM_TAG]);
    tag
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// the length of the rtp header of [packet] with its csrcs and extension, None when it is not rtp version 2
pub fn rtp_header_length(packet: &[u8]) -> Option<usize> {
    if packet.len() < 12 || packet[0] & 0xc0 != 0x80 {
        return None;
    }
    let mut length = 12 + 4 * (packet[0] & 0x0f) as usize;
    if packet[0] & 0x10 != 0 {
        if packet.len() < length + 4 {
            return None;
        }
        let words = u16::from_be_bytes([packet[length + 2], packet[length + 3]]) as usize;
        length += 4 + 4 * words;
    }
    (length <= packet.len()).then_some(length)
}

fn cm_iv(salt: &[u8; 14], ssrc: u32, index: i64) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..14].copy_from_slice(salt);
    for (i, b) in ssrc.to_be_bytes().iter().enumerate() {
        iv[4 + i] ^= b;
    }
    for (i, b) in (index as u64).to_be_bytes()[2..].iter().enumerate() {
        iv[8 + i] ^= b;
    }
    iv
}

fn gcm_iv(salt: &[u8; 12], ssrc: u32, roc: u32, seq: u16) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[2..6].copy_from_slice(&ssrc.to_be_bytes());
    iv[6..10].copy_from_slice(&roc.to_be_bytes());
    iv[10..12].copy_from_slice(&seq.to_be_bytes());
    for (v, s) in iv.iter_mut().zip(salt) {
        *v ^= s;
    }
    iv
}

fn gcm_rtcp_iv(salt: &[u8; 12], ssrc: u32, index: u32) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[2..6].copy_from_slice(&ssrc.to_be_bytes());
    iv[8..12].copy_from_slice(&(index & 0x7fff_ffff).to_be_bytes());
    for (v, s) in iv.iter_mut().zip(salt) {
        *v ^= s;
    }
    iv
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

impl Context {
    /// the context from the session keys of rtp and rtcp, None when a key has the wrong length for the profile
    pub fn new(gcm: bool, rtp: &SessionKeys, rtcp: &SessionKeys) -> Option<Context> {
        Some(Context { rtp: Cipher::new(gcm, rtp)?, rtcp: Cipher::new(gcm, rtcp)?, streams: HashMap::new(), buffer: Vec::new() })
    }

    /// the first [n] bytes of the buffer, for the packet the next call works on; room for what it grows by follows them
    pub fn buffer(&mut self, n: usize) -> &mut [u8] {
        if self.buffer.len() < n + MAX_GROWTH {
            self.buffer.resize(n + MAX_GROWTH, 0);
        }
        &mut self.buffer[..n]
    }

    /// the srtp packet of the [n] byte rtp packet in the buffer, None when it is not rtp
    pub fn protect_rtp(&mut self, n: usize) -> Option<&[u8]> {
        let Context { rtp, streams, buffer, .. } = self;
        let header = rtp_header_length(&buffer[..n])?;
        let ssrc = be32(&buffer[8..12]);
        let seq = u16::from_be_bytes([buffer[2], buffer[3]]) as i32;
        let stream = streams.entry(ssrc).or_insert(Stream::NEW);
        // our own sequence numbers only go forward: a wrap moves the rollover counter
        if stream.highest_seq >= 0 && seq < stream.highest_seq && stream.highest_seq - seq > 0x8000 {
            stream.roc += 1;
        }
        stream.highest_seq = seq;
        let roc = stream.roc;
        let length = match rtp {
            Cipher::Gcm { aead, salt } => {
                let iv = gcm_iv(salt, ssrc, roc as u32, seq as u16);
                let (head, body) = buffer.split_at_mut(header);
                let tag = aead.encrypt_inout_detached((&iv).into(), head, (&mut body[..n - header]).into()).ok()?;
                buffer[n..n + GCM_TAG].copy_from_slice(&tag);
                n + GCM_TAG
            }
            Cipher::Cm { aes, mac, salt } => {
                keystream(aes, &cm_iv(salt, ssrc, (roc << 16) | seq as i64)).apply_keystream(&mut buffer[header..n]);
                let tag = cm_tag(mac, &[&buffer[..n], &(roc as u32).to_be_bytes()]);
                buffer[n..n + CM_TAG].copy_from_slice(&tag);
                n + CM_TAG
            }
        };
        Some(&buffer[..length])
    }

    /// the rtp packet in the [n] byte srtp packet in the buffer, None when it fails authentication, is a replay or is not
    /// srtp
    pub fn unprotect_rtp(&mut self, n: usize) -> Option<&[u8]> {
        let Context { rtp, streams, buffer, .. } = self;
        let header = rtp_header_length(&buffer[..n])?;
        let tag_length = match rtp {
            Cipher::Cm { .. } => CM_TAG,
            Cipher::Gcm { .. } => GCM_TAG,
        };
        if n < header + tag_length {
            return None;
        }
        let ssrc = be32(&buffer[8..12]);
        let seq = u16::from_be_bytes([buffer[2], buffer[3]]) as i32;
        let stream = streams.entry(ssrc).or_insert(Stream::NEW);
        let roc = stream.estimate_roc(seq);
        let index = (roc << 16) | seq as i64;
        if !stream.replay.fresh(index) {
            return None;
        }
        let end = n - tag_length;
        match rtp {
            Cipher::Gcm { aead, salt } => {
                let iv = gcm_iv(salt, ssrc, roc as u32, seq as u16);
                let (head, rest) = buffer.split_at_mut(header);
                let (body, tag) = rest[..n - header].split_at_mut(end - header);
                let tag: &[u8; GCM_TAG] = (&*tag).try_into().ok()?;
                aead.decrypt_inout_detached((&iv).into(), head, body.into(), tag.into()).ok()?;
            }
            Cipher::Cm { aes, mac, salt } => {
                let tag = cm_tag(mac, &[&buffer[..end], &(roc as u32).to_be_bytes()]);
                if !same(&tag, &buffer[end..n]) {
                    return None;
                }
                keystream(aes, &cm_iv(salt, ssrc, index)).apply_keystream(&mut buffer[header..end]);
            }
        }
        if stream.highest_seq < 0 || index > ((stream.roc << 16) | stream.highest_seq as i64) {
            stream.roc = roc;
            stream.highest_seq = seq;
        }
        stream.replay.add(index);
        Some(&buffer[..end])
    }

    /// the srtcp packet of the [n] byte rtcp packet in the buffer, encrypted, with the next srtcp index of its sender
    /// ssrc; None when it is shorter than an rtcp header
    pub fn protect_rtcp(&mut self, n: usize) -> Option<&[u8]> {
        let Context { rtcp, streams, buffer, .. } = self;
        if n < 8 {
            return None;
        }
        let ssrc = be32(&buffer[4..8]);
        let stream = streams.entry(ssrc).or_insert(Stream::NEW);
        let index = stream.rtcp_index;
        stream.rtcp_index = (index + 1) & 0x7fff_ffff;
        let word = (index | E_FLAG).to_be_bytes();
        let length = match rtcp {
            Cipher::Gcm { aead, salt } => {
                let mut aad = [0u8; 12];
                aad[..8].copy_from_slice(&buffer[..8]);
                aad[8..].copy_from_slice(&word);
                let iv = gcm_rtcp_iv(salt, ssrc, index);
                let tag = aead.encrypt_inout_detached((&iv).into(), &aad, (&mut buffer[8..n]).into()).ok()?;
                buffer[n..n + GCM_TAG].copy_from_slice(&tag);
                buffer[n + GCM_TAG..n + GCM_TAG + 4].copy_from_slice(&word);
                n + GCM_TAG + 4
            }
            Cipher::Cm { aes, mac, salt } => {
                keystream(aes, &cm_iv(salt, ssrc, index as i64)).apply_keystream(&mut buffer[8..n]);
                buffer[n..n + 4].copy_from_slice(&word);
                let tag = cm_tag(mac, &[&buffer[..n + 4]]);
                buffer[n + 4..n + 4 + CM_TAG].copy_from_slice(&tag);
                n + 4 + CM_TAG
            }
        };
        Some(&buffer[..length])
    }

    /// the rtcp packet in the [n] byte srtcp packet in the buffer, None when it fails authentication or is a replay
    pub fn unprotect_rtcp(&mut self, n: usize) -> Option<&[u8]> {
        let Context { rtcp, streams, buffer, .. } = self;
        let gcm = matches!(rtcp, Cipher::Gcm { .. });
        let tag_length = if gcm { 0 } else { CM_TAG };
        if n < 8 + 4 + if gcm { GCM_TAG } else { CM_TAG } {
            return None;
        }
        let word_at = n - tag_length - 4;
        let word = be32(&buffer[word_at..]);
        let index = word & 0x7fff_ffff;
        let encrypted = word & E_FLAG != 0;
        let ssrc = be32(&buffer[4..8]);
        let stream = streams.entry(ssrc).or_insert(Stream::NEW);
        if !stream.rtcp_replay.fresh(index as i64) {
            return None;
        }
        let length = match rtcp {
            Cipher::Gcm { aead, salt } => {
                let iv = gcm_rtcp_iv(salt, ssrc, index);
                let body = word_at - GCM_TAG;
                let tag: [u8; GCM_TAG] = buffer[body..word_at].try_into().ok()?;
                if encrypted {
                    let mut aad = [0u8; 12];
                    aad[..8].copy_from_slice(&buffer[..8]);
                    aad[8..].copy_from_slice(&word.to_be_bytes());
                    aead.decrypt_inout_detached((&iv).into(), &aad, (&mut buffer[8..body]).into(), (&tag).into()).ok()?;
                } else {
                    // authenticated only: the whole packet and the index word are the associated data
                    buffer[body..body + 4].copy_from_slice(&word.to_be_bytes());
                    aead.decrypt_inout_detached((&iv).into(), &buffer[..body + 4], (&mut [][..]).into(), (&tag).into()).ok()?;
                }
                body
            }
            Cipher::Cm { aes, mac, salt } => {
                let tag = cm_tag(mac, &[&buffer[..word_at + 4]]);
                if !same(&tag, &buffer[word_at + 4..n]) {
                    return None;
                }
                if encrypted {
                    keystream(aes, &cm_iv(salt, ssrc, index as i64)).apply_keystream(&mut buffer[8..word_at]);
                }
                word_at
            }
        };
        stream.rtcp_replay.add(index as i64);
        Some(&buffer[..length])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn run(context: &mut Context, op: fn(&mut Context, usize) -> Option<&[u8]>, packet: &[u8]) -> Option<Vec<u8>> {
        context.buffer(packet.len()).copy_from_slice(packet);
        op(context, packet.len()).map(<[u8]>::to_vec)
    }

    fn master(gcm: bool, key: &[u8], salt: &[u8]) -> Context {
        let derived = |label: u8, length: usize| {
            let mut out = vec![0u8; length];
            derive(key, salt, label, &mut out).unwrap();
            out
        };
        let salt_length = if gcm { 12 } else { 14 };
        let (k, s, a) = (derived(0, 16), derived(2, salt_length), derived(1, 20));
        let (ck, cs, ca) = (derived(3, 16), derived(5, salt_length), derived(4, 20));
        Context::new(
            gcm,
            &SessionKeys { encryption: &k, salt: &s, auth: &a },
            &SessionKeys { encryption: &ck, salt: &cs, auth: &ca },
        )
        .unwrap()
    }

    fn rtp(seq: u16, payload: usize) -> Vec<u8> {
        let mut packet = vec![0x80u8, 111, 0, 0, 0, 0, 0, 1, 0x12, 0x34, 0x56, 0x78];
        packet[2..4].copy_from_slice(&seq.to_be_bytes());
        packet.extend((0..payload as u32).map(|i| (i * 3 + seq as u32) as u8));
        packet
    }

    const MASTER_KEY: &str = "E1F97A0D3E018BE0D64FA32C06DE4139";
    const MASTER_SALT: &str = "0EC675AD498AFEEBB6960B3AABE6";

    // rfc 3711 b.3
    #[test]
    fn key_derivation_matches_rfc_3711() {
        let (key, salt) = (hex(MASTER_KEY), hex(MASTER_SALT));
        let mut out = [0u8; 16];
        derive(&key, &salt, 0, &mut out).unwrap();
        assert_eq!(to_hex(&out), "c61e7a93744f39ee10734afe3ff7a087");
        let mut out = [0u8; 14];
        derive(&key, &salt, 2, &mut out).unwrap();
        assert_eq!(to_hex(&out), "30cbbc08863d8c85d49db34a9ae1");
        let mut out = [0u8; 32];
        derive(&key, &salt, 1, &mut out).unwrap();
        assert_eq!(to_hex(&out), "cebe321f6ff7716b6fd4ab49af256a156d38baa48f0a0acf3c34e2359e6cdbce");
        assert!(derive(&key[..15], &salt, 0, &mut out).is_none());
    }

    // rfc 3711 b.2: zeros of ssrc 0, seq 0 encrypt into the keystream
    #[test]
    fn aes_cm_keystream_matches_rfc_3711() {
        let (key, salt) = (hex("2B7E151628AED2A6ABF7158809CF4F3C"), hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD"));
        let keys = SessionKeys { encryption: &key, salt: &salt, auth: &[0; 20] };
        let mut context = Context::new(false, &keys, &keys).unwrap();
        let mut packet = hex("800000000000000000000000");
        packet.extend([0u8; 48]);
        let sealed = run(&mut context, Context::protect_rtp, &packet).unwrap();
        assert_eq!(
            to_hex(&sealed[12..60]),
            "e03ead0935c95e80e166b16dd92b4eb4d23513162b02d0f72a43a2fe4a5f97ab41e95b3bb0a2e8dd477901e4fca894c0",
        );
    }

    // made with openssl aes-128-ctr and python's hmac from the rfc 3711 b.3 keys
    #[test]
    fn aes_cm_rtp_and_rtcp_match_the_reference() {
        let (key, salt) = (hex(MASTER_KEY), hex(MASTER_SALT));
        let mut sender = master(false, &key, &salt);
        let mut receiver = master(false, &key, &salt);
        let mut plain = hex("800f1234decafbadcafebabe");
        plain.extend([0xab; 16]);
        let sealed = run(&mut sender, Context::protect_rtp, &plain).unwrap();
        assert_eq!(to_hex(&sealed), "800f1234decafbadcafebabe4e55dc4ce79978d88ca4d215949d2402b78d6acc99ea179b8dbb");
        assert_eq!(run(&mut receiver, Context::unprotect_rtp, &sealed).unwrap(), plain);
        assert_eq!(run(&mut receiver, Context::unprotect_rtp, &sealed), None, "a replay");

        let rtcp = hex(&format!("81c90007cafebabe{}", "deadbeef".repeat(6)));
        let sealed = run(&mut sender, Context::protect_rtcp, &rtcp).unwrap();
        assert_eq!(
            to_hex(&sealed),
            "81c90007cafebabe042e161f9181acf9cbfe85058c71b0eca0e9adc51fb993c8800000017f06e14960c45c426401",
        );
        assert_eq!(run(&mut receiver, Context::unprotect_rtcp, &sealed).unwrap(), rtcp);
        assert_eq!(run(&mut receiver, Context::unprotect_rtcp, &sealed), None, "a replay");
    }

    fn gcm_keys() -> (Vec<u8>, Vec<u8>) {
        (hex("000102030405060708090a0b0c0d0e0f"), hex("517569642070726f2071756f"))
    }

    // rfc 7714 16.1.1
    #[test]
    fn gcm_rtp_matches_rfc_7714() {
        let (key, salt) = gcm_keys();
        let keys = SessionKeys { encryption: &key, salt: &salt, auth: &[] };
        let plain = hex("8040f17b8041f8d35501a0b247616c6c696120657374206f6d6e69732064697669736120696e207061727465732074726573");
        let sealed = run(&mut Context::new(true, &keys, &keys).unwrap(), Context::protect_rtp, &plain).unwrap();
        assert_eq!(
            to_hex(&sealed),
            "8040f17b8041f8d35501a0b2f24de3a3fb34de6cacba861c9d7e4bcabe633bd50d294e6f42a5f47a51c7d19b36de3adf8833899d7f27beb16a9152cf765ee4390cce",
        );
        let mut receiver = Context::new(true, &keys, &keys).unwrap();
        let mut damaged = sealed.clone();
        damaged[20] ^= 1;
        assert_eq!(run(&mut receiver, Context::unprotect_rtp, &damaged), None);
        assert_eq!(run(&mut receiver, Context::unprotect_rtp, &sealed).unwrap(), plain);
    }

    // rfc 7714 17.1
    #[test]
    fn gcm_rtcp_matches_rfc_7714() {
        let (key, salt) = gcm_keys();
        let keys = SessionKeys { encryption: &key, salt: &salt, auth: &[] };
        let sealed = hex(
            "81c8000d4d61727363e94885dcdab67ca727d7662f6b7e997ff5c0f76c06f32dc676a5f1730d6fda4ce09b4686303ded0bb9275bc84aa45896cf4d2fc5abf87245d9eade800005d4",
        );
        let plain = run(&mut Context::new(true, &keys, &keys).unwrap(), Context::unprotect_rtcp, &sealed).unwrap();
        assert_eq!(
            to_hex(&plain),
            format!("81c8000d4d6172734e5450314e545032525450200000042a0000e9304c756e61{}", "deadbeef".repeat(5)),
        );
    }

    #[test]
    fn audio_and_video_sizes_round_trip_and_replays_and_damage_are_refused() {
        for gcm in [false, true] {
            let salt = vec![9u8; if gcm { 12 } else { 14 }];
            let mut sender = master(gcm, &[7; 16], &salt);
            let mut receiver = master(gcm, &[7; 16], &salt);
            for (seq, size) in (0..300u16).zip([160, 1100].into_iter().cycle()) {
                let packet = rtp(seq, size);
                let sealed = run(&mut sender, Context::protect_rtp, &packet).unwrap();
                assert_eq!(sealed.len(), packet.len() + if gcm { GCM_TAG } else { CM_TAG });
                assert_ne!(sealed[12..packet.len()], packet[12..]);
                let mut damaged = sealed.clone();
                *damaged.last_mut().unwrap() ^= 0x80;
                assert_eq!(run(&mut receiver, Context::unprotect_rtp, &damaged), None, "gcm {gcm} seq {seq}: a damaged tag");
                assert_eq!(run(&mut receiver, Context::unprotect_rtp, &sealed).unwrap(), packet, "gcm {gcm} seq {seq}");
                assert_eq!(run(&mut receiver, Context::unprotect_rtp, &sealed), None, "gcm {gcm} seq {seq}: a replay");
            }
            let rtcp = hex("80c80006123456780000000100000002000000030000000400000005");
            let sealed = run(&mut sender, Context::protect_rtcp, &rtcp).unwrap();
            let mut damaged = sealed.clone();
            damaged[10] ^= 1;
            assert_eq!(run(&mut receiver, Context::unprotect_rtcp, &damaged), None);
            assert_eq!(run(&mut receiver, Context::unprotect_rtcp, &sealed).unwrap(), rtcp);
            assert_eq!(run(&mut receiver, Context::unprotect_rtcp, &sealed), None);
        }
    }

    #[test]
    fn the_rollover_counter_follows_a_wrap_with_reordering() {
        for gcm in [false, true] {
            let salt = vec![3u8; if gcm { 12 } else { 14 }];
            let mut sender = master(gcm, &[5; 16], &salt);
            let mut receiver = master(gcm, &[5; 16], &salt);
            let mut sealed: Vec<_> = (0xfff0u32..0x1_0010)
                .map(|i| {
                    let packet = rtp(i as u16, 160);
                    let out = run(&mut sender, Context::protect_rtp, &packet).unwrap();
                    (packet, out)
                })
                .collect();
            // two swapped around the wrap
            sealed.swap(15, 16);
            for (i, (packet, out)) in sealed.iter().enumerate() {
                assert_eq!(run(&mut receiver, Context::unprotect_rtp, out).as_ref(), Some(packet), "gcm {gcm} packet {i}");
            }
            assert_eq!(receiver.streams[&0x12345678].roc, 1);
            assert_eq!(run(&mut receiver, Context::unprotect_rtp, &sealed[20].1), None, "an old one is a replay");
            // a packet keyed under the old rollover counter after the wrap does not authenticate under the new one
            let mut stale = master(gcm, &[5; 16], &salt);
            let late = run(&mut stale, Context::protect_rtp, &rtp(0x0020, 160)).unwrap();
            assert_eq!(run(&mut receiver, Context::unprotect_rtp, &late), None);
        }
    }

    #[test]
    fn wrong_key_lengths_and_non_rtp_are_refused() {
        let key = [1u8; 16];
        assert!(Context::new(false, &SessionKeys { encryption: &key, salt: &[0; 12], auth: &[0; 20] }, &SessionKeys { encryption: &key, salt: &[0; 14], auth: &[0; 20] }).is_none());
        assert!(Context::new(false, &SessionKeys { encryption: &key, salt: &[0; 14], auth: &[] }, &SessionKeys { encryption: &key, salt: &[0; 14], auth: &[0; 20] }).is_none());
        let mut context = master(true, &key, &[0; 12]);
        assert_eq!(run(&mut context, Context::protect_rtp, &[0x40; 20]), None);
        assert_eq!(run(&mut context, Context::unprotect_rtp, &rtp(1, 2)[..14]), None);
        assert_eq!(run(&mut context, Context::protect_rtcp, &[0x80; 7]), None);
    }
}
