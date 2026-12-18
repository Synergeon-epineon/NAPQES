//! Key schedule and nested seal/open for the portal shield, suite 0x0001:
//! `core -> NAPQES v8 (Frame F) -> AES-256-GCM`, keyed from one HPKE
//! export-only context. Specification: `docs/NAPQES_PORTAL_SHIELD_SPEC.md`
//! sections 4 to 6.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use super::hpke::{self, ExportContext};
use crate::{
    decrypt_bytes_v8_key, encrypt_bytes_v8_with_profile_key, NapqesKey, PadProfile, DEFAULT_KEY_COUNT,
    MAX_KEY_PRIME, MIN_KEY_PRIME, SK_SIZE,
};

pub const MAGIC: &[u8; 4] = b"NQSE";
pub const ENVELOPE_VERSION: u8 = 1;
/// Classical: HPKE DHKEM(X25519). NOT quantum-safe; transitional only.
pub const SUITE_NAPQES_V8_AES256GCM_HPKE_X25519: u16 = 0x0001;
/// Post-quantum hybrid: HPKE with X-Wing (ML-KEM-768 + X25519).
pub const SUITE_NAPQES_V8_AES256GCM_HPKE_XWING: u16 = 0x0003;
/// Header bytes before `enc`, and after it (`core_len`).
const HDR_PRE: usize = 53;
const HDR_POST: usize = 4;
const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const PRIME_STREAM_LEN: usize = 8160; // 255 * 32, the HKDF-SHA256 maximum
const PRIME_SPAN: u32 = 14_000_000; // draws >= this are rejected (unbiased)

/// Length of the HPKE encapsulation `enc` for a suite.
pub fn enc_len(suite_id: u16) -> Option<usize> {
    match suite_id {
        SUITE_NAPQES_V8_AES256GCM_HPKE_X25519 => Some(32),
        SUITE_NAPQES_V8_AES256GCM_HPKE_XWING => Some(hpke::XWING_ENC_LEN),
        _ => None,
    }
}

/// Full header length for a suite (89 for suite 1, 1177 for suite 3).
pub fn header_len(suite_id: u16) -> Option<usize> {
    enc_len(suite_id).map(|e| HDR_PRE + e + HDR_POST)
}

/// Generic failure: every rejection after the length gate looks the same.
#[derive(Debug, PartialEq, Eq)]
pub struct OpenError;

/// Frame id to NAPQES frame size F (codepoints).
pub fn frame_size(frame_id: u8) -> Option<usize> {
    match frame_id {
        0 => Some(64),
        1 => Some(128),
        2 => Some(256),
        3 => Some(1024),
        _ => None,
    }
}

/// Size in bytes of the sealed core for a frame: GCM nonce + NAPQES v8
/// ciphertext `48 + 160 * (F + 2)` + GCM tag.
pub fn core_ct_len(frame: usize) -> usize {
    GCM_NONCE_LEN + 48 + 160 * (frame + 2) + GCM_TAG_LEN
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub flags: u8,
    pub suite_id: u16,
    pub gen: u32,
    pub kid: [u8; 8],
    pub frame_id: u8,
    pub chal: [u8; 16],
    pub intent_id: [u8; 16],
    /// HPKE encapsulation: 32 bytes (suite 1) or 1120 bytes (suite 3).
    pub enc: Vec<u8>,
    pub core_len: u32,
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(HDR_PRE + self.enc.len() + HDR_POST);
        b.extend_from_slice(MAGIC);
        b.push(ENVELOPE_VERSION);
        b.push(self.flags);
        b.extend_from_slice(&self.suite_id.to_be_bytes());
        b.extend_from_slice(&self.gen.to_be_bytes());
        b.extend_from_slice(&self.kid);
        b.push(self.frame_id);
        b.extend_from_slice(&self.chal);
        b.extend_from_slice(&self.intent_id);
        b.extend_from_slice(&self.enc);
        b.extend_from_slice(&self.core_len.to_be_bytes());
        b
    }

    /// Parse and apply the cheap structural checks that precede any crypto.
    pub fn decode(b: &[u8]) -> Result<Header, OpenError> {
        if b.len() < HDR_PRE || &b[0..4] != MAGIC || b[4] != ENVELOPE_VERSION {
            return Err(OpenError);
        }
        let suite_id = u16::from_be_bytes([b[6], b[7]]);
        let hl = header_len(suite_id).ok_or(OpenError)?;
        if b.len() < hl {
            return Err(OpenError);
        }
        let el = hl - HDR_PRE - HDR_POST;
        let h = Header {
            flags: b[5],
            suite_id,
            gen: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
            kid: b[12..20].try_into().unwrap(),
            frame_id: b[20],
            chal: b[21..37].try_into().unwrap(),
            intent_id: b[37..53].try_into().unwrap(),
            enc: b[HDR_PRE..HDR_PRE + el].to_vec(),
            core_len: u32::from_be_bytes(b[HDR_PRE + el..hl].try_into().unwrap()),
        };
        let frame = frame_size(h.frame_id).ok_or(OpenError)?;
        if h.flags != 0 || h.core_len as usize != core_ct_len(frame) {
            return Err(OpenError);
        }
        Ok(h)
    }
}

/// Server-known request context bound into the transcript. The server
/// builds this from its own routing state, never from client-supplied AAD.
pub struct Route<'a> {
    pub method: &'a str,
    pub route_id: &'a str,
    pub origin: &'a str,
}

fn lp(out: &mut Vec<u8>, x: &[u8]) -> Result<(), String> {
    let n = u16::try_from(x.len()).map_err(|_| "field too long".to_string())?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(x);
    Ok(())
}

/// HPKE `info`: "NQSE1" || suite(2) || gen(4) || kid(8) || chal(16).
pub fn hpke_info(h: &Header) -> Vec<u8> {
    let mut v = b"NQSE1".to_vec();
    v.extend_from_slice(&h.suite_id.to_be_bytes());
    v.extend_from_slice(&h.gen.to_be_bytes());
    v.extend_from_slice(&h.kid);
    v.extend_from_slice(&h.chal);
    v
}

/// Transcript hash `th` binding the full header and the request context.
pub fn transcript(hdr_bytes: &[u8], route: &Route) -> Result<[u8; 32], String> {
    let mut v = b"NQSE1/th".to_vec();
    lp(&mut v, hdr_bytes)?;
    lp(&mut v, route.method.to_ascii_uppercase().as_bytes())?;
    lp(&mut v, route.route_id.as_bytes())?;
    lp(&mut v, route.origin.as_bytes())?;
    Ok(Sha256::digest(&v).into())
}

fn is_prime(n: u64) -> bool {
    // Deterministic Miller-Rabin; bases {2,3,5,7} are exact below 3,215,031,751.
    if n < 2 {
        return false;
    }
    for p in [2u64, 3, 5, 7] {
        if n == p {
            return true;
        }
        if n % p == 0 {
            return false;
        }
    }
    let (mut d, mut r) = (n - 1, 0u32);
    while d % 2 == 0 {
        d /= 2;
        r += 1;
    }
    let mulmod = |a: u64, b: u64| ((a as u128 * b as u128) % n as u128) as u64;
    let powmod = |mut b: u64, mut e: u64| {
        let mut acc = 1u64;
        while e > 0 {
            if e & 1 == 1 {
                acc = mulmod(acc, b);
            }
            b = mulmod(b, b);
            e >>= 1;
        }
        acc
    };
    'witness: for a in [2u64, 3, 5, 7] {
        let mut x = powmod(a, d);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 0..r - 1 {
            x = mulmod(x, x);
            if x == n - 1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

/// Derive the v8 key from the 64-byte export `E_n`:
/// `sk = HKDF-Expand(E_n[0:32], "nqse1/v8/sk", 32)`; primes by unbiased
/// 24-bit rejection sampling over one fixed-length HKDF-Expand stream.
pub fn derive_v8_key(e_n: &[u8]) -> Result<NapqesKey, String> {
    if e_n.len() != 64 {
        return Err("E_n must be 64 bytes".into());
    }
    let hk_sk = Hkdf::<Sha256>::from_prk(&e_n[0..32]).map_err(|_| "prk")?;
    let mut sk = [0u8; SK_SIZE];
    hk_sk.expand(b"nqse1/v8/sk", &mut sk).map_err(|_| "expand")?;

    let hk_p = Hkdf::<Sha256>::from_prk(&e_n[32..64]).map_err(|_| "prk")?;
    let mut stream = vec![0u8; PRIME_STREAM_LEN];
    hk_p.expand(b"nqse1/v8/primes", &mut stream).map_err(|_| "expand")?;

    let mut primes: Vec<u64> = Vec::with_capacity(DEFAULT_KEY_COUNT);
    for c in stream.chunks_exact(3) {
        let draw = (u32::from(c[0]) << 16 | u32::from(c[1]) << 8 | u32::from(c[2])) & 0x00FF_FFFF;
        if draw >= PRIME_SPAN {
            continue;
        }
        let cand = MIN_KEY_PRIME + u64::from(draw);
        if cand > MAX_KEY_PRIME || !is_prime(cand) || primes.contains(&cand) {
            continue;
        }
        primes.push(cand);
        if primes.len() == DEFAULT_KEY_COUNT {
            return NapqesKey::new(primes, sk);
        }
    }
    Err("prime stream exhausted".into())
}

struct Keys {
    napqes: NapqesKey,
    k_a: [u8; 32],
    e_a2: [u8; 32],
}

fn derive_keys_ex(ctx: &ExportContext, th: &[u8; 32]) -> Result<(Keys, [u8; 64]), String> {
    let mut c_n = b"nqse1/napqes-v8".to_vec();
    c_n.extend_from_slice(th);
    let mut c_a = b"nqse1/aes256gcm".to_vec();
    c_a.extend_from_slice(th);
    let mut c_a2 = b"nqse1/aes256gcm-nonce".to_vec();
    c_a2.extend_from_slice(th);
    let e_n: [u8; 64] = ctx.export(&c_n, 64)?.try_into().expect("64");
    let k_a: [u8; 32] = ctx.export(&c_a, 32)?.try_into().expect("32");
    let e_a2: [u8; 32] = ctx.export(&c_a2, 32)?.try_into().expect("32");
    Ok((Keys { napqes: derive_v8_key(&e_n)?, k_a, e_a2 }, e_n))
}

fn derive_keys(ctx: &ExportContext, th: &[u8; 32]) -> Result<Keys, String> {
    derive_keys_ex(ctx, th).map(|(k, _)| k)
}

fn aad(label: &[u8], th: &[u8; 32]) -> Vec<u8> {
    let mut v = label.to_vec();
    v.extend_from_slice(th);
    v
}

fn synthetic_nonce(e_a2: &[u8; 32], inner_ct: &[u8]) -> [u8; GCM_NONCE_LEN] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(e_a2).expect("any key length");
    m.update(inner_ct);
    let full = m.finalize().into_bytes();
    full[..GCM_NONCE_LEN].try_into().unwrap()
}

/// Map binary core bytes to text for the text-only v8 API (byte -> U+00xx).
pub fn core_to_text(core: &[u8]) -> String {
    core.iter().map(|&b| char::from(b)).collect()
}

fn text_to_core(s: &str) -> Result<Vec<u8>, OpenError> {
    s.chars().map(|c| u8::try_from(u32::from(c)).map_err(|_| OpenError)).collect()
}

/// Shared setup for sealing: finalize the header (including `enc`), bind it
/// into the transcript and derive all keys. `eph` is a test hook:
/// 32 bytes for suite 1, 64 bytes of KEM randomness for suite 3.
fn prepare(
    pk_r: &[u8],
    mut hdr: Header,
    route: &Route,
    eph: Option<&[u8]>,
) -> Result<(Header, Vec<u8>, [u8; 32], Keys, [u8; 64]), String> {
    let frame = frame_size(hdr.frame_id).ok_or("bad frame")?;
    hdr.flags = 0;
    hdr.core_len = core_ct_len(frame) as u32;

    // enc depends only on the KEM randomness, so derive it first, then bind
    // the complete header (with enc) into the transcript.
    let info = hpke_info(&hdr);
    let (enc, ctx) = match hdr.suite_id {
        SUITE_NAPQES_V8_AES256GCM_HPKE_X25519 => {
            let pk: [u8; 32] = pk_r.try_into().map_err(|_| "recipient key must be 32 bytes")?;
            let (enc, ctx) = match eph {
                Some(e) => hpke::setup_base_s_with_ephemeral(
                    &pk,
                    e.try_into().map_err(|_| "ephemeral must be 32 bytes")?,
                    &info,
                )?,
                None => hpke::setup_base_s(&pk, &info)?,
            };
            (enc.to_vec(), ctx)
        }
        SUITE_NAPQES_V8_AES256GCM_HPKE_XWING => match eph {
            Some(e) => hpke::xwing_setup_base_s_with_randomness(
                pk_r,
                e.try_into().map_err(|_| "randomness must be 64 bytes")?,
                &info,
            )?,
            None => hpke::xwing_setup_base_s(pk_r, &info)?,
        },
        _ => return Err("unsupported suite".into()),
    };
    hdr.enc = enc;
    let hdr_bytes = hdr.encode();
    let th = transcript(&hdr_bytes, route)?;
    let (keys, e_n) = derive_keys_ex(&ctx, &th)?;
    Ok((hdr, hdr_bytes, th, keys, e_n))
}

/// Intermediate values for cross-language test vectors. Not for production use.
#[doc(hidden)]
pub struct VectorMaterial {
    pub enc: Vec<u8>,
    pub th: [u8; 32],
    pub e_n: Vec<u8>,
    pub k_a: Vec<u8>,
    pub e_a2: Vec<u8>,
    pub sk: Vec<u8>,
    pub primes: Vec<u64>,
}

#[doc(hidden)]
pub fn vector_material(
    pk_r: &[u8],
    hdr: Header,
    route: &Route,
    eph: &[u8],
) -> Result<VectorMaterial, String> {
    let (h, _, th, keys, e_n) = prepare(pk_r, hdr, route, Some(eph))?;
    Ok(VectorMaterial {
        enc: h.enc,
        th,
        e_n: e_n.to_vec(),
        k_a: keys.k_a.to_vec(),
        e_a2: keys.e_a2.to_vec(),
        sk: keys.napqes.sk().to_vec(),
        primes: keys.napqes.primes().to_vec(),
    })
}

/// Seal `core` into a full envelope (header || core_ct). The header's
/// `suite_id` selects the KEM; `pk_r` is the matching recipient public key.
///
/// `eph` is a test hook for deterministic vectors; production callers pass
/// `None` so fresh randomness is drawn from the platform CSPRNG.
pub fn seal_core(
    pk_r: &[u8],
    hdr: Header,
    route: &Route,
    core: &[u8],
    eph: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let frame = frame_size(hdr.frame_id).ok_or("bad frame")?;
    if core.len() >= frame {
        return Err("core too large for frame".into());
    }
    let (hdr, hdr_bytes, th, keys, _) = prepare(pk_r, hdr, route, eph)?;

    let inner = encrypt_bytes_v8_with_profile_key(
        &core_to_text(core),
        &keys.napqes,
        &aad(b"nqse1/inner", &th),
        PadProfile::Frame(frame as u32),
    )?;
    let nonce = synthetic_nonce(&keys.e_a2, &inner);
    let gcm = Aes256Gcm::new_from_slice(&keys.k_a).map_err(|_| "gcm key")?;
    let outer = gcm
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &inner, aad: &aad(b"nqse1/outer", &th) })
        .map_err(|_| "gcm encrypt")?;

    let mut env = Vec::with_capacity(hdr_bytes.len() + GCM_NONCE_LEN + outer.len());
    env.extend_from_slice(&hdr_bytes);
    env.extend_from_slice(&nonce);
    env.extend_from_slice(&outer);
    debug_assert_eq!(env.len(), hdr_bytes.len() + hdr.core_len as usize);
    Ok(env)
}

/// Open an envelope. Every failure after the structural gate returns the same
/// [`OpenError`]. The caller must already have enforced policy limits
/// (suite, `gen` floor, `kid`, `chal` single-use) before calling this.
/// `sk_r` is the X25519 secret (suite 1) or the 32-byte X-Wing seed (suite 3).
pub fn open_envelope(sk_r: &[u8; 32], env: &[u8], route: &Route) -> Result<(Header, Vec<u8>), OpenError> {
    let hdr = Header::decode(env)?;
    let hl = header_len(hdr.suite_id).ok_or(OpenError)?;
    if env.len() != hl + hdr.core_len as usize {
        return Err(OpenError);
    }
    let hdr_bytes = &env[..hl];
    let body = &env[hl..];
    let info = hpke_info(&hdr);
    let ctx = match hdr.suite_id {
        SUITE_NAPQES_V8_AES256GCM_HPKE_X25519 => {
            let enc: [u8; 32] = hdr.enc.as_slice().try_into().map_err(|_| OpenError)?;
            hpke::setup_base_r(&enc, sk_r, &info)
        }
        _ => hpke::xwing_setup_base_r(&hdr.enc, sk_r, &info),
    }
    .map_err(|_| OpenError)?;
    let th = transcript(hdr_bytes, route).map_err(|_| OpenError)?;
    let keys = derive_keys(&ctx, &th).map_err(|_| OpenError)?;

    let (nonce, ct) = body.split_at(GCM_NONCE_LEN);
    let gcm = Aes256Gcm::new_from_slice(&keys.k_a).map_err(|_| OpenError)?;
    let inner = gcm
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad(b"nqse1/outer", &th) })
        .map_err(|_| OpenError)?;
    if synthetic_nonce(&keys.e_a2, &inner) != nonce {
        return Err(OpenError);
    }
    let text = decrypt_bytes_v8_key(&inner, &keys.napqes, &aad(b"nqse1/inner", &th))
        .map_err(|_| OpenError)?;
    Ok((hdr, text_to_core(&text)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route() -> Route<'static> {
        Route { method: "post", route_id: "login", origin: "https://portal.example" }
    }
    fn hdr_for(suite_id: u16, frame_id: u8) -> Header {
        Header {
            flags: 0,
            suite_id,
            gen: 7,
            kid: [1; 8],
            frame_id,
            chal: [2; 16],
            intent_id: [3; 16],
            enc: Vec::new(),
            core_len: 0,
        }
    }
    fn hdr(frame_id: u8) -> Header {
        hdr_for(SUITE_NAPQES_V8_AES256GCM_HPKE_X25519, frame_id)
    }
    fn keypair() -> ([u8; 32], Vec<u8>) {
        let sk = [0x42u8; 32];
        (sk, hpke::public_key(&sk).to_vec())
    }
    fn pq_keypair() -> ([u8; 32], Vec<u8>) {
        let sk = [0x77u8; 32];
        (sk, hpke::xwing_public_key(&sk))
    }

    #[test]
    fn roundtrip_and_sizes() {
        let (sk, pk) = keypair();
        for (fid, f) in [(0u8, 64usize), (1, 128)] {
            let core: Vec<u8> = (0..66u8.min(f as u8 - 1)).collect();
            let env = seal_core(&pk, hdr(fid), &route(), &core, None).unwrap();
            assert_eq!(env.len(), 89 + core_ct_len(f));
            let (h, out) = open_envelope(&sk, &env, &route()).unwrap();
            assert_eq!(out, core);
            assert_eq!(h.gen, 7);
        }
        // exact v8 sizes from the spec: 48 + 160*(F+2)
        assert_eq!(core_ct_len(128) - 12 - 16, 20_848);
        assert_eq!(core_ct_len(1024) - 12 - 16, 164_208);
    }

    #[test]
    fn post_quantum_suite_roundtrip_and_sizes() {
        let (sk, pk) = pq_keypair();
        let pq = SUITE_NAPQES_V8_AES256GCM_HPKE_XWING;
        for (fid, f) in [(0u8, 64usize), (1, 128)] {
            let core: Vec<u8> = (0..(f as u8 - 1)).collect();
            let env = seal_core(&pk, hdr_for(pq, fid), &route(), &core, None).unwrap();
            assert_eq!(env.len(), 1177 + core_ct_len(f));
            assert_eq!(header_len(pq), Some(1177));
            let (h, out) = open_envelope(&sk, &env, &route()).unwrap();
            assert_eq!((out, h.suite_id, h.enc.len()), (core, pq, 1120));
        }
        // a PQ envelope never opens under a classical key of the same bytes
        let (csk, _) = keypair();
        let env = seal_core(&pk, hdr_for(pq, 0), &route(), b"x", None).unwrap();
        assert!(open_envelope(&csk, &env, &route()).is_err());
    }

    #[test]
    fn suites_do_not_cross_open_or_downgrade() {
        // Relabel a PQ envelope as classical (and vice versa): must be rejected.
        let (_, pk) = pq_keypair();
        let env = seal_core(&pk, hdr_for(SUITE_NAPQES_V8_AES256GCM_HPKE_XWING, 0), &route(), b"x", None).unwrap();
        let mut t = env.clone();
        t[6..8].copy_from_slice(&SUITE_NAPQES_V8_AES256GCM_HPKE_X25519.to_be_bytes());
        assert!(open_envelope(&[0x77; 32], &t, &route()).is_err());
        assert!(Header::decode(&{
            let mut u = env.clone();
            u[6..8].copy_from_slice(&0x0002u16.to_be_bytes());
            u
        })
        .is_err());
    }

    #[test]
    fn every_flipped_byte_and_context_change_is_rejected() {
        let (sk, pk) = keypair();
        let core = vec![0xAB; 40];
        let env = seal_core(&pk, hdr(0), &route(), &core, Some(&[5; 32])).unwrap();
        assert!(open_envelope(&sk, &env, &route()).is_ok());
        for i in (0..env.len()).step_by(37).chain(0..89) {
            let mut t = env.clone();
            t[i] ^= 1;
            assert!(open_envelope(&sk, &t, &route()).is_err(), "byte {i}");
        }
        let other = Route { method: "POST", route_id: "pay", origin: "https://portal.example" };
        assert!(open_envelope(&sk, &env, &other).is_err());
        let other = Route { method: "POST", route_id: "login", origin: "https://evil.example" };
        assert!(open_envelope(&sk, &env, &other).is_err());
        assert!(open_envelope(&[0x43; 32], &env, &route()).is_err());
        assert!(open_envelope(&sk, &env[..env.len() - 1], &route()).is_err());
    }

    #[test]
    fn post_quantum_every_header_byte_and_sampled_body_flip_is_rejected() {
        let (sk, pk) = pq_keypair();
        let pq = SUITE_NAPQES_V8_AES256GCM_HPKE_XWING;
        let env = seal_core(&pk, hdr_for(pq, 0), &route(), &[0xCD; 40], Some(&[6; 64])).unwrap();
        assert!(open_envelope(&sk, &env, &route()).is_ok());
        for i in (0..env.len()).step_by(61).chain(0..1177) {
            let mut t = env.clone();
            t[i] ^= 1;
            assert!(open_envelope(&sk, &t, &route()).is_err(), "byte {i}");
        }
    }

    #[test]
    fn deterministic_with_fixed_randomness_and_core_limit() {
        let (_, pk) = keypair();
        let a = seal_core(&pk, hdr(0), &route(), b"x", Some(&[9; 32])).unwrap();
        let b = seal_core(&pk, hdr(0), &route(), b"x", Some(&[9; 32])).unwrap();
        assert_eq!(a, b);
        assert!(seal_core(&pk, hdr(0), &route(), &[0u8; 64], None).is_err()); // n == F
        assert!(seal_core(&pk, hdr(0), &route(), &[0u8; 63], None).is_ok()); // n == F-1
        let (_, ppk) = pq_keypair();
        let pq = hdr_for(SUITE_NAPQES_V8_AES256GCM_HPKE_XWING, 0);
        let p = seal_core(&ppk, pq.clone(), &route(), b"x", Some(&[9; 64])).unwrap();
        assert_eq!(p, seal_core(&ppk, pq, &route(), b"x", Some(&[9; 64])).unwrap());
    }

    #[test]
    fn prime_derivation_is_deterministic_valid_and_ordered() {
        let e_n: Vec<u8> = (0..64u8).collect();
        let k1 = derive_v8_key(&e_n).unwrap();
        let k2 = derive_v8_key(&e_n).unwrap();
        assert_eq!(k1.primes(), k2.primes());
        assert_eq!(k1.primes().len(), DEFAULT_KEY_COUNT);
        assert!(k1.primes().iter().all(|&p| is_prime(p) && (MIN_KEY_PRIME..=MAX_KEY_PRIME).contains(&p)));
        let mut e2 = e_n.clone();
        e2[63] ^= 1;
        assert_ne!(derive_v8_key(&e2).unwrap().primes(), k1.primes());
    }

    #[test]
    fn miller_rabin_matches_trial_division() {
        let td = |n: u64| n >= 2 && (2..).take_while(|d| d * d <= n).all(|d| n % d != 0);
        for n in (1_000_000u64..1_003_000).chain(14_997_000..15_000_000) {
            assert_eq!(is_prime(n), td(n), "{n}");
        }
    }
}
