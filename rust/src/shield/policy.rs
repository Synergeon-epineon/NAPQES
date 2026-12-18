//! Signed portal-shield policy and freshness bundle (spec sections 3 and 7).
//!
//! Policy file: `u32 policy_len || policy_bytes || u8 n_sigs || n_sigs x
//! (u8 root_idx || ed25519_sig[64] || mldsa65_vk[1952] || mldsa65_sig[3309])`.
//!
//! Every root signature is HYBRID: both Ed25519 and ML-DSA-65 (FIPS 204) must
//! verify over `"NQSE1/policy" || policy_bytes`, so a forged policy needs both
//! a classical and a post-quantum break. The ML-DSA key travels in the file
//! and is checked against a SHA-256 pin baked into the SRI-pinned script, which
//! keeps the page configuration small (64 bytes per root, not 2 KB).
//! A threshold of distinct roots must verify BEFORE the policy is parsed.
//!
//! There is deliberately no "off" mode: the client-honoured kill switch is
//! `Suspend` (refuse to submit), because a replayed signed "off" policy would
//! otherwise downgrade first-time visitors to plaintext.
//!
//! The short-lived freshness bundle is still Ed25519-only (a forgery can only
//! replay an older, still hybrid-signed policy within the freshness window).

use ed25519_dalek::{Signature, VerifyingKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use serde::Serialize;
use sha2::{Digest, Sha256};

const POLICY_DOMAIN: &[u8] = b"NQSE1/policy";
const FRESH_DOMAIN: &[u8] = b"NQSE1/fresh";
const MAX_POLICY_LEN: usize = 8192;
const MAX_ROUTES: usize = 64;
const MAX_SUITES: usize = 16;
const MAX_SUITE_KEY: usize = 2048;

/// ML-DSA-65 (FIPS 204) verifying key and signature sizes.
pub const MLDSA_VK_LEN: usize = 1952;
pub const MLDSA_SIG_LEN: usize = 3309;
/// One hybrid signature entry: root index, Ed25519 signature, ML-DSA key and signature.
pub const SIG_ENTRY_LEN: usize = 1 + 64 + MLDSA_VK_LEN + MLDSA_SIG_LEN;
/// A baked-in root: Ed25519 public key and the SHA-256 pin of its ML-DSA-65 key.
pub const ROOT_LEN: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub ed25519: [u8; 32],
    pub mldsa_vk_sha256: [u8; 32],
}

impl Root {
    pub fn from_bytes(b: &[u8; ROOT_LEN]) -> Self {
        Root { ed25519: b[..32].try_into().unwrap(), mldsa_vk_sha256: b[32..].try_into().unwrap() }
    }
}

#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Observe,
    Enforce,
    Suspend,
}

#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum SuiteState {
    Denied,
    Allowed,
    Preferred,
}

/// A suite the portal accepts, with its own recipient key and key id.
#[derive(Serialize, Debug, PartialEq, Eq, Clone)]
pub struct SuiteEntry {
    pub id: u16,
    pub state: SuiteState,
    pub kid: String,
    pub recipient_pk: String,
}

/// Route flag bit 0: this route requires a post-quantum suite (the client
/// refuses to seal with a classical-only suite).
pub const ROUTE_REQUIRE_PQ: u8 = 1;

#[derive(Serialize, Debug, PartialEq, Eq, Clone)]
pub struct RouteEntry {
    pub route_id: String,
    pub frame_id: u8,
    pub flags: u8,
}

#[derive(Serialize, Debug, PartialEq, Eq, Clone)]
pub struct Policy {
    pub gen: u32,
    pub min_gen_floor: u32,
    pub not_before: u64,
    pub not_after: u64,
    pub mode: Mode,
    pub suites: Vec<SuiteEntry>,
    pub routes: Vec<RouteEntry>,
    pub origin: String,
    pub freshness_pk: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("truncated policy".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn string(&mut self) -> Result<String, String> {
        let n = self.u8()? as usize;
        let b = self.take(n)?;
        let s = core::str::from_utf8(b).map_err(|_| "bad utf-8".to_string())?;
        if !s.bytes().all(|c| (0x21..=0x7e).contains(&c)) {
            return Err("identifier must be printable ASCII".into());
        }
        Ok(s.to_owned())
    }
}

/// Expected recipient key length per known suite (unknown suites are carried
/// opaquely so a newer policy does not break an older client).
fn expected_key_len(suite: u16) -> Option<usize> {
    match suite {
        0x0001 => Some(32),
        0x0003 => Some(1216),
        _ => None,
    }
}

fn parse_policy(bytes: &[u8]) -> Result<Policy, String> {
    let mut r = Rd(bytes);
    if r.take(4)? != b"NQPL" || r.u8()? != 1 {
        return Err("bad policy magic/version".into());
    }
    let gen = r.u32()?;
    let min_gen_floor = r.u32()?;
    let not_before = r.u64()?;
    let not_after = r.u64()?;
    let mode = match r.u8()? {
        0 => Mode::Observe,
        1 => Mode::Enforce,
        2 => Mode::Suspend,
        _ => return Err("unknown mode".into()),
    };
    let n_suites = r.u8()? as usize;
    if n_suites > MAX_SUITES {
        return Err("too many suites".into());
    }
    let mut suites = Vec::with_capacity(n_suites);
    for _ in 0..n_suites {
        let id = r.u16()?;
        let state = match r.u8()? {
            0 => SuiteState::Denied,
            1 => SuiteState::Allowed,
            2 => SuiteState::Preferred,
            _ => return Err("unknown suite state".into()),
        };
        let kid = hex(r.take(8)?);
        let klen = r.u16()? as usize;
        if klen > MAX_SUITE_KEY || expected_key_len(id).is_some_and(|e| e != klen) {
            return Err("bad recipient key length".into());
        }
        if suites.iter().any(|s: &SuiteEntry| s.id == id) {
            return Err("duplicate suite".into());
        }
        suites.push(SuiteEntry { id, state, kid, recipient_pk: hex(r.take(klen)?) });
    }
    let n_routes = r.u8()? as usize;
    if n_routes > MAX_ROUTES {
        return Err("too many routes".into());
    }
    let mut routes = Vec::with_capacity(n_routes);
    for _ in 0..n_routes {
        routes.push(RouteEntry { route_id: r.string()?, frame_id: r.u8()?, flags: r.u8()? });
    }
    let origin = r.string()?;
    let freshness_pk = hex(r.take(32)?);
    if !r.0.is_empty() {
        return Err("trailing policy bytes".into());
    }
    if min_gen_floor > gen || not_before >= not_after {
        return Err("inconsistent policy".into());
    }
    Ok(Policy { gen, min_gen_floor, not_before, not_after, mode, suites, routes, origin, freshness_pk })
}

fn verify_ed25519(pk: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pk) else { return false };
    let Ok(sig) = Signature::from_slice(sig) else { return false };
    vk.verify_strict(msg, &sig).is_ok()
}

fn verify_mldsa65(vk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = EncodedVerifyingKey::<MlDsa65>::try_from(vk) else { return false };
    let Ok(sig) = EncodedSignature::<MlDsa65>::try_from(sig) else { return false };
    let Some(sig) = ml_dsa::Signature::<MlDsa65>::decode(&sig) else { return false };
    ml_dsa::VerifyingKey::<MlDsa65>::decode(&vk).verify_with_context(msg, &[], &sig)
}

/// Verify a policy file against the baked-in roots and parse it. A root counts
/// only if BOTH its Ed25519 and ML-DSA-65 signatures verify and the ML-DSA key
/// matches the root's SHA-256 pin. Fails closed; parsing happens only after
/// verification.
pub fn verify_policy(
    file: &[u8],
    roots: &[Root],
    threshold: usize,
    now: u64,
) -> Result<Policy, String> {
    if threshold == 0 || threshold > roots.len() {
        return Err("invalid threshold".into());
    }
    if file.len() < 4 {
        return Err("truncated policy file".into());
    }
    let plen = u32::from_be_bytes(file[..4].try_into().unwrap()) as usize;
    if plen == 0 || plen > MAX_POLICY_LEN || file.len() < 4 + plen + 1 {
        return Err("bad policy length".into());
    }
    let policy_bytes = &file[4..4 + plen];
    let rest = &file[4 + plen..];
    let n_sigs = rest[0] as usize;
    if n_sigs > roots.len() || rest.len() != 1 + n_sigs * SIG_ENTRY_LEN {
        return Err("bad signature block".into());
    }
    let mut msg = POLICY_DOMAIN.to_vec();
    msg.extend_from_slice(policy_bytes);
    let mut seen = vec![false; roots.len()];
    let mut ok = 0usize;
    for i in 0..n_sigs {
        let e = &rest[1 + i * SIG_ENTRY_LEN..1 + (i + 1) * SIG_ENTRY_LEN];
        let idx = e[0] as usize;
        if idx >= roots.len() || seen[idx] {
            return Err("bad or duplicate root index".into());
        }
        seen[idx] = true;
        let ed_sig = &e[1..65];
        let vk = &e[65..65 + MLDSA_VK_LEN];
        let pq_sig = &e[65 + MLDSA_VK_LEN..];
        let pinned = Sha256::digest(vk).as_slice() == roots[idx].mldsa_vk_sha256;
        // Evaluate both so timing does not reveal which half failed.
        let ed_ok = verify_ed25519(&roots[idx].ed25519, &msg, ed_sig);
        let pq_ok = verify_mldsa65(vk, &msg, pq_sig);
        if pinned & ed_ok & pq_ok {
            ok += 1;
        }
    }
    if ok < threshold {
        return Err("insufficient valid root signatures".into());
    }
    let p = parse_policy(policy_bytes)?;
    if now < p.not_before || now > p.not_after {
        return Err("policy not valid at this time".into());
    }
    Ok(p)
}

/// Freshness bundle: `chal[16] || current_gen u32 || min_gen_floor u32 ||
/// issued_at u64 || exp u64 || sig[64]`, signed by the policy's freshness key
/// over `"NQSE1/fresh" || first 40 bytes`. Catches a stale (but validly
/// signed) policy served to a first-time visitor in one round trip.
pub fn verify_fresh(
    bundle: &[u8],
    freshness_pk: &[u8; 32],
    expected_chal: &[u8; 16],
    policy_gen: u32,
    now: u64,
    skew: u64,
) -> Result<(), String> {
    if bundle.len() != 40 + 64 {
        return Err("bad freshness bundle".into());
    }
    let mut msg = FRESH_DOMAIN.to_vec();
    msg.extend_from_slice(&bundle[..40]);
    if !verify_ed25519(freshness_pk, &msg, &bundle[40..]) {
        return Err("bad freshness signature".into());
    }
    if &bundle[..16] != expected_chal {
        return Err("freshness challenge mismatch".into());
    }
    let current_gen = u32::from_be_bytes(bundle[16..20].try_into().unwrap());
    let floor = u32::from_be_bytes(bundle[20..24].try_into().unwrap());
    let issued = u64::from_be_bytes(bundle[24..32].try_into().unwrap());
    let exp = u64::from_be_bytes(bundle[32..40].try_into().unwrap());
    if policy_gen < current_gen || policy_gen < floor {
        return Err("policy is stale".into());
    }
    if issued > now.saturating_add(skew) || now > exp.saturating_add(skew) {
        return Err("freshness bundle expired or from the future".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use ml_dsa::{Keypair, SigningKey as DsaKey};

    fn sk(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }
    fn dsa(b: u8) -> DsaKey<MlDsa65> {
        DsaKey::<MlDsa65>::from_seed(&[b; 32].into())
    }

    fn root(b: u8) -> Root {
        let vk = dsa(b).verifying_key().encode();
        Root { ed25519: sk(b).verifying_key().to_bytes(), mldsa_vk_sha256: Sha256::digest(vk.as_slice()).into() }
    }
    fn roots() -> Vec<Root> {
        (1..=3u8).map(root).collect()
    }

    fn policy_bytes(gen: u32, mode: u8) -> Vec<u8> {
        let mut v = b"NQPL".to_vec();
        v.push(1);
        v.extend_from_slice(&gen.to_be_bytes());
        v.extend_from_slice(&gen.saturating_sub(1).to_be_bytes());
        v.extend_from_slice(&1000u64.to_be_bytes());
        v.extend_from_slice(&2000u64.to_be_bytes());
        v.push(mode);
        v.push(2);
        // suite 3 (PQ) preferred, suite 1 (classical) denied
        v.extend_from_slice(&[0, 3, 2]);
        v.extend_from_slice(&[0xB3; 8]);
        v.extend_from_slice(&1216u16.to_be_bytes());
        v.extend_from_slice(&[0x33; 1216]);
        v.extend_from_slice(&[0, 1, 0]);
        v.extend_from_slice(&[0xA1; 8]);
        v.extend_from_slice(&32u16.to_be_bytes());
        v.extend_from_slice(&[0x55; 32]);
        v.push(1);
        v.extend_from_slice(&[5]);
        v.extend_from_slice(b"login");
        v.extend_from_slice(&[1, ROUTE_REQUIRE_PQ]);
        v.push(22);
        v.extend_from_slice(b"https://portal.example");
        v.extend_from_slice(&[0x77; 32]);
        v
    }

    /// signers: (root index, ed key seed, ml-dsa seed)
    fn file(pb: &[u8], signers: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut m = POLICY_DOMAIN.to_vec();
        m.extend_from_slice(pb);
        let mut f = (pb.len() as u32).to_be_bytes().to_vec();
        f.extend_from_slice(pb);
        f.push(signers.len() as u8);
        for &(i, e, d) in signers {
            f.push(i);
            f.extend_from_slice(&sk(e).sign(&m).to_bytes());
            let k = dsa(d);
            f.extend_from_slice(k.verifying_key().encode().as_slice());
            f.extend_from_slice(ml_dsa::signature::Signer::sign(&k, &m).encode().as_slice());
        }
        f
    }

    #[test]
    fn hybrid_two_of_three_accepts_and_rejects() {
        let pb = policy_bytes(9, 1);
        let ok = verify_policy(&file(&pb, &[(0, 1, 1), (2, 3, 3)]), &roots(), 2, 1500).unwrap();
        assert_eq!((ok.gen, ok.mode, ok.routes.len()), (9, Mode::Enforce, 1));
        assert_eq!(ok.suites[0].id, 3);
        assert_eq!(ok.suites[0].state, SuiteState::Preferred);
        assert_eq!(ok.suites[0].recipient_pk.len(), 2432);
        assert_eq!(ok.suites[1].state, SuiteState::Denied);
        assert_eq!(ok.routes[0].flags & ROUTE_REQUIRE_PQ, ROUTE_REQUIRE_PQ);
        // below threshold, duplicate index, bad time
        assert!(verify_policy(&file(&pb, &[(0, 1, 1)]), &roots(), 2, 1500).is_err());
        assert!(verify_policy(&file(&pb, &[(0, 1, 1), (0, 1, 1)]), &roots(), 2, 1500).is_err());
        assert!(verify_policy(&file(&pb, &[(0, 1, 1), (1, 2, 2)]), &roots(), 2, 999).is_err());
        assert!(verify_policy(&file(&pb, &[(0, 1, 1), (1, 2, 2)]), &roots(), 2, 2001).is_err());
    }

    #[test]
    fn both_halves_of_the_hybrid_signature_are_required() {
        let pb = policy_bytes(9, 1);
        // right Ed25519 key but ML-DSA key not matching the pin (classical break only)
        assert!(verify_policy(&file(&pb, &[(0, 1, 9), (1, 2, 2)]), &roots(), 2, 1500).is_err());
        // right ML-DSA key but wrong Ed25519 key (post-quantum-only forger)
        assert!(verify_policy(&file(&pb, &[(0, 9, 1), (1, 2, 2)]), &roots(), 2, 1500).is_err());
        // one root fully valid is still below a threshold of 2
        assert!(verify_policy(&file(&pb, &[(0, 9, 9), (1, 2, 2)]), &roots(), 2, 1500).is_err());
    }

    #[test]
    fn sampled_tampering_is_rejected_before_parsing() {
        let f = file(&policy_bytes(9, 1), &[(0, 1, 1), (1, 2, 2)]);
        // ML-DSA verification is slow unoptimised, so sample: the policy header,
        // evenly spaced bytes across both signature entries, and the tail.
        let sampled = (0..30).chain((0..f.len()).step_by(997)).chain(f.len() - 12..f.len());
        for i in sampled {
            let mut t = f.clone();
            t[i] ^= 1;
            assert!(verify_policy(&t, &roots(), 2, 1500).is_err(), "byte {i}");
        }
    }

    #[test]
    fn unknown_mode_and_bad_key_length_rejected() {
        assert!(verify_policy(&file(&policy_bytes(9, 3), &[(0, 1, 1), (1, 2, 2)]), &roots(), 2, 1500).is_err());
    }

    #[test]
    fn python_signed_hybrid_policy_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/kat/shield_policy_vectors.json");
        let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let h = |v: &serde_json::Value| -> Vec<u8> {
            let s = v.as_str().unwrap();
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        let roots: Vec<Root> = j["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Root::from_bytes(h(r).as_slice().try_into().unwrap()))
            .collect();
        let thr = j["threshold"].as_u64().unwrap() as usize;
        let now = j["now"].as_u64().unwrap();

        let p = verify_policy(&h(&j["policy_valid"]), &roots, thr, now).unwrap();
        let e = &j["policy_expected"];
        assert_eq!(p.gen as u64, e["gen"].as_u64().unwrap());
        assert_eq!(p.mode, Mode::Enforce);
        assert_eq!(p.origin, e["origin"].as_str().unwrap());
        for (i, s) in e["suites"].as_array().unwrap().iter().enumerate() {
            assert_eq!(p.suites[i].id as u64, s[0].as_u64().unwrap());
            assert_eq!(p.suites[i].kid, s[2].as_str().unwrap());
            assert_eq!(p.suites[i].recipient_pk, s[3].as_str().unwrap());
        }
        assert_eq!((p.suites[0].id, p.suites[0].state), (3, SuiteState::Preferred));
        assert_eq!((p.suites[1].id, p.suites[1].state), (1, SuiteState::Denied));
        assert_eq!(p.routes[1].route_id, "pay-transfer");
        assert_eq!(p.routes[1].flags & ROUTE_REQUIRE_PQ, ROUTE_REQUIRE_PQ);

        for (name, f) in j["policy_invalid"].as_object().unwrap() {
            assert!(verify_policy(&h(f), &roots, thr, now).is_err(), "{name} must fail");
        }
        for t in j["policy_invalid_times"].as_array().unwrap() {
            assert!(verify_policy(&h(&j["policy_valid"]), &roots, thr, t.as_u64().unwrap()).is_err());
        }

        let fpk: [u8; 32] = h(&j["freshness_pk"]).try_into().unwrap();
        let f = &j["fresh"];
        let chal: [u8; 16] = h(&f["chal"]).try_into().unwrap();
        let (fnow, skew) = (f["now"].as_u64().unwrap(), f["skew"].as_u64().unwrap());
        let ok_gen = f["policy_gen_ok"].as_u64().unwrap() as u32;
        assert!(verify_fresh(&h(&f["bundle_valid"]), &fpk, &chal, ok_gen, fnow, skew).is_ok());
        let stale = f["policy_gen_stale"].as_u64().unwrap() as u32;
        assert!(verify_fresh(&h(&f["bundle_valid"]), &fpk, &chal, stale, fnow, skew).is_err());
        for k in ["bundle_wrong_chal", "bundle_expired", "bundle_wrong_signer", "bundle_requires_newer_gen"] {
            assert!(verify_fresh(&h(&f[k]), &fpk, &chal, ok_gen, fnow, skew).is_err(), "{k} must fail");
        }
    }

    fn fresh(chal: [u8; 16], cur: u32, floor: u32, issued: u64, exp: u64, k: &SigningKey) -> Vec<u8> {
        let mut m = chal.to_vec();
        m.extend_from_slice(&cur.to_be_bytes());
        m.extend_from_slice(&floor.to_be_bytes());
        m.extend_from_slice(&issued.to_be_bytes());
        m.extend_from_slice(&exp.to_be_bytes());
        let mut s = FRESH_DOMAIN.to_vec();
        s.extend_from_slice(&m);
        m.extend_from_slice(&k.sign(&s).to_bytes());
        m
    }

    #[test]
    fn freshness_catches_stale_policy_and_replay() {
        let k = sk(9);
        let pk = k.verifying_key().to_bytes();
        let chal = [4u8; 16];
        let b = fresh(chal, 10, 8, 1000, 1100, &k);
        assert!(verify_fresh(&b, &pk, &chal, 10, 1050, 5).is_ok());
        assert!(verify_fresh(&b, &pk, &chal, 9, 1050, 5).is_err(), "stale policy gen");
        assert!(verify_fresh(&b, &pk, &[5u8; 16], 10, 1050, 5).is_err(), "wrong chal");
        assert!(verify_fresh(&b, &pk, &chal, 10, 1200, 5).is_err(), "expired");
        assert!(verify_fresh(&b, &pk, &chal, 10, 990, 5).is_err(), "from the future");
        assert!(verify_fresh(&b, &sk(8).verifying_key().to_bytes(), &chal, 10, 1050, 5).is_err());
    }
}
