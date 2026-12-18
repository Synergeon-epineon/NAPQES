//! HPKE (RFC 9180) base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256
//! and the export-only AEAD id 0xFFFF. Only the pieces the shield needs:
//! encapsulate, decapsulate and `Export`.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const KEM_ID_X25519: u16 = 0x0020;
/// HPKE-PQ draft codepoint for X-Wing (ML-KEM-768 + X25519).
pub const KEM_ID_XWING: u16 = 0x647a;
const KDF_ID: u16 = 0x0001;
const AEAD_ID_EXPORT_ONLY: u16 = 0xFFFF;
const NH: usize = 32;
/// `Export` output limit is 255 * Nh (RFC 9180 section 5.3).
const MAX_EXPORT: usize = 255 * NH;

fn kem_suite_id() -> Vec<u8> {
    let mut s = b"KEM".to_vec();
    s.extend_from_slice(&KEM_ID_X25519.to_be_bytes());
    s
}

fn hpke_suite_id(kem_id: u16, aead_id: u16) -> Vec<u8> {
    let mut s = b"HPKE".to_vec();
    s.extend_from_slice(&kem_id.to_be_bytes());
    s.extend_from_slice(&KDF_ID.to_be_bytes());
    s.extend_from_slice(&aead_id.to_be_bytes());
    s
}

/// `LabeledExtract` with an optional (empty = zero) salt.
fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; NH] {
    let mut labeled = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    let salt = if salt.is_empty() { None } else { Some(salt) };
    let (prk, _) = Hkdf::<Sha256>::extract(salt, &labeled);
    prk.into()
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Vec<u8>, String> {
    if len > MAX_EXPORT {
        return Err("export length too large".into());
    }
    let mut labeled = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    labeled.extend_from_slice(&(len as u16).to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| "bad prk".to_string())?;
    let mut out = vec![0u8; len];
    hk.expand(&labeled, &mut out).map_err(|_| "expand failed".to_string())?;
    Ok(out)
}

fn extract_and_expand(dh: &[u8], kem_context: &[u8]) -> Result<[u8; NH], String> {
    let sid = kem_suite_id();
    let eae_prk = labeled_extract(&sid, b"", b"eae_prk", dh);
    let ss = labeled_expand(&sid, &eae_prk, b"shared_secret", kem_context, NH)?;
    Ok(ss.try_into().expect("length checked"))
}

/// Reject an all-zero (low-order point) DH output (RFC 9180 section 7.1.4).
fn check_dh(dh: &[u8; 32]) -> Result<(), String> {
    let mut acc = 0u8;
    for b in dh {
        acc |= *b;
    }
    if acc == 0 {
        return Err("invalid DH output".into());
    }
    Ok(())
}

/// Reject non-canonical X25519 public keys (bit 255 set or value >= 2^255-19).
/// Re-encodings change `kem_context`, so this is hygiene, not a break.
fn check_canonical_pk(pk: &[u8; 32]) -> Result<(), String> {
    if pk[31] & 0x80 != 0 {
        return Err("non-canonical public key".into());
    }
    // p = 2^255 - 19, little endian: ed ff ... ff 7f
    for i in (0..32).rev() {
        let p = match i {
            0 => 0xed,
            31 => 0x7f,
            _ => 0xff,
        };
        if pk[i] != p {
            if pk[i] > p {
                return Err("non-canonical public key".into());
            }
            return Ok(());
        }
    }
    Err("non-canonical public key".into()) // exactly p
}

/// Exporter secret from the key schedule. The AEAD key and nonce do not
/// exist in export-only mode.
pub struct ExportContext {
    exporter_secret: [u8; NH],
    kem_id: u16,
    aead_id: u16,
}

impl ExportContext {
    /// `Export(exporter_context, len)` (RFC 9180 section 5.3).
    pub fn export(&self, exporter_context: &[u8], len: usize) -> Result<Vec<u8>, String> {
        labeled_expand(
            &hpke_suite_id(self.kem_id, self.aead_id),
            &self.exporter_secret,
            b"sec",
            exporter_context,
            len,
        )
    }
}

impl Drop for ExportContext {
    fn drop(&mut self) {
        for b in self.exporter_secret.iter_mut() {
            // SAFETY: valid, aligned, exclusive reference to a u8.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

fn key_schedule_base(
    shared_secret: &[u8; NH],
    info: &[u8],
    kem_id: u16,
    aead_id: u16,
) -> Result<ExportContext, String> {
    let sid = hpke_suite_id(kem_id, aead_id);
    let psk_id_hash = labeled_extract(&sid, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&sid, b"", b"info_hash", info);
    let mut ks_context = Vec::with_capacity(1 + 2 * NH);
    ks_context.push(0u8); // mode_base
    ks_context.extend_from_slice(&psk_id_hash);
    ks_context.extend_from_slice(&info_hash);
    let secret = labeled_extract(&sid, shared_secret, b"secret", b"");
    let exp = labeled_expand(&sid, &secret, b"exp", &ks_context, NH)?;
    Ok(ExportContext { exporter_secret: exp.try_into().expect("length checked"), kem_id, aead_id })
}

/// Sender side with a caller-supplied ephemeral secret. Outside tests and
/// cross-language vectors use [`setup_base_s`], which draws a fresh key.
pub fn setup_base_s_with_ephemeral(
    pk_r: &[u8; 32],
    sk_e: [u8; 32],
    info: &[u8],
) -> Result<([u8; 32], ExportContext), String> {
    check_canonical_pk(pk_r)?;
    let sk = StaticSecret::from(sk_e);
    let enc = PublicKey::from(&sk).to_bytes();
    let dh = sk.diffie_hellman(&PublicKey::from(*pk_r)).to_bytes();
    check_dh(&dh)?;
    let mut kem_context = Vec::with_capacity(64);
    kem_context.extend_from_slice(&enc);
    kem_context.extend_from_slice(pk_r);
    let ss = extract_and_expand(&dh, &kem_context)?;
    Ok((enc, key_schedule_base(&ss, info, KEM_ID_X25519, AEAD_ID_EXPORT_ONLY)?))
}

/// Sender side: fresh ephemeral key from the platform CSPRNG.
pub fn setup_base_s(pk_r: &[u8; 32], info: &[u8]) -> Result<([u8; 32], ExportContext), String> {
    use rand::RngCore;
    let mut sk_e = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut sk_e);
    setup_base_s_with_ephemeral(pk_r, sk_e, info)
}

/// Recipient side.
pub fn setup_base_r(enc: &[u8; 32], sk_r: &[u8; 32], info: &[u8]) -> Result<ExportContext, String> {
    check_canonical_pk(enc)?;
    let sk = StaticSecret::from(*sk_r);
    let pk_r = PublicKey::from(&sk).to_bytes();
    let dh = sk.diffie_hellman(&PublicKey::from(*enc)).to_bytes();
    check_dh(&dh)?;
    let mut kem_context = Vec::with_capacity(64);
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(&pk_r);
    let ss = extract_and_expand(&dh, &kem_context)?;
    key_schedule_base(&ss, info, KEM_ID_X25519, AEAD_ID_EXPORT_ONLY)
}

/// Public key for a recipient secret.
pub fn public_key(sk: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*sk)).to_bytes()
}

// --- X-Wing (ML-KEM-768 + X25519) KEM, HPKE-PQ codepoint 0x647a ---------------
//
// The X-Wing shared secret is used directly as the HPKE `shared_secret`
// (Nsecret = 32); the key schedule is unchanged except for the KEM id in the
// suite id. The recipient secret is the 32-byte X-Wing seed.

pub const XWING_PK_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE; // 1216
pub const XWING_ENC_LEN: usize = x_wing::CIPHERTEXT_SIZE; // 1120
pub const XWING_SK_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE; // 32
pub const XWING_RANDOMNESS_LEN: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE; // 64

/// X-Wing public key (1216 bytes) for a 32-byte seed.
pub fn xwing_public_key(sk: &[u8; XWING_SK_LEN]) -> Vec<u8> {
    use x_wing::{Decapsulator, DecapsulationKey, KeyExport};
    let dk = DecapsulationKey::from(*sk);
    dk.encapsulation_key().to_bytes().to_vec()
}

/// Sender with caller-supplied randomness (test vectors only; use
/// [`xwing_setup_base_s`] otherwise).
pub fn xwing_setup_base_s_with_randomness(
    pk_r: &[u8],
    randomness: &[u8; XWING_RANDOMNESS_LEN],
    info: &[u8],
) -> Result<(Vec<u8>, ExportContext), String> {
    let ek = x_wing::EncapsulationKey::try_from(pk_r).map_err(|_| "bad X-Wing public key")?;
    let (ct, ss) = ek.encapsulate_deterministic(&(*randomness).into());
    let ss: [u8; NH] = ss.as_slice().try_into().map_err(|_| "bad shared secret")?;
    Ok((ct.to_vec(), key_schedule_base(&ss, info, KEM_ID_XWING, AEAD_ID_EXPORT_ONLY)?))
}

/// Sender: fresh randomness from the platform CSPRNG.
pub fn xwing_setup_base_s(pk_r: &[u8], info: &[u8]) -> Result<(Vec<u8>, ExportContext), String> {
    use rand::RngCore;
    let mut r = [0u8; XWING_RANDOMNESS_LEN];
    rand::rngs::OsRng.fill_bytes(&mut r);
    xwing_setup_base_s_with_randomness(pk_r, &r, info)
}

/// Recipient. Rejects a non-contributory X25519 component (RFC 9180 7.1.4
/// spirit); an invalid ML-KEM ciphertext is handled by ML-KEM's implicit
/// rejection and surfaces at the later tag check.
pub fn xwing_setup_base_r(enc: &[u8], sk_r: &[u8; XWING_SK_LEN], info: &[u8]) -> Result<ExportContext, String> {
    use x_wing::{DecapsulationKeyRejectNonContrib, TryDecapsulate};
    let ct = x_wing::Ciphertext::try_from(enc).map_err(|_| "bad X-Wing ciphertext")?;
    let dk = DecapsulationKeyRejectNonContrib::from(*sk_r);
    let ss = dk.try_decapsulate(&ct).map_err(|_| "decapsulation failed")?;
    let ss: [u8; NH] = ss.as_slice().try_into().map_err(|_| "bad shared secret")?;
    key_schedule_base(&ss, info, KEM_ID_XWING, AEAD_ID_EXPORT_ONLY)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    fn a32(s: &str) -> [u8; 32] {
        h(s).try_into().unwrap()
    }

    /// RFC 9180 Appendix A.7.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
    /// export-only AEAD (0xFFFF), base mode. This is exactly suite 0x0001.
    #[test]
    fn rfc9180_a7_1_export_only_vector() {
        let sk_e = a32("095182b502f1f91f63ba584c7c3ec473d617b8b4c2cec3fad5af7fa6748165ed");
        let sk_r = a32("33d196c830a12f9ac65d6e565a590d80f04ee9b19c83c87f2c170d972a812848");
        let pk_r = a32("194141ca6c3c3beb4792cd97ba0ea1faff09d98435012345766ee33aae2d7664");
        let info = h("4f6465206f6e2061204772656369616e2055726e");
        assert_eq!(public_key(&sk_r), pk_r);

        let (enc, s) = setup_base_s_with_ephemeral(&pk_r, sk_e, &info).unwrap();
        assert_eq!(enc, a32("e5e8f9bfff6c2f29791fc351d2c25ce1299aa5eaca78a757c0b4fb4bcd830918"));
        assert_eq!(
            s.exporter_secret,
            a32("79dc8e0509cf4a3364ca027e5a0138235281611ca910e435e8ed58167c72f79b")
        );
        let r = setup_base_r(&enc, &sk_r, &info).unwrap();
        for ctx in [&s, &r] {
            assert_eq!(
                ctx.export(b"", 32).unwrap(),
                h("7a36221bd56d50fb51ee65edfd98d06a23c4dc87085aa5866cb7087244bd2a36")
            );
            assert_eq!(
                ctx.export(&[0u8], 32).unwrap(),
                h("d5535b87099c6c3ce80dc112a2671c6ec8e811a2f284f948cec6dd1708ee33f0")
            );
            assert_eq!(
                ctx.export(b"TestContext", 32).unwrap(),
                h("ffaabc85a776136ca0c378e5d084c9140ab552b78f039d2e8775f26efff4c70e")
            );
        }
    }

    /// RFC 9180 Appendix A.1.1 KEM-level check (shared secret) with the
    /// DHKEM(X25519) vector used by the AES-128-GCM suite.
    #[test]
    fn rfc9180_a1_1_shared_secret() {
        let sk = StaticSecret::from(a32(
            "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        ));
        let pk_r = a32("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
        let enc = PublicKey::from(&sk).to_bytes();
        assert_eq!(enc, a32("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"));
        let dh = sk.diffie_hellman(&PublicKey::from(pk_r)).to_bytes();
        let mut ctx = enc.to_vec();
        ctx.extend_from_slice(&pk_r);
        assert_eq!(
            extract_and_expand(&dh, &ctx).unwrap(),
            a32("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc")
        );
    }

    #[test]
    fn sender_and_recipient_agree() {
        let sk_r = [7u8; 32];
        let pk_r = public_key(&sk_r);
        let (enc, s) = setup_base_s(&pk_r, b"info").unwrap();
        let r = setup_base_r(&enc, &sk_r, b"info").unwrap();
        assert_eq!(s.export(b"ctx", 64).unwrap(), r.export(b"ctx", 64).unwrap());
        assert_ne!(s.export(b"ctx", 32).unwrap(), s.export(b"ctx2", 32).unwrap());
        let r2 = setup_base_r(&enc, &sk_r, b"other-info").unwrap();
        assert_ne!(s.export(b"ctx", 32).unwrap(), r2.export(b"ctx", 32).unwrap());
    }

    #[test]
    fn xwing_official_vectors_and_hpke_agreement() {
        use x_wing::{Decapsulate, DecapsulationKey};
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/kat/xwing_vectors.json");
        let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let vectors = j.as_array().unwrap();
        assert!(vectors.len() >= 3);
        for v in vectors {
            let g = |k: &str| h(v[k].as_str().unwrap());
            let seed: [u8; 32] = g("sk").try_into().unwrap();
            let eseed: [u8; 64] = g("eseed").try_into().unwrap();
            let (pk, ct, ss) = (g("pk"), g("ct"), g("ss"));

            assert_eq!(xwing_public_key(&seed), pk, "public key from seed");
            // KEM level against the official draft vectors
            let ek = x_wing::EncapsulationKey::try_from(pk.as_slice()).unwrap();
            let (ct2, ss2) = ek.encapsulate_deterministic(&eseed.into());
            assert_eq!(ct2.as_slice(), ct.as_slice(), "ciphertext");
            assert_eq!(ss2.as_slice(), ss.as_slice(), "shared secret");
            let ct_arr = x_wing::Ciphertext::try_from(ct.as_slice()).unwrap();
            assert_eq!(DecapsulationKey::from(seed).decapsulate(&ct_arr).as_slice(), ss.as_slice());

            // HPKE level: sender and recipient derive the same exporter
            let (enc, s) = xwing_setup_base_s_with_randomness(&pk, &eseed, b"info").unwrap();
            assert_eq!(enc, ct);
            let r = xwing_setup_base_r(&enc, &seed, b"info").unwrap();
            assert_eq!(s.export(b"ctx", 64).unwrap(), r.export(b"ctx", 64).unwrap());
            // wrong info, and a corrupted ciphertext (implicit rejection), diverge
            let r2 = xwing_setup_base_r(&enc, &seed, b"other").unwrap();
            assert_ne!(s.export(b"ctx", 32).unwrap(), r2.export(b"ctx", 32).unwrap());
            let mut bad = enc.clone();
            bad[7] ^= 1;
            if let Ok(r3) = xwing_setup_base_r(&bad, &seed, b"info") {
                assert_ne!(s.export(b"ctx", 32).unwrap(), r3.export(b"ctx", 32).unwrap());
            }
        }
    }

    #[test]
    fn xwing_suite_id_differs_from_x25519() {
        let sk = [3u8; 32];
        let (_, s) = xwing_setup_base_s(&xwing_public_key(&sk), b"i").unwrap();
        let (_, t) = setup_base_s(&public_key(&sk), b"i").unwrap();
        assert_ne!(s.export(b"c", 32).unwrap(), t.export(b"c", 32).unwrap());
    }

    #[test]
    fn rejects_zero_dh_and_noncanonical() {
        let sk_r = [9u8; 32];
        assert!(setup_base_r(&[0u8; 32], &sk_r, b"i").is_err());
        assert!(setup_base_r(&[0xffu8; 32], &sk_r, b"i").is_err());
    }
}
