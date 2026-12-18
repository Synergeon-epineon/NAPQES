//! Browser (wasm32) surface for the portal shield.
//!
//! Production API: [`shield_seal`], [`shield_verify_policy`] and
//! [`shield_verify_fresh`]. The recipient secret never exists in the browser,
//! so `open` is not exported. Test helpers (deterministic randomness, open,
//! raw v8 access for KAT parity) are compiled only with the `wasm-test-api`
//! feature and must not ship in the portal bundle.

use wasm_bindgen::prelude::*;

use crate::shield::policy::{verify_fresh, verify_policy, Root, ROOT_LEN};
use crate::shield::schedule::{seal_core, Header, Route};

fn err(e: impl ToString) -> JsError {
    JsError::new(&e.to_string())
}

fn arr<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], JsError> {
    b.try_into().map_err(|_| JsError::new(&format!("{what} must be {N} bytes")))
}

fn header(
    suite_id: u16,
    gen: u32,
    kid: &[u8],
    frame_id: u8,
    chal: &[u8],
    intent_id: &[u8],
) -> Result<Header, JsError> {
    Ok(Header {
        flags: 0,
        suite_id,
        gen,
        kid: arr(kid, "kid")?,
        frame_id,
        chal: arr(chal, "chal")?,
        intent_id: arr(intent_id, "intent_id")?,
        enc: Vec::new(),
        core_len: 0,
    })
}

/// Seal `core` (binary, shorter than the frame) into an NQSE envelope.
/// `suite_id` selects the KEM (1 = X25519, classical; 3 = X-Wing, post-quantum
/// hybrid) and `recipient_pk` is that suite's key from the signed policy.
/// `method`, `route_id` and `origin` must equal what the gateway derives from
/// its own routing state, or the envelope will not open.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn shield_seal(
    suite_id: u16,
    recipient_pk: &[u8],
    gen: u32,
    kid: &[u8],
    frame_id: u8,
    chal: &[u8],
    intent_id: &[u8],
    method: &str,
    route_id: &str,
    origin: &str,
    core: &[u8],
) -> Result<Vec<u8>, JsError> {
    let hdr = header(suite_id, gen, kid, frame_id, chal, intent_id)?;
    seal_core(recipient_pk, hdr, &Route { method, route_id, origin }, core, None).map_err(err)
}

/// Verify a signed policy file against the baked-in roots and return the parsed
/// policy as JSON. `roots` is the concatenation of 64-byte root entries
/// (32-byte Ed25519 public key || SHA-256 of the root's ML-DSA-65 key);
/// `threshold` roots must each carry valid Ed25519 AND ML-DSA-65 signatures.
/// Throws on any failure.
#[wasm_bindgen]
pub fn shield_verify_policy(
    policy_file: &[u8],
    roots: &[u8],
    threshold: u32,
    now: f64,
) -> Result<String, JsError> {
    if roots.is_empty() || roots.len() % ROOT_LEN != 0 {
        return Err(JsError::new("roots must be a non-empty multiple of 64 bytes"));
    }
    let roots: Vec<Root> = roots
        .chunks_exact(ROOT_LEN)
        .map(|c| Root::from_bytes(c.try_into().unwrap()))
        .collect();
    let p = verify_policy(policy_file, &roots, threshold as usize, now as u64).map_err(err)?;
    serde_json::to_string(&p).map_err(err)
}

/// Verify the signed freshness bundle returned with a challenge.
#[wasm_bindgen]
pub fn shield_verify_fresh(
    bundle: &[u8],
    freshness_pk: &[u8],
    chal: &[u8],
    policy_gen: u32,
    now: f64,
    skew: u32,
) -> Result<(), JsError> {
    let pk: [u8; 32] = arr(freshness_pk, "freshness_pk")?;
    let chal: [u8; 16] = arr(chal, "chal")?;
    verify_fresh(bundle, &pk, &chal, policy_gen, now as u64, u64::from(skew)).map_err(err)
}

#[cfg(feature = "wasm-test-api")]
mod test_api {
    use super::*;
    use crate::shield::schedule::open_envelope;
    use crate::{
        decrypt_bytes_v8_key, encrypt_bytes_v8_with_profile_key, NapqesKey, PadProfile, SK_SIZE,
    };

    /// `randomness` is 32 bytes (suite 1) or 64 bytes (suite 3).
    #[wasm_bindgen]
    #[allow(clippy::too_many_arguments)]
    pub fn shield_seal_with_randomness(
        suite_id: u16,
        recipient_pk: &[u8],
        randomness: &[u8],
        gen: u32,
        kid: &[u8],
        frame_id: u8,
        chal: &[u8],
        intent_id: &[u8],
        method: &str,
        route_id: &str,
        origin: &str,
        core: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let hdr = header(suite_id, gen, kid, frame_id, chal, intent_id)?;
        seal_core(recipient_pk, hdr, &Route { method, route_id, origin }, core, Some(randomness))
            .map_err(err)
    }

    #[wasm_bindgen]
    pub fn shield_open(
        recipient_sk: &[u8],
        envelope: &[u8],
        method: &str,
        route_id: &str,
        origin: &str,
    ) -> Result<Vec<u8>, JsError> {
        let sk: [u8; 32] = arr(recipient_sk, "recipient_sk")?;
        open_envelope(&sk, envelope, &Route { method, route_id, origin })
            .map(|(_, core)| core)
            .map_err(|_| JsError::new("open failed"))
    }

    #[wasm_bindgen]
    pub struct Key(NapqesKey);

    #[wasm_bindgen]
    impl Key {
        #[wasm_bindgen(constructor)]
        pub fn new(primes: Vec<u32>, sk: &[u8]) -> Result<Key, JsError> {
            let sk: [u8; SK_SIZE] = arr(sk, "sk")?;
            NapqesKey::new(primes.into_iter().map(u64::from).collect(), sk).map(Key).map_err(err)
        }
    }

    /// Both `frame` and `coarse` omitted selects Bucket padding.
    #[wasm_bindgen]
    pub fn v8_encrypt(
        key: &Key,
        text: &str,
        aad: &[u8],
        frame: Option<u32>,
        coarse: Option<u32>,
    ) -> Result<Vec<u8>, JsError> {
        let p = match (frame, coarse) {
            (Some(f), None) => PadProfile::Frame(f),
            (None, Some(g)) => PadProfile::Coarse(g),
            (None, None) => PadProfile::Bucket,
            _ => return Err(JsError::new("frame and coarse are mutually exclusive")),
        };
        encrypt_bytes_v8_with_profile_key(text, &key.0, aad, p).map_err(err)
    }

    #[wasm_bindgen]
    pub fn v8_decrypt(key: &Key, ciphertext: &[u8], aad: &[u8]) -> Result<String, JsError> {
        decrypt_bytes_v8_key(ciphertext, &key.0, aad).map_err(err)
    }
}
