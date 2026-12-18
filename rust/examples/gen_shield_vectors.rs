//! Generates `tests/kat/shield_vectors.json` (portal-shield cross-language
//! vectors, both suites). Run from `rust/`:
//!
//!     cargo run --example gen_shield_vectors > ../tests/kat/shield_vectors.json
//!
//! Inputs are fixed and public; keys and randomness are test values only.

use napqes::shield::hpke::{public_key, xwing_public_key};
use napqes::shield::schedule::{
    seal_core, vector_material, Header, Route, SUITE_NAPQES_V8_AES256GCM_HPKE_X25519,
    SUITE_NAPQES_V8_AES256GCM_HPKE_XWING,
};
use serde_json::json;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Case {
    name: &'static str,
    suite: u16,
    frame_id: u8,
    seed: u8,
    core: Vec<u8>,
    method: &'static str,
    route_id: &'static str,
    origin: &'static str,
}

fn main() {
    let cases = [
        Case { name: "S1-F64-short", suite: 1, frame_id: 0, seed: 0x22, core: b"hello portal".to_vec(), method: "POST", route_id: "login", origin: "https://portal.example" },
        Case { name: "S1-F64-max-core", suite: 1, frame_id: 0, seed: 0x23, core: (0..63u8).collect(), method: "POST", route_id: "login", origin: "https://portal.example" },
        Case { name: "S1-F128-tlv-66", suite: 1, frame_id: 1, seed: 0x24, core: (0..66u8).map(|i| i.wrapping_mul(7)).collect(), method: "PUT", route_id: "pay/transfer", origin: "https://portal.example" },
        Case { name: "S3-F64-short", suite: 3, frame_id: 0, seed: 0x32, core: b"hello portal".to_vec(), method: "POST", route_id: "login", origin: "https://portal.example" },
        Case { name: "S3-F64-max-core", suite: 3, frame_id: 0, seed: 0x33, core: (0..63u8).collect(), method: "POST", route_id: "login", origin: "https://portal.example" },
        Case { name: "S3-F128-tlv-66", suite: 3, frame_id: 1, seed: 0x34, core: (0..66u8).map(|i| i.wrapping_mul(7)).collect(), method: "PUT", route_id: "pay/transfer", origin: "https://portal.example" },
    ];

    let sk_r = [0x11u8; 32];
    let pk_r = public_key(&sk_r).to_vec();
    let xw_sk = [0x44u8; 32];
    let xw_pk = xwing_public_key(&xw_sk);

    let mut out = Vec::new();
    for c in cases {
        let (sk, pk, eph): (&[u8; 32], &Vec<u8>, Vec<u8>) = match c.suite {
            SUITE_NAPQES_V8_AES256GCM_HPKE_X25519 => (&sk_r, &pk_r, vec![c.seed; 32]),
            SUITE_NAPQES_V8_AES256GCM_HPKE_XWING => (&xw_sk, &xw_pk, vec![c.seed; 64]),
            _ => unreachable!(),
        };
        let hdr = Header {
            flags: 0,
            suite_id: c.suite,
            gen: 7,
            kid: [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8],
            frame_id: c.frame_id,
            chal: [0xC0; 16],
            intent_id: [0xD0; 16],
            enc: Vec::new(),
            core_len: 0,
        };
        let route = Route { method: c.method, route_id: c.route_id, origin: c.origin };
        let m = vector_material(pk, hdr.clone(), &route, &eph).expect("material");
        let env = seal_core(pk, hdr.clone(), &route, &c.core, Some(&eph)).expect("seal");
        out.push(json!({
            "name": c.name,
            "suite_id": c.suite,
            "recipient_sk": hex(sk),
            "recipient_pk": hex(pk),
            "randomness": hex(&eph),
            "gen": hdr.gen,
            "kid": hex(&hdr.kid),
            "frame_id": c.frame_id,
            "chal": hex(&hdr.chal),
            "intent_id": hex(&hdr.intent_id),
            "method": c.method,
            "route_id": c.route_id,
            "origin": c.origin,
            "core": hex(&c.core),
            "enc": hex(&m.enc),
            "th": hex(&m.th),
            "e_n": hex(&m.e_n),
            "k_a": hex(&m.k_a),
            "e_a2": hex(&m.e_a2),
            "v8_sk": hex(&m.sk),
            "v8_primes": m.primes,
            "envelope": hex(&env),
        }));
    }
    let doc = json!({
        "format": "napqes-portal-shield-vectors",
        "version": 2,
        "vectors": out,
    });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
}
