"""Generate tests/kat/shield_policy_vectors.json: hybrid (Ed25519 + ML-DSA-65)
signed policies, produced by the independent Python implementation and
verified by Rust and wasm. Deterministic (fixed test seeds, deterministic
signing), so rerunning must not change the file. TEST KEYS ONLY.

    python napqes-portal-shield/tools/gen_policy_vectors.py
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "gateway" / "py"))
import shield_ref as ref  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

OUT = HERE.parents[2] / "tests" / "kat" / "shield_policy_vectors.json"


def ed(seed: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


def dsa(seed: int) -> bytes:
    return bytes([seed]) * 32


roots = [ref.root_entry(ed(i), dsa(i)) for i in (1, 2, 3)]
fresh_key = ed(9)
NOW = 1_800_000_000
pq_pk = ref.xwing_public_key(bytes([0x44]) * 32)
cl_pk = ref.public_key(bytes([0x11]) * 32)
KID_PQ, KID_CL = bytes([0xB3]) * 8, bytes([0xA1]) * 8


def policy(mode=ref.MODE_ENFORCE) -> bytes:
    return ref.build_policy(
        gen=9, min_gen_floor=8, not_before=NOW - 3600, not_after=NOW + 3600, mode=mode,
        suites=[(3, 2, KID_PQ, pq_pk), (1, 0, KID_CL, cl_pk)],  # PQ preferred, classical denied
        routes=[("login", 1, ref.ROUTE_REQUIRE_PQ), ("pay-transfer", 2, ref.ROUTE_REQUIRE_PQ)],
        origin="https://portal.example", freshness_pk=ref.raw_public(fresh_key))


pb = policy()
good = ref.sign_policy(pb, [(0, ed(1), dsa(1)), (2, ed(3), dsa(3))])
chal = bytes([0xC4]) * 16
MODE_AT = 4 + 1 + 4 + 4 + 8 + 8  # offset of the mode byte inside policy_bytes


def flip(b: bytes, i: int) -> bytes:
    t = bytearray(b)
    t[i] ^= 1
    return bytes(t)


def fresh(c=chal, cur=9, floor=8, issued=NOW - 10, exp=NOW + 110, k=fresh_key):
    return ref.sign_fresh(k, c, cur, floor, issued, exp).hex()


bad_mode = pb[:MODE_AT] + bytes([7]) + pb[MODE_AT + 1:]
hdr = 4 + len(pb) + 1  # file offset of the first signature entry
SIG = 1 + 64 + ref.MLDSA_VK_LEN + ref.MLDSA_SIG_LEN

doc = {
    "format": "napqes-portal-shield-policy-vectors",
    "version": 2,
    "roots": [r.hex() for r in roots],
    "threshold": 2,
    "now": NOW,
    "freshness_pk": ref.raw_public(fresh_key).hex(),
    "policy_valid": good.hex(),
    "policy_expected": {
        "gen": 9, "min_gen_floor": 8, "mode": "enforce", "origin": "https://portal.example",
        "routes": [["login", 1, 1], ["pay-transfer", 2, 1]],
        "suites": [[3, "preferred", KID_PQ.hex(), pq_pk.hex()], [1, "denied", KID_CL.hex(), cl_pk.hex()]],
    },
    "policy_invalid": {
        "one_signature_below_threshold": ref.sign_policy(pb, [(0, ed(1), dsa(1))]).hex(),
        "duplicate_root_index": ref.sign_policy(pb, [(0, ed(1), dsa(1)), (0, ed(1), dsa(1))]).hex(),
        # a classical-only forger: right Ed25519 keys, ML-DSA key not matching the pin
        "classical_break_only": ref.sign_policy(pb, [(0, ed(1), dsa(9)), (1, ed(2), dsa(9))]).hex(),
        # a post-quantum-only forger: right ML-DSA keys, wrong Ed25519 keys
        "post_quantum_break_only": ref.sign_policy(pb, [(0, ed(9), dsa(1)), (1, ed(9), dsa(2))]).hex(),
        "signature_by_wrong_roots": ref.sign_policy(pb, [(0, ed(2), dsa(2)), (1, ed(3), dsa(3))]).hex(),
        "unknown_mode": ref.sign_policy(bad_mode, [(0, ed(1), dsa(1)), (1, ed(2), dsa(2))]).hex(),
        "tampered_policy_byte": flip(good, 20).hex(),
        "tampered_ed25519_signature_byte": flip(good, hdr + 1 + 5).hex(),
        "tampered_mldsa_key_byte": flip(good, hdr + 1 + 64 + 5).hex(),
        "tampered_mldsa_signature_byte": flip(good, hdr + 1 + 64 + ref.MLDSA_VK_LEN + 5).hex(),
        "tampered_second_entry_mldsa_signature": flip(good, hdr + SIG + 1 + 64 + ref.MLDSA_VK_LEN + 9).hex(),
        "truncated": good[:-1].hex(),
    },
    "policy_invalid_times": [NOW - 7200, NOW + 7200],
    "fresh": {
        "chal": chal.hex(),
        "bundle_valid": fresh(),
        "now": NOW,
        "skew": 5,
        "policy_gen_ok": 9,
        "policy_gen_stale": 7,
        "bundle_wrong_chal": fresh(c=bytes([0xC5]) * 16),
        "bundle_expired": fresh(issued=NOW - 500, exp=NOW - 400),
        "bundle_wrong_signer": fresh(k=ed(8)),
        "bundle_requires_newer_gen": fresh(cur=10),
    },
}
OUT.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
