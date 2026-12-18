"""Reference implementation of the NAPQES portal-shield server side.

Independent of the Rust core on purpose: HPKE/HKDF written from RFC 9180 and
RFC 5869, X-Wing from draft-connolly-cfrg-xwing-kem (on kyber-py ML-KEM-768),
hybrid policy signatures with dilithium-py ML-DSA-65, v8 from the repo's
napqes.py. Agreement with the Rust/wasm core therefore means something.
Python v8 costs roughly 10 to 20 ms per request at F=128 and the pure-Python
ML-KEM is slower still: this is a reference and test oracle, NOT the production
hot path (use the Rust core).

Suites: 0x0001 HPKE X25519 (classical, NOT quantum-safe, transitional);
        0x0003 HPKE X-Wing = ML-KEM-768 + X25519 (post-quantum hybrid).
Specification: docs/NAPQES_PORTAL_SHIELD_SPEC.md.
"""
import hashlib
import hmac
import struct
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import napqes  # noqa: E402  (repo root)

FRAMES = {0: 64, 1: 128, 2: 256, 3: 1024}
SUITE_X25519, SUITE_XWING = 0x0001, 0x0003
ENC_LEN = {SUITE_X25519: 32, SUITE_XWING: 1120}
KEM_ID = {SUITE_X25519: 0x0020, SUITE_XWING: 0x647A}
MODE_OBSERVE, MODE_ENFORCE, MODE_SUSPEND = 0, 1, 2
ROUTE_REQUIRE_PQ = 1
HDR_PRE, HDR_POST = 53, 4
XWING_LABEL = b"\\.//^\\"
MLDSA_VK_LEN, MLDSA_SIG_LEN = 1952, 3309


class OpenError(Exception):
    """Generic failure: every rejection after the structural gate is identical."""


def header_len(suite: int) -> int:
    return HDR_PRE + ENC_LEN[suite] + HDR_POST


def core_ct_len(frame: int) -> int:
    return 12 + 48 + 160 * (frame + 2) + 16


# --- RFC 5869 / RFC 9180 -----------------------------------------------------
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


KEM_SUITE = b"KEM" + struct.pack(">H", 0x0020)


def hpke_suite(kem_id: int) -> bytes:
    return b"HPKE" + struct.pack(">HHH", kem_id, 0x0001, 0xFFFF)


def _l_extract(suite, salt, label, ikm):
    return hkdf_extract(salt, b"HPKE-v1" + suite + label + ikm)


def _l_expand(suite, prk, label, info, length):
    return hkdf_expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + info, length)


def x25519(sk: bytes, pk: bytes) -> bytes:
    out = X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))
    if not any(out):
        raise OpenError  # all-zero DH output (RFC 9180 section 7.1.4)
    return out


def public_key(sk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()


def _canonical_pk(pk: bytes) -> bool:
    return pk[31] & 0x80 == 0 and int.from_bytes(pk, "little") < (1 << 255) - 19


def _schedule(shared: bytes, info: bytes, kem_id: int):
    s = hpke_suite(kem_id)
    psk_id_hash = _l_extract(s, b"", b"psk_id_hash", b"")
    info_hash = _l_extract(s, b"", b"info_hash", info)
    secret = _l_extract(s, shared, b"secret", b"")
    exp_secret = _l_expand(s, secret, b"exp", b"\x00" + psk_id_hash + info_hash, 32)
    return lambda ctx, n: _l_expand(s, exp_secret, b"sec", ctx, n)


def setup_sender(pk_r: bytes, sk_e: bytes, info: bytes):
    enc = public_key(sk_e)
    eae = _l_extract(KEM_SUITE, b"", b"eae_prk", x25519(sk_e, pk_r))
    ss = _l_expand(KEM_SUITE, eae, b"shared_secret", enc + pk_r, 32)
    return enc, _schedule(ss, info, KEM_ID[SUITE_X25519])


def setup_recipient(enc: bytes, sk_r: bytes, info: bytes):
    if not _canonical_pk(enc):
        raise OpenError
    pk_r = public_key(sk_r)
    eae = _l_extract(KEM_SUITE, b"", b"eae_prk", x25519(sk_r, enc))
    ss = _l_expand(KEM_SUITE, eae, b"shared_secret", enc + pk_r, 32)
    return _schedule(ss, info, KEM_ID[SUITE_X25519])


# --- X-Wing (ML-KEM-768 + X25519), draft-connolly-cfrg-xwing-kem -------------
def _xwing_expand(seed: bytes):
    e = hashlib.shake_256(seed).digest(96)
    ek_m, dk_m = ML_KEM_768._keygen_internal(e[:32], e[32:64])
    return ek_m, dk_m, e[64:96], public_key(e[64:96])


def xwing_public_key(seed: bytes) -> bytes:
    ek_m, _, _, pk_x = _xwing_expand(seed)
    return ek_m + pk_x


def _xwing_combine(ss_m, ss_x, ct_x, pk_x) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_encaps(pk: bytes, eseed: bytes):
    """Deterministic encapsulation from 64 bytes of randomness. Returns (ct, ss)."""
    ek_m, pk_x = pk[:1184], pk[1184:]
    ss_m, ct_m = ML_KEM_768._encaps_internal(ek_m, eseed[:32])
    ek_x = eseed[32:]
    ct_x = public_key(ek_x)
    ss_x = x25519(ek_x, pk_x)
    return ct_m + ct_x, _xwing_combine(ss_m, ss_x, ct_x, pk_x)


def xwing_decaps(ct: bytes, seed: bytes) -> bytes:
    _, dk_m, sk_x, pk_x = _xwing_expand(seed)
    ct_m, ct_x = ct[:1088], ct[1088:]
    ss_m = ML_KEM_768.decaps(dk_m, ct_m)
    ss_x = x25519(sk_x, ct_x)  # rejects non-contributory (all-zero) output
    return _xwing_combine(ss_m, ss_x, ct_x, pk_x)


def setup_sender_xwing(pk_r: bytes, eseed: bytes, info: bytes):
    ct, ss = xwing_encaps(pk_r, eseed)
    return ct, _schedule(ss, info, KEM_ID[SUITE_XWING])


def setup_recipient_xwing(enc: bytes, sk_r: bytes, info: bytes):
    return _schedule(xwing_decaps(enc, sk_r), info, KEM_ID[SUITE_XWING])


# --- key schedule ------------------------------------------------------------
def _is_prime(n: int) -> bool:
    return n >= 2 and all(n % d for d in range(2, int(n ** 0.5) + 1))


def derive_v8_key(e_n: bytes):
    sk = hkdf_expand(e_n[:32], b"nqse1/v8/sk", 32)
    stream = hkdf_expand(e_n[32:], b"nqse1/v8/primes", 8160)
    primes = []
    for i in range(0, len(stream) - 2, 3):
        draw = int.from_bytes(stream[i:i + 3], "big") & 0xFFFFFF
        if draw >= 14_000_000:
            continue
        cand = 1_000_000 + draw
        if cand in primes or not _is_prime(cand):
            continue
        primes.append(cand)
        if len(primes) == 13:
            return primes, sk
    raise OpenError


def _lp(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b


def hpke_info(suite: int, gen: int, kid: bytes, chal: bytes) -> bytes:
    return b"NQSE1" + struct.pack(">HI", suite, gen) + kid + chal


def transcript(hdr: bytes, method: str, route_id: str, origin: str) -> bytes:
    return hashlib.sha256(b"NQSE1/th" + _lp(hdr) + _lp(method.upper().encode())
                          + _lp(route_id.encode()) + _lp(origin.encode())).digest()


def _keys(export, th: bytes):
    e_n = export(b"nqse1/napqes-v8" + th, 64)
    k_a = export(b"nqse1/aes256gcm" + th, 32)
    e_a2 = export(b"nqse1/aes256gcm-nonce" + th, 32)
    primes, sk = derive_v8_key(e_n)
    return e_n, k_a, e_a2, primes, sk


def encode_header(suite, gen, kid, frame_id, chal, intent_id, enc) -> bytes:
    assert len(enc) == ENC_LEN[suite]
    return (b"NQSE" + bytes([1, 0]) + struct.pack(">HI", suite, gen) + kid + bytes([frame_id])
            + chal + intent_id + enc + struct.pack(">I", core_ct_len(FRAMES[frame_id])))


def seal(suite, pk_r, rnd, gen, kid, frame_id, chal, intent_id, method, route_id, origin, core) -> dict:
    """rnd: 32 bytes (suite 1) or 64 bytes (suite 3)."""
    info = hpke_info(suite, gen, kid, chal)
    enc, export = (setup_sender if suite == SUITE_X25519 else setup_sender_xwing)(pk_r, rnd, info)
    hdr = encode_header(suite, gen, kid, frame_id, chal, intent_id, enc)
    th = transcript(hdr, method, route_id, origin)
    e_n, k_a, e_a2, primes, sk = _keys(export, th)
    inner = napqes.encrypt_bytes_v8("".join(map(chr, core)), primes, sk, b"nqse1/inner" + th,
                                    pad_profile=("frame", FRAMES[frame_id]))
    nonce = hmac.new(e_a2, inner, hashlib.sha256).digest()[:12]
    outer = AESGCM(k_a).encrypt(nonce, inner, b"nqse1/outer" + th)
    return {"enc": enc, "th": th, "e_n": e_n, "k_a": k_a, "e_a2": e_a2, "sk": sk,
            "primes": primes, "envelope": hdr + nonce + outer}


def parse_header(env: bytes) -> dict:
    """Structural gate: cheap checks before any cryptography."""
    if len(env) < HDR_PRE or env[:4] != b"NQSE" or env[4] != 1 or env[5] != 0:
        raise OpenError
    (suite,) = struct.unpack(">H", env[6:8])
    if suite not in ENC_LEN:
        raise OpenError
    hl = header_len(suite)
    if len(env) < hl:
        raise OpenError
    (gen,) = struct.unpack(">I", env[8:12])
    frame_id = env[20]
    (core_len,) = struct.unpack(">I", env[hl - HDR_POST:hl])
    if frame_id not in FRAMES or core_len != core_ct_len(FRAMES[frame_id]) or len(env) != hl + core_len:
        raise OpenError
    return {"suite": suite, "gen": gen, "kid": env[12:20], "frame_id": frame_id, "chal": env[21:37],
            "intent_id": env[37:53], "enc": env[HDR_PRE:hl - HDR_POST], "header_len": hl}


def open_envelope(sk_r: bytes, env: bytes, method: str, route_id: str, origin: str):
    """Returns (header dict, core bytes). Every failure raises OpenError."""
    h = parse_header(env)
    hl = h["header_len"]
    try:
        info = hpke_info(h["suite"], h["gen"], h["kid"], h["chal"])
        setup = setup_recipient if h["suite"] == SUITE_X25519 else setup_recipient_xwing
        export = setup(h["enc"], sk_r, info)
        th = transcript(env[:hl], method, route_id, origin)
        _, k_a, e_a2, primes, sk = _keys(export, th)
        nonce, ct = env[hl:hl + 12], env[hl + 12:]
        inner = AESGCM(k_a).decrypt(nonce, ct, b"nqse1/outer" + th)
        if not hmac.compare_digest(hmac.new(e_a2, inner, hashlib.sha256).digest()[:12], nonce):
            raise OpenError
        text = napqes.decrypt_bytes_v8(inner, primes, sk, b"nqse1/inner" + th)
        return h, bytes(ord(c) for c in text)
    except OpenError:
        raise
    except (InvalidTag, ValueError, KeyError, OverflowError, AssertionError):
        raise OpenError from None


# --- policy and freshness (signing side) --------------------------------------
def build_policy(gen, min_gen_floor, not_before, not_after, mode, suites, routes, origin,
                 freshness_pk) -> bytes:
    """suites: [(id, state 0/1/2, kid 8 bytes, recipient_pk)];
    routes: [(route_id, frame_id, flags)]."""
    b = b"NQPL" + bytes([1]) + struct.pack(">IIQQB", gen, min_gen_floor, not_before, not_after, mode)
    b += bytes([len(suites)])
    for sid, state, kid, pk in suites:
        b += struct.pack(">HB", sid, state) + kid + struct.pack(">H", len(pk)) + pk
    b += bytes([len(routes)])
    for rid, frame_id, flags in routes:
        b += bytes([len(rid)]) + rid.encode() + bytes([frame_id, flags])
    return b + bytes([len(origin)]) + origin.encode() + freshness_pk


def mldsa_keypair(seed: bytes):
    """ML-DSA-65 (FIPS 204) verifying key and signing key from a 32-byte seed."""
    return ML_DSA_65.key_derive(seed)


def root_entry(ed_key: Ed25519PrivateKey, mldsa_seed: bytes) -> bytes:
    """64-byte baked-in root: Ed25519 public key || SHA-256(ML-DSA-65 verifying key)."""
    vk, _ = mldsa_keypair(mldsa_seed)
    return ed_key.public_key().public_bytes_raw() + hashlib.sha256(vk).digest()


def sign_policy(policy_bytes: bytes, signers) -> bytes:
    """signers: [(root_index, Ed25519PrivateKey, mldsa_seed)]. Hybrid signatures."""
    msg = b"NQSE1/policy" + policy_bytes
    out = struct.pack(">I", len(policy_bytes)) + policy_bytes + bytes([len(signers)])
    for idx, ed_key, seed in signers:
        vk, sk = mldsa_keypair(seed)
        sig = ML_DSA_65.sign(sk, msg, deterministic=True)
        assert len(vk) == MLDSA_VK_LEN and len(sig) == MLDSA_SIG_LEN
        out += bytes([idx]) + ed_key.sign(msg) + vk + sig
    return out


def sign_fresh(freshness_key: Ed25519PrivateKey, chal, current_gen, min_gen_floor, issued_at, exp) -> bytes:
    body = chal + struct.pack(">IIQQ", current_gen, min_gen_floor, issued_at, exp)
    return body + freshness_key.sign(b"NQSE1/fresh" + body)


def raw_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()
