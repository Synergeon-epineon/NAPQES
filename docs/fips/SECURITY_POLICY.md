# NAPQES Non-Proprietary Security Policy

**Module name:** NAPQES Cryptographic Module  
**Module version:** 0.1 (Rust core, `napqes` crate v0.1.0)  
**FIPS 140-3 security level:** Level 1 (software)  
**Date:** 2026-12-07 (first draft 2026-05-28)  
**Status:** DRAFT — pending CMVP lab review. Submission scope and open gaps: [CMVP_SUBMISSION.md](CMVP_SUBMISSION.md)  
**FIPS build:** `cargo build --release --features fips_provider,fips_gate,fips_integrity`

---

## 1. Module Overview

The NAPQES Cryptographic Module is a software library implementing a symmetric
Authenticated Encryption with Associated Data (AEAD) scheme. All cryptographic
operations — token derivation, noise injection, deterministic padding, and
authentication — use HMAC-SHA256 (FIPS 198-1 / FIPS 180-4) as the sole primitive.

The module provides:

- Authenticated encryption and decryption of short-to-medium messages.
- HMAC-SHA256-derived key-stream masking of the token blob.
- A 256-bit authentication tag that binds ciphertext to optional Associated Data (AAD).

The module is intended for use in environments where pre-shared symmetric keys
are already established and message confidentiality, integrity, and authenticity
are required.

---

## 2. Module Boundary

**Module type:** Software module (dynamically linked library)

**Boundary:** The compiled Rust library object `libnapqes.so` (Linux),
`napqes.dll` (Windows), or `libnapqes.dylib` (macOS), produced from
`rust/src/lib.rs`. The module boundary is the public API surface defined by
the library's exported symbols.

**Inside the boundary:**

| Function | Purpose |
|---|---|
| `encrypt_bytes` | Authenticated encryption (random nonce) |
| `encrypt_bytes_with_nonce` | Authenticated encryption (caller-supplied nonce; test use only) |
| `decrypt_bytes` | Authenticated decryption |
| `encrypt_str` | Authenticated encryption, base64 output |
| `decrypt_str` | Authenticated decryption, base64 input |
| `generate_prime_numbers` | Key generation (uses OS DRBG) |
| `is_prime` | Deterministic primality test |
| `zeroize_key` | Secure erasure of key material |
| `run_power_on_self_tests` | Power-on known-answer tests |
| Internal HMAC helpers | `hmac_digest`, `key_bytes`, domain derivation functions |
| Self-test engine | `self_test::run_power_on_self_tests`, integrity check |
| `fips_provider` backend | Calls to the validated provider (CNG / OpenSSL FIPS) for HMAC-SHA256 and the DRBG |
| KEM services (`kem`, `kem_exchange`: FrodoKEM, X25519, LSK2) | Compiled into the same crate; **non-approved services** (§3) |

**Outside the boundary:**

- Network transport of key-exchange messages (the TCP gateway in `bin/ls_gateway.rs`).
- Entity authentication / digital signatures.
- Network transport (TLS, QUIC).
- Application logic, session management.
- The validated provider itself (Windows CNG, OpenSSL 3 FIPS provider) and the operating system's entropy source.

See [MODULE_BOUNDARY.md](MODULE_BOUNDARY.md) for a detailed boundary diagram and
description.

---

## 3. Approved Security Functions

With the `fips_provider` feature, the approved functions are executed by the
platform's validated provider: Windows CNG on Windows, the OpenSSL 3 FIPS
provider on Linux and macOS. Whether this module's certificate can rely on
that delegation is lab question Q1 in [CMVP_SUBMISSION.md](CMVP_SUBMISSION.md).

| Function | Standard | Mode | Provider (`fips_provider`) | Status |
|---|---|---|---|---|
| HMAC-SHA256 | FIPS 198-1, FIPS 180-4 | PRF (keyed derivation + authentication tag), integrity test | CNG `BCryptHash` / OpenSSL `EVP` HMAC | Approved |
| SHA-256 | FIPS 180-4 | Used exclusively inside HMAC | Same | Approved (via HMAC) |
| DRBG | SP 800-90A | Nonce, `sk` and key-element generation | CNG `BCryptGenRandom` (system-preferred RNG) / OpenSSL `RAND_bytes` | Approved (see §6) |

### Non-Approved Functions

| Function | Status | Note |
|---|---|---|
| NAPQES AEAD encryption / decryption | **Non-approved service** | Built from approved primitives, but the construction is not NIST-standardised. FIPS 140-3 approves only AES modes for symmetric encryption. |
| FrodoKEM-640/976/1344-SHAKE | Non-approved service | Not selected by NIST (FIPS 203 is ML-KEM) |
| X25519 | Non-approved service | Not in SP 800-56A / SP 800-186 for key agreement |
| HKDF inside the KEM combiner | Non-approved use | Used only by the non-approved KEM services |
| Prime generation (`is_prime`) | Non-security function | Deterministic computation; not a cryptographic primitive |

**Approved-service indicator:** not implemented yet (gap G-4, IG 2.4.C).

The NAPQES module uses FIPS-approved sub-primitives in approved modes. The
AEAD construction built on top of these primitives has not been standardised
by NIST. This is documented in `docs/PRIMITIVES_ATTESTATION.md` §3.

---

## 4. Roles and Services

The module supports two roles:

### 4.1 Crypto Officer (CO)

The Crypto Officer is responsible for:
- Generating key material via `generate_prime_numbers`.
- Securely distributing keys to Users.
- Invoking `run_power_on_self_tests` and verifying that self-tests pass before
  deploying the module in production.
- Zeroizing key material via `zeroize_key` when the key is no longer needed.
- Monitoring for error outputs from the module (authentication failures, self-test
  failures) and taking corrective action.

### 4.2 User

The User is an application that calls `encrypt_bytes` / `decrypt_bytes`
(or the string variants) with a pre-established key to encrypt or decrypt
messages. The User does not generate or manage key material directly.

### Service table

| Service | Role | Description |
|---|---|---|
| Encrypt | User | Encrypt a plaintext with authentication |
| Decrypt | User | Decrypt and verify an authenticated ciphertext |
| Key generation | CO | Generate a prime-tuple key |
| Key zeroization | CO | Securely erase key material |
| Power-on self-test | CO | Run KATs and integrity check |

---

## 5. Physical Security

This is a software module at Level 1. No physical security requirements apply.
The operational environment security (OS isolation, process memory protection)
is the responsibility of the deploying organisation.

---

## 6. Entropy and Random Number Generation

The module uses the operating system's cryptographically secure random number
generator for:
- Generating the 128-bit nonce per encryption call (`encrypt_bytes`).
- Generating key elements via `generate_prime_numbers`.

Platform-specific DRBG sources:

| Platform | Entropy source | SP 800-90A/B status |
|---|---|---|
| Linux ≥ 3.17 | `getrandom()` | SP 800-90B compliant when seeded from `/dev/urandom` |
| Windows ≥ Vista | `BCryptGenRandom` | SP 800-90A CTR_DRBG (CNG, CAVP-validated) |
| macOS ≥ 10.12 | `getentropy()` | SP 800-90B compliant |

**FIPS builds (`fips_provider`):** every nonce, `sk` and prime-candidate draw
comes from the provider's SP 800-90A DRBG: `BCryptGenRandom` with
`BCRYPT_USE_SYSTEM_PREFERRED_RNG` (CNG CTR_DRBG) on Windows, `RAND_bytes`
(OpenSSL FIPS provider) elsewhere.

**Non-FIPS builds** use `rand::thread_rng()`, a user-space ChaCha12 generator
seeded from the OS. It is **not** an SP 800-90A DRBG and is not used in FIPS
builds.

Entropy is passively received from the operating system (gap G-2). See
[DRBG_ATTESTATION.md](../DRBG_ATTESTATION.md) for the full entropy source
documentation.

---

## 7. Key Management

Full key management policy is documented in [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md).
Summary:

- **Key type:** Ordered tuple of K distinct prime integers in [1 000 000, 15 000 000].
- **Key serialisation:** `key_bytes = be5(key[0]) || ... || be5(key[K-1])`, K × 5 bytes.
- **Minimum key length:** K = 7 (35 bytes, 280 bits > FIPS 198-1 §3 minimum of 256 bits).
- **Recommended key:** K = 13 (65 bytes, 520 bits), ≈2^256.97 key space.
- **Key generation:** CSPRNG via `generate_prime_numbers`; caller may also supply externally generated primes.
- **Key entry/output:** In-memory only; the module provides no key serialisation or wrapping service.
- **Key zeroization:** Call `zeroize_key(&mut key)` when the key is no longer needed. Uses `ptr::write_volatile` to prevent compiler elision.
- **Key storage:** The module does not store keys. Persistence is the caller's responsibility.
- **FIPS builds — v7 HMAC key minimum (SP 800-131A §3):** Generating a v7 authentication tag requires at least K = 3 primes (key ≥ 15 bytes = 120 bits ≥ 112-bit minimum for HMAC key generation). Verifying archived v7 ciphertexts with shorter keys is allowed by SP 800-131A (legacy-use verification); only an empty key is refused. This is enforced in `rust/src/lib.rs` (`v7_key_bytes`).

---

## 8. Self-Tests

### 8.1 Power-On Self-Tests (POST)

The function `run_power_on_self_tests()` MUST be called by the CO before
production use. The state model is in [FSM.md](FSM.md). It executes:

0. **CAST — HMAC-SHA256 (KAT-0, IG 10.3.A):** RFC 4231 test case 2 through
   the module's HMAC function (the validated provider in FIPS builds). It runs
   first, so HMAC has passed its CAST before the integrity test uses it.
1. **KAT — encrypt:** Encrypt a fixed plaintext with a fixed key and nonce;
   compare to a known reference ciphertext.
2. **KAT — decrypt:** Decrypt the known ciphertext; compare to the original
   plaintext.
3. **KAT — authentication failure:** Attempt to decrypt a tampered ciphertext
   (one tag byte flipped); verify that authentication fails.
4. **Software integrity test (INT-2, CVF-V5-5):** Compute HMAC-SHA256,
   under the fixed public key `self_test::INTEGRITY_KEY`, over the executable
   file that contains the module, and compare it in constant time with the
   reference value in `<executable>.hmac`. The reference value cannot be
   embedded at compile time (a binary cannot contain its own digest); it is
   written after linking by the `napqes_integrity` tool and installed next
   to the executable. Modules built with the `fips_integrity` feature fail
   INT-2 when the reference file is missing; without that feature a missing
   file skips INT-2 (a present but wrong file always fails). INT-1 is a
   separate build-provenance check, not an integrity test.
5. **KEM known answers (KAT-8):** FrodoKEM-640-SHAKE decapsulation of a
   pinned (secret key, ciphertext) pair generated by liboqs
   (`rust/src/kat/frodo640shake_decap_kat.bin`, regenerated 2026-11-27 when
   the module moved from the AES to the SHAKE variant); the X25519
   RFC 7748 §6.1 vector; and the hybrid combiner on fixed inputs — in
   addition to the FrodoKEM and hybrid pairwise-consistency tests.

The complete list of KATs is in the rustdoc of `rust/src/self_test.rs`.

The function returns `Ok(())` on all-pass. On any failure it returns
`Err(SelfTestError)`. The CO must halt or refuse to encrypt/decrypt if
`run_power_on_self_tests()` returns an error.

KAT vectors are derived from `tests/kat/v6_vectors.json` (V001, V002, N001).

### 8.2 Conditional Self-Tests

**Continuous RNG test (CRNG):** Before each encryption call, the module
verifies that the generated 128-bit nonce differs from the previous nonce.
A repeated nonce causes the encryption to fail with an error. This protects
against catastrophic DRBG failure modes.

---

## 9. Mitigation of Other Attacks

### 9.1 Timing side-channels

The authentication tag comparison in `decrypt_bytes` is performed by
`ct_eq_bytes`, a constant-time function verified by empirical TVLA:

- `|max t| = 1.13` at n = 12.712 M measurements (threshold: 4.5).
- Assembly confirmed branchless: 32 load-XOR-accumulate-store triples, no
  data-dependent branches.

See [DUDECT_ATTESTATION.md](../DUDECT_ATTESTATION.md) for the full run history.

The noise-position oracle (`is_noise_pos`) and other HMAC derivation functions
are **not** claimed constant-time. Constant-time guarantees for the full
decrypt path are a roadmap item (Phase 2, workstream 2.2).

### 9.2 Side-channels not mitigated

Power analysis, electromagnetic analysis, and acoustic side-channels are out
of scope for Level 1 software module validation. Callers requiring physical
side-channel resistance must use a hardware security module (HSM).

---

## 10. Non-Claims

The following are **not** claimed by this module:

- FIPS 140-3 validated status (this document describes the module *preparing*
  for CMVP submission, not a validated module).
- NIST-standardised AEAD algorithm (see `SECURITY_TARGET.md §6.2`), or
  FIPS-approved encryption of any kind.
- FIPS-approved post-quantum key encapsulation or digital signatures (the KEM
  services are present but non-approved).
- Resistance to all timing side-channels in the full decrypt path.
- Approved key agreement or key transport.

---

## 11. References

| Document | Location |
|---|---|
| Wire format specification | `SPEC.md` |
| Security target and adversary model | `docs/SECURITY_TARGET.md` |
| FIPS primitive mapping | `docs/PRIMITIVES_ATTESTATION.md` |
| Module boundary | `docs/fips/MODULE_BOUNDARY.md` |
| Key management | `docs/fips/KEY_MANAGEMENT.md` |
| DRBG & entropy | `docs/DRBG_ATTESTATION.md` |
| CAVP evidence | `docs/fips/CAVP_EVIDENCE.md` |
| Known caveats | `docs/CAVEATS.md` |
| Constant-time attestation | `docs/DUDECT_ATTESTATION.md` |
| Fuzz attestation | `docs/FUZZ_ATTESTATION.md` |
| FIPS 198-1 (HMAC) | https://csrc.nist.gov/publications/detail/fips/198/1/final |
| FIPS 180-4 (SHA) | https://csrc.nist.gov/publications/detail/fips/180/4/final |
| SP 800-90A (DRBG) | https://csrc.nist.gov/publications/detail/sp/800/90/a/rev-1/final |
| SP 800-90B (Entropy) | https://csrc.nist.gov/publications/detail/sp/800/90/b/final |
| ISO/IEC 19790:2012 | FIPS 140-3 base standard |
