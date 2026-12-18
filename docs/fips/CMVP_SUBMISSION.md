# NAPQES Cryptographic Module: FIPS 140-3 Submission Package

**Module:** NAPQES Cryptographic Module (Rust crate `napqes` v0.1.0)
**Target:** FIPS 140-3, overall Security Level 1, software module
**Date:** 2026-12-07
**Status:** **Decision 2026-12-07: Route B** (run on validated OS modules, no own certificate; section 2). The Route A material (sections 4 to 6) is kept for when a customer needs a certificate in NAPQES's own name.
**Scope:** Only the NAPQES v8 AEAD and its key generation. The key exchange (FrodoKEM, X25519, LSK2) is out of scope for this submission (see section 7).

---

## 1. What a certificate would say, and what it would not

Read this section before engaging a lab. It sets what the company can claim publicly.

| Element | Algorithm approved by NIST? | What the certificate can cover |
|---|---|---|
| HMAC-SHA-256 (FIPS 198-1, FIPS 180-4) | Yes | Approved service: message authentication, and the NAPQES tag |
| SHA-256 | Yes | Only inside HMAC |
| DRBG (SP 800-90A) | Yes | Nonce and key generation (see section 4, G-2) |
| **NAPQES v8 encryption (the AEAD construction)** | **No** | **Non-approved service** |
| FrodoKEM, X25519 | No | Non-approved service (out of scope here) |

**The certificate will not say that NAPQES encryption is FIPS-approved encryption.** FIPS 140-3
approves only NIST-standardised algorithms. For symmetric confidentiality, those are the AES
modes in SP 800-38A to 38G. Project policy excludes AES, so that route is closed. A construction
made only of approved primitives (HMAC-SHA-256) is still a non-approved algorithm.

**What can honestly be claimed after validation:**

> "NAPQES is implemented in a FIPS 140-3 validated cryptographic module (certificate #xxxx).
> Its HMAC-SHA-256 authentication, key generation and self-tests are FIPS-approved. The NAPQES
> encryption construction is listed as a non-approved service."

**What must not be claimed:** "FIPS-approved encryption", "FIPS 140-3 encryption" or "FIPS-compliant
cipher" for NAPQES v8.

Customers in FIPS-mandated environments (US federal, FedRAMP, CMMC) may not rely on a
non-approved service to protect sensitive data. A certificate helps with procurement checklists
and the CRA, but it does not unlock those deployments for NAPQES encryption.

---

## 2. Decision required: which route

| | Route A: own CMVP certificate | Route B: run on validated OS modules (no own certificate) |
|---|---|---|
| Claim | "Validated module, cert #xxxx" | "All approved cryptography is performed by FIPS 140-3 validated modules (Windows CNG cert #..., OpenSSL FIPS provider cert #...)" |
| Engineering | `fips_provider` build (done) plus gaps G-1 to G-7 | `fips_provider` build (**done**); Linux verification (G-6) |
| Lab and CMVP | NVLAP lab testing, then CMVP review; historically more than a year in queue (check the CMVP *Modules In Process* list) | None |
| Cost | Lab fees (get a quote), engineering, re-validation for every change inside the boundary | Low |
| NAPQES encryption status | Non-approved service | Non-approved construction |

**Decision (2026-12-07): Route B.** Route A is started only if a named customer or tender needs a
certificate in NAPQES's own name. Neither route makes the encryption approved (section 1).

### 2.1 Route B: the public claim

Use this wording, and only when every condition in 2.2 holds:

> "In its FIPS build, NAPQES performs all FIPS-approved cryptographic operations (HMAC-SHA-256
> and random number generation) through FIPS 140-3 validated modules: Microsoft Windows CNG
> (CMVP certificate #[TO CONFIRM for the deployed Windows build]) and the OpenSSL 3 FIPS
> provider (CMVP certificate #[TO CONFIRM for the deployed provider version]). The NAPQES
> encryption construction and the FrodoKEM/X25519 key exchange are not FIPS-approved algorithms.
> NAPQES itself does not hold a FIPS 140-3 certificate."

Never shorten this to "FIPS 140-3 validated", "FIPS-certified" or "FIPS-approved encryption".

Fill in the certificate numbers from the NIST CMVP search
(https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search),
matching the exact Windows build or OpenSSL FIPS provider version the customer runs. A
certificate covers only the versions and platforms listed in its Security Policy.

### 2.2 Conditions for the claim to be true

| # | Condition | How it is enforced |
|---|---|---|
| B-1 | NAPQES is built with `--features fips_provider,fips_gate` | Release build script; the SBOM records the features |
| B-2 | Windows: the build of Windows is listed on a CNG FIPS 140-3 certificate | Deployment guide; customer responsibility |
| B-3 | Linux/macOS: the OpenSSL 3 FIPS provider is installed per its own Security Policy (`openssl fipsinstall`), and the configuration sets `default_properties = fips=yes` | **The module checks this at the first HMAC or random draw and panics if the FIPS provider is not enforced** (`fips_provider.rs`) |
| B-4 | `run_power_on_self_tests()` passes before use | `fips_gate` refuses all crypto until it does |
| B-5 | The claim is scoped as in 2.1 | Marketing and sales review |

---

## 3. What was implemented (2026-12-07)

| Item | Where | Status |
|---|---|---|
| `fips_provider` cargo feature | `rust/Cargo.toml` | Done |
| HMAC-SHA-256 through Windows CNG (`BCryptHash`, `BCRYPT_HMAC_SHA256_ALG_HANDLE`) | `rust/src/fips_provider.rs` | Done, tested |
| HMAC-SHA-256 through OpenSSL 3 (FIPS provider) on Linux and macOS | `rust/src/fips_provider.rs` | Done, tested (**G-6 closed**): 196/196 lib tests pass with byte-identical output; fail-closed without FIPS config |
| All AEAD HMAC calls (`hmac_digest`, `HmacKey`) routed through the provider; the hand-written one-block SHA-256 shortcut is disabled in FIPS builds | `rust/src/lib.rs` | Done |
| Nonce, prime and `sk` generation from the provider DRBG (`BCryptGenRandom` system-preferred RNG, or `RAND_bytes`) instead of `rand::thread_rng` (a user-space ChaCha12 generator, not SP 800-90A) | `rust/src/lib.rs`, `fips_provider.rs` | Done, tested |
| KAT-0: HMAC-SHA-256 CAST, RFC 4231 test case 2 (IG 10.3.A) | `rust/src/self_test.rs` | Done |
| Byte-identical output: the full KAT corpus (v7, v8, stream) passes through CNG | `cargo test --features fips_provider,fips_gate` | 196/196 pass |

FIPS build command (Windows):

```
cargo build --release --features fips_provider,fips_gate,fips_integrity
```

---

## 4. Open gaps before a lab submission (Route A)

| ID | Gap | Why the lab will raise it | Proposed fix | Effort |
|---|---|---|---|---|
| G-1 | Do approved services delegated to CNG/OpenSSL count for this module's own certificate? | Under FIPS 140-3 the approved algorithm implementations are normally inside the boundary and tested via ACVP. Delegating to another module may not be accepted. | **Lab question Q1.** Fallback: keep the Rust `hmac`/`sha2` inside the boundary, have the lab run ACVP on them (HMAC-SHA2-256, SHA2-256), and add an in-module HMAC_DRBG (SP 800-90A, built from HMAC only, consistent with the design). | Medium |
| G-2 | Entropy source | FIPS 140-3 requires an SP 800-90B entropy assessment (ESV certificate) or the "passively received entropy" caveat. | Use the OS entropy as passively received and state the caveat in the Security Policy, or reference the ESV certificate of the OS. | Low (documentation) |
| G-3 | The boundary does not match the build | `MODULE_BOUNDARY.md` says `napqes.dll` / `libnapqes.so`, but the crate builds only an `rlib` (statically linked into each executable). INT-2 hashes `current_exe()`, that is the whole application. | Add `crate-type = ["cdylib", "rlib"]`, a C ABI, and make INT-2 hash the loaded library (`GetModuleFileNameW` on the module handle; `dladdr` on Linux). | Medium |
| G-4 | No approved-service indicator | IG 2.4.C requires the module to tell the caller whether a service ran in approved mode. | Add `napqes_service_indicator()` (or a return flag) that reports approved for HMAC/keygen and non-approved for encrypt, decrypt and KEM. | Low |
| G-5 | KEM code is inside the library | `kem.rs` / `kem_exchange.rs` are compiled into the same crate, so they are inside any boundary drawn around it, and the Security Policy says key agreement is outside. | Either list KEM as non-approved services in the Security Policy (simplest), or move them to a separate crate outside the boundary. | Low / Medium |
| G-6 | OpenSSL backend not built or tested | Development is on Windows. | **Closed 2026-12-08.** Built and tested in a Debian Bookworm container with OpenSSL 3.0.9 FIPS provider. All 196 lib tests pass with byte-identical output under FIPS. Fail-closed test: running the test binary without `OPENSSL_CONF` causes `ProviderNotFips` and no HMAC or random call proceeds. | Done |
| G-7 | Key generation method | `sk` comes straight from DRBG output (SP 800-133r2 compliant). The prime tuple is chosen by rejection sampling from DRBG output, which is not a method SP 800-133 names. | **Lab question Q2.** If the lab objects, treat the primes as public parameters and `sk` as the only secret key, or document the primes as a derivation of DRBG output. | Lab question |
| G-8 | Performance of the FIPS build | CNG is called once per HMAC (thousands per message); the Rust fast path is disabled. | Measured 2026-12-08 with `examples/capacity_bench`. See table below. | Done |
| G-9 | Self-test SHA-256 comparisons | KAT-4 and KAT-9 compare a SHA-256 of the ciphertext computed with the Rust `sha2` crate. | Compare the full reference ciphertext instead, or hash with the provider. | Low |

**G-8 performance figures** (`enc_us` = encryption latency in µs):

| Message size | Windows default | Windows CNG (FIPS) | Overhead | Linux default | Linux OpenSSL 3 (FIPS) | Overhead |
|---|---|---|---|---|---|---|
| 8 B | 131 | 243 | 1.9× | 79 | 347 | 4.4× |
| 32 B | 640 | 856 | 1.3× | 270 | 1359 | 5.0× |
| 1 024 B | 19 261 | 25 696 | 1.3× | 9 780 | 35 518 | 3.6× |
| 4 096 B | 76 892 | 110 392 | 1.4× | 36 239 | 151 259 | 4.2× |

The Windows CNG overhead is dominated by the `BCryptDuplicateHash` per HMAC call. The Linux
overhead is higher because `EVP_MAC_CTX_dup` is more expensive than the CNG equivalent. Each
HMAC key is absorbed once into a provider context (keyed-context design); only the per-message
`dup → update → final` goes to the provider. The pure-Rust one-block SHA-256 shortcut is
disabled in FIPS builds.

Already in place: POST with a sticky error state (`fips_gate`), CRNG continuous test, INT-2
software integrity (HMAC-SHA-256, after the HMAC CAST), zeroization (`zeroize_key`,
`Secret32`, `SecretBytes`), constant-time tag comparison (TVLA attested), fuzzing, and the ABDK
audit (final report v1.0).

---

## 5. Questions for the CMT lab (first meeting)

1. **Q1:** Can the module's approved services (HMAC-SHA-256, DRBG) be provided by Windows CNG or
   the OpenSSL 3 FIPS provider in the same operational environment, or must they be inside the
   boundary and ACVP-tested?
2. **Q2:** Is generating the prime-tuple part of the key by rejection sampling from approved DRBG
   output acceptable under SP 800-133r2, or should it be treated as a public parameter?
3. **Q3:** Can the NAPQES encryption be listed as a non-approved service while its HMAC-SHA-256
   tag is claimed as an approved authentication service, or does the non-approved encryption
   make the whole encrypt service non-approved?
4. **Q4:** Which operational environments should be tested first (proposal: Windows 11 x64 and
   RHEL 9 x64), and what does adding ARM64 cost later?
5. **Q5:** Do they accept a module written in Rust, and do they need the toolchain version pinned
   (MSRV 1.88)?
6. **Q6:** What is their current backlog, and the expected time to submit to CMVP?

---

## 6. Package contents

| ISO/IEC 19790 / SP 800-140x item | Document | State |
|---|---|---|
| Non-proprietary Security Policy (SP 800-140B format) | [SECURITY_POLICY.md](SECURITY_POLICY.md) | Draft, updated 2026-12-07 |
| Cryptographic boundary | [MODULE_BOUNDARY.md](MODULE_BOUNDARY.md) | Draft; G-3 and G-5 open |
| Finite state model | [FSM.md](FSM.md) | Draft, new |
| Key management (SSPs) | [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md) | Draft |
| Algorithm validation evidence | [CAVP_EVIDENCE.md](CAVP_EVIDENCE.md) | Updated for `fips_provider` |
| Entropy and DRBG | [../DRBG_ATTESTATION.md](../DRBG_ATTESTATION.md) | Draft; G-2 open |
| Self-tests | `rust/src/self_test.rs` (rustdoc) | KAT-0 to KAT-8, INT-2 |
| SBOM | [sbom.cdx.json](sbom.cdx.json) | Must be regenerated (adds `windows-sys` / `openssl`) |
| Source code and build instructions | `rust/`, section 3 above | Ready |
| Constant-time, fuzzing, audit evidence | `docs/DUDECT_ATTESTATION.md`, `docs/FUZZ_ATTESTATION.md`, ABDK final report | Ready |

---

## 7. Key exchange (out of scope here)

FrodoKEM and X25519 are not NIST-approved, so they stay non-approved services. A second
FIPS-approved key-exchange profile, ML-KEM-1024 (FIPS 203) combined with ECDH P-384
(SP 800-56A), selected through the existing `KemSuite` id, could sit next to the Frodo suites
without breaking crypto agility. That is a separate design task.

---

## 8. Next steps

1. ~~Decide on Route A or Route B (section 2).~~ **Done (2026-12-07): Route B chosen.**
2. Route B remaining:
   - ~~Close G-6 (Linux OpenSSL 3 FIPS build and test).~~ **Done (2026-12-08).**
   - Regenerate the SBOM (`cargo cyclonedx` inside the FIPS container; the current `sbom.cdx.json` is hand-written from May).
   - Fill in the CNG and OpenSSL certificate numbers in section 2.1 (marked `[TO CONFIRM]`), matching the exact Windows build and OpenSSL provider version the customer runs.
   - Optionally add a Linux FIPS CI job (ask first; `ci.yml` has uncommitted changes).
3. Route A: shortlist NVLAP-accredited labs (check the current NVLAP list), send this package,
   and get answers to Q1 to Q6; then close G-1 to G-9 according to those answers.
