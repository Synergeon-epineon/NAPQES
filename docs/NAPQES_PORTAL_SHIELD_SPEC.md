# NAPQES Portal Shield: drop-in browser sealing, specification v0.1

- **Status:** Pilot-stage implementation, verified as listed in section 13. Not independently reviewed or certified; do not enforce on high-value routes before the review in section 11.
- **Date:** 2026-12-14
- **Supersedes:** [NAPQES_JS_PORTAL_PROPOSAL.md](NAPQES_JS_PORTAL_PROPOSAL.md) (server-side design; NAPQES optional)

## 1. Goal and honest scope

A first-party script, loaded by an existing portal, seals sensitive form submissions in the browser. A gateway behind the TLS-terminating edge opens them. NAPQES v8 is a mandatory layer. Suites and recipients change through a signed policy, not a portal deploy.

**Protects against:** parties that terminate TLS before the gateway (CDN, cloud WAF, load balancers, proxy/APM logs, crash dumps), and misrouting.

**Does not protect against:** XSS or a compromised origin, malicious extensions or endpoints, an actively malicious edge that serves the HTML (it can also replace the SRI hash and root keys), or compromise of the policy-signing key.

**Post-quantum status.** The default suite (`0x0003`) is a post-quantum hybrid: HPKE with the X-Wing KEM (ML-KEM-768 + X25519), so recorded traffic stays confidential unless an attacker breaks BOTH ML-KEM and X25519. The signed policy uses hybrid signatures (Ed25519 + ML-DSA-65, both required). What is still not quantum-safe: the classical suite `0x0001` (kept only as a transitional, policy-deniable fallback; denied by default), the short-lived freshness bundle (Ed25519 only; a forgery can only replay an older, still hybrid-signed policy within its window), and the TLS leg to your edge (outside this module; deploy hybrid/PQ key exchange there). NAPQES adds algorithm diversity, not PQ strength: its security rests on SHA-256/HMAC, shared by HKDF, so there is no hedge against a hash break. The PQ primitives come from pure-Rust RustCrypto crates (`ml-kem`, `ml-dsa`, `x-wing`) that are pre-1.0 and, per their own READMEs, not independently audited.

## 2. Verified facts and constraints (wasm-builder, run in a temp copy)

- The v8 block API builds to `wasm32-unknown-unknown` only after gating `tokio`, `socket2`, `syslog`, `clap`, `pqcrypto-frodo` and the modules `self_test`, `kem`, `gateway`, `kem_exchange`, `ot_frame`, `protocols` off wasm, and adding `getrandom 0.2` with feature `js`.
- Patched result: 115,537 B wasm (45,633 B gzipped); 37/37 v8 KATs pass in Node (23 byte-exact encrypt and decrypt, 12 tamper, 2 negative). Not tested in a browser.
- v8 takes text only (`&str`), at most 65,535 codepoints. Ciphertext is `48 + 160*(B+2)` bytes: 2,928 B at B=16, 20,848 B at F=128, 164,208 B at F=1024.
- `NapqesKey` is 13 primes plus a 32-byte `sk`, with no serialization. The repo's hybrid KEM returns primes only, so it cannot key v8.
- A frame of F admits fewer than F codepoints (127 at F=128).

## 3. Suites

| id | Name | Status |
|---|---|---|
| `0x0003` | NAPQES v8 + AES-256-GCM over HPKE with X-Wing (ML-KEM-768 + X25519), HPKE-PQ KEM id `0x647a` | **Ships; default and preferred. Post-quantum hybrid.** |
| `0x0001` | NAPQES v8 + AES-256-GCM over HPKE DHKEM(X25519), KEM id `0x0020` | Ships as a transitional fallback. **Classical, not quantum-safe.** Denied by default; the policy can allow it per portal, and a route flag can forbid it. |
| `0x0002` | AES-256-GCM only | Reserved, not implemented. |

The signed policy lists each suite with its own recipient key and key id, and a state (`denied`, `allowed`, `preferred`). The client uses the preferred usable suite and never negotiates or falls back on its own. A route flagged **require-PQ** (flag bit 0) makes the client refuse to seal with a classical suite, and the gateway independently refuses classical envelopes on such routes and any suite the policy denies, so a stale or forced client cannot downgrade. Withdrawing or adding a suite is a policy change, not a portal deploy. Gateway-side telemetry counts traffic per suite, so remaining classical use is visible. The repo's FrodoKEM hybrid is not used: it cannot key v8, is not FIPS 203, and does not build for the browser. Unknown suite id means abort.

## 4. Key schedule (all suites)

- HPKE base mode, RFC 9180, HKDF-SHA256, export-only AEAD `0xFFFF`. Suite `0x0001` uses DHKEM(X25519, HKDF-SHA256) (reproduces RFC 9180 A.7.1). Suite `0x0003` uses the X-Wing KEM (draft-connolly-cfrg-xwing-kem; verified against its official vectors): the recipient secret is the 32-byte X-Wing seed, `enc` is the 1,120-byte ciphertext, the public key is 1,216 bytes, and the X-Wing shared secret is used directly as the HPKE shared secret with KEM id `0x647a` in the suite id. The recipient rejects a non-contributory X25519 component; an invalid ML-KEM ciphertext is handled by ML-KEM implicit rejection and fails at the tag check.
- `info = "NQSE1" || suite_id(2) || gen(4) || kid(8) || chal(16)` with fixed widths.
- `th = SHA-256("NQSE1/th" || lp(hdr_bytes) || lp(METHOD) || lp(route_id) || lp(origin))`, where `lp(x) = u16be(len) || x`. Bind the policy's `route_id` and origin string, not the raw path and host, which proxies rewrite. `hdr_bytes` covers every header field before `core_ct`.
- `E_n = Export("nqse1/napqes-v8" || th, 64)`; `E_a = Export("nqse1/aes256gcm" || th, 44)`; `E_a2 = Export("nqse1/aes256gcm-nonce" || th, 32)`.
- v8 key: `sk = HKDF-Expand(E_n[0:32], "nqse1/v8/sk", 32)`. Primes come from one `HKDF-Expand(E_n[32:64], "nqse1/v8/primes", 8160)`: 3-byte draws masked to 24 bits, reject values >= 14,000,000, add 1,000,000, deterministic Miller-Rabin with bases {2,3,5,7}, reject duplicates, keep draw order. If the stream is exhausted, hard-fail; never fall back to fresh randomness.
- GCM: `K_a = E_a[0:32]`. The nonce is synthetic and transmitted: `N_a = HMAC(E_a2, inner_ct)[0:12]`, so reuse requires identical inner ciphertexts.
- Nesting: `core -> NAPQES v8 (Frame F, aad="nqse1/inner"||AAD) -> AES-256-GCM(K_a, N_a, aad="nqse1/outer"||AAD)`. GCM is outer so a bad ciphertext fails on the cheaper check first.
- Reject an all-zero DH output and a non-canonical `enc` on both sides. Return one generic error, with no timing difference, for every failure after the length gate.

## 5. Payload layout and sizes

- Text only; reject lone surrogates with `isWellFormed()` and never repair them. Count codepoints, not UTF-16 units.
- Core is binary TLV at F=128, mapped byte to U+00xx: `intent_id`(2) + `cek`(32) + `mh`(32), about 66 codepoints. JSON `cek` and `mh` do not fit at F=128.
- Form fields and bulk data go in 16 KiB AES-256-GCM chunks under `cek`. Each chunk's nonce and AAD include `th`, the index, the total count and a final flag. Pad the last chunk to 16 KiB.
- **Decision for the pilot:** NAPQES protects only the core (`cek`, `mh`) at F=128, so bulk data has GCM-only protection and NAPQES does not hedge it. To put sensitive fields inside the dual-layer core, use F=1024 (about 164 KB per submission) or classify core versus bulk fields in the policy. Doubling each chunk with ChaCha20-Poly1305 hedges the bulk at extra cost.
- Retries resend the cached envelope byte for byte; the client never re-seals under the same `chal`.

## 6. Envelope `NQSE` v1 (big-endian)

```
 0  4  "NQSE"
 4  1  ver = 1
 5  1  flags   (bit0 = has chunks)
 6  2  suite_id
 8  4  gen
12  8  kid
20  1  frame_id (0=64, 1=128, 2=256, 3=1024)
21 16  chal
37 16  intent_id
53  E  enc     E = 32 (suite 1) or 1,120 (suite 3)
53+E 4 core_len (must be in the policy-allowed set)
57+E .. core_ct = N_a(12) || AES-256-GCM(inner NAPQES blob) incl. 16-byte tag
        header = 89 bytes (suite 1) or 1,177 bytes (suite 3)
        core_len = 12 + (48 + 160*(F+2)) + 16, fixed by frame_id (allowed-length gate)
..  4  nchunks, then per chunk: u32 len + ct + tag
```

The server builds the AAD from its own state (method, `route_id`, origin, expected suite, `gen`, `kid`, issued `chal`) and rejects any mismatch with the header. It never trusts client-supplied AAD. `bundle_hash` is sent so the gateway can refuse unknown builds; it is not attestation.

## 7. Policy, freshness and trust

- **Hybrid signatures.** Each root signs with BOTH Ed25519 (verified with `verify_strict`) and ML-DSA-65 (FIPS 204) over `"NQSE1/policy" || policy_bytes`; a root counts only if both verify, so forging a policy needs both a classical and a post-quantum break. Policy file: `u32 policy_len || policy_bytes || u8 n_sigs || n x (u8 root_idx || ed25519_sig[64] || mldsa65_vk[1952] || mldsa65_sig[3309])` (about 12 KB for two roots). Verify the exact transmitted bytes and parse only after verification, with length limits; fixed binary layout, duplicate suites rejected.
- **Compact roots.** A baked-in root is 64 bytes: the Ed25519 public key plus the SHA-256 pin of the root's ML-DSA key. The ML-DSA key travels in the policy file and must match the pin, which keeps the SRI-pinned tag small.
- Contents: `ver`, `gen`, `min_gen_floor`, `not_before`, `not_after` (24 to 72 h), suites with state, `kid` and recipient key each, route table (`route_id`, frame, flags with require-PQ), origin, freshness key.
- Roots: 2-of-n set baked into the SRI-pinned bundle; rotation is a root-signed next-set object with a monotonic version (not built).
- **Freshness bundle:** the one-time challenge response carries `{chal, current_gen, min_gen_floor, active_kid_set_hash, issued_at, exp}`, signed by a short-lived delegated key the policy lists. The client rejects a stale policy or inactive `kid`. A client-side stored generation is only a hint, since new browsers and cleared storage lose it.
- **No client-honoured `mode=off`.** The kill switch is `suspend`: the client refuses to submit and shows maintenance. Sealing is dropped only by deploying the previous bundle. Rollback is a higher-generation policy, never a lower one.
- Protected forms have no plaintext submit path: no `action`, and JS sets the target only after sealing succeeds.

## 8. Gateway

- **Rust only on the hot path.** Python v8 costs roughly 10 to 20 ms per request at F=128 (estimate); use Python only for vectors and tests.
- Placement: behind the TLS-terminating edge, in the origin trust zone, in front of the origin WAF and application. A CDN or edge WAF in front sees opaque bodies on protected routes, which is a documented loss of body inspection.
- Pre-auth order: cap `Content-Length` with a streaming limit; parse the fixed header; check `core_len` against the policy set; check the `chal` MAC prefilter; consume `chal`; KEM decapsulation (X-Wing or X25519) and HKDF; GCM check, stop on failure; NAPQES tag and decode; only then read chunks, within quota and policy maximum.
- `chal = id(8) || MAC_gw(id || exp || session || route)(8)`, issued only to a session and rate-limited. State machine `ISSUED -> PENDING -> DONE(response)` in a linearizable shared store (atomic `GETDEL`/Lua or SQL `UPDATE ... RETURNING`; no check-then-delete, no async replicas). Keep `DONE` for about 10 minutes keyed by `H(chal)` so byte-identical retries return the cached result; also keep a short-lived `H(enc)` seen-set against snapshot-restore replays. Active-active regions consume in the issuing region.
- Protected route without an envelope: reject with 428 or problem+json (not 426, which needs an `Upgrade` header); log only in observe mode. Base mode authenticates nobody, so quotas bind to the session at `chal` issuance.
- Rebuilt requests are forwarded with an authenticated internal header; strip any inbound copy. Log metadata only; never plaintext, keys or raw ciphertext.
- Telemetry comes from the gateway, not the client, and feeds CycloneDX entries per policy generation, route and suite (extending `cbom/`).

## 9. Drop-in interface

```html
<script src="/shield/napqes-shield.js" integrity="sha384-..." crossorigin
  data-policy-url="/.well-known/napqes-policy.bin"
  data-gateway="/napqes/v1"
  data-forms="form[data-napqes]"></script>
```

`await NapqesShield.ready()` and `await NapqesShield.seal(formOrData, {intent, route})` are the primary API. Optional fetch/XHR hooks only observe unprotected sensitive calls and are off by default, because monkey-patching is bypassable; the security boundary is the gateway rejection above. Serve the bundle from the portal's own origin with a strict nonce CSP, Trusted Types and `wasm-unsafe-eval`.

## 10. Required test vectors (gating)

1. RFC 9180 Appendix A vectors for DHKEM(X25519)/HKDF-SHA256, including export-only and exports longer than 32 bytes, plus the CFRG `hpke-test-vectors`.
2. Fixed-key `E_n`, `E_a`, `E_a2` in hex; one changed `th` byte changes all.
3. Prime derivation: seed to `sk` and 13 primes; boundaries 13,999,999 accepted and 14,000,000 rejected, duplicate rejection, stream exhaustion.
4. NAPQES v8 byte-identical across Python, native Rust and WASM, including `n=F-1` accepted, `n=F` rejected, lone surrogate rejected.
5. AES-GCM NIST or Wycheproof vectors plus an end-to-end vector.
6. Full envelope from fixed seeds, byte-exact, WASM-produced opened natively and the reverse.
7. Negatives: each header field flipped; wrong `kid`, `gen`, `frame_id`, method, route, origin; disallowed `core_len`; truncation; chunk reorder, drop, duplicate; replayed and expired `chal`; outer and inner tag flips; low-order and non-canonical `enc`. All post-length-gate rejections give an identical response.
8. Policy: RFC 8032 vectors; tampered byte, wrong domain prefix, small-order and non-canonical signatures, stale gen, expired policy, stale versus freshness bundle, root rotation chain, duplicate keys.
9. Exact NAPQES blob sizes of 10,608, 20,848 and 164,208 bytes at F=64, 128 and 1024; sealed `core_ct` adds 28 bytes (12-byte nonce + 16-byte tag).

## 11. Delivery plan

1. Land the wasm gating behind a `native` feature (default build unchanged) and reproduce 37/37 KATs; confirm Frame(F) sizing and the prime-expansion contract.
2. Implement HPKE export and the schedule in Rust (and a Python mirror for vectors); generate `tests/kat/shield_vectors.json` and cross-language tests.
3. Envelope codec, JS loader and worker, policy verifier, freshness bundle.
4. Rust gateway with the `chal` state machine; Playwright tests on Chromium, Firefox and WebKit (no plaintext on the wire, replay, tampered policy, rejection of unsealed routes, suspend, rollback).
5. Measure bundle size, latency and bandwidth at F=64/128/1024 on low-end mobile, then fix the default frame.
6. Pilot: observe, then canary by route, then enforce; independent review of the HPKE glue, key schedule and envelope before enforcing on high-value routes.

## 12. Remaining risks

- NAPQES v8 is non-standard and has no completed third-party review; it is an additional layer, not a primary control.
- The post-quantum primitives are pure-Rust RustCrypto crates (`ml-kem` 0.3, `ml-dsa` 0.1, `x-wing` 0.1): pre-1.0 and, per their READMEs, not independently audited. X-Wing is a CFRG draft and the HPKE-PQ KEM id `0x647a` is a draft codepoint; ML-KEM and ML-DSA themselves are final (FIPS 203 and 204). No official HPKE-with-X-Wing test vectors exist yet, so the HPKE layer is covered by the RFC 9180 vectors for the schedule, the official X-Wing vectors for the KEM, and an independent Python implementation for the composition.
- The freshness bundle is Ed25519 only. A quantum forger could replay an older policy within the bundle's validity window (the policy itself stays hybrid-signed).
- The classical suite `0x0001` is not quantum-safe. It is denied by default; if a portal allows it for a transition, traffic using it is exposed to harvest-now-decrypt-later until the policy denies it. The gateway counts per-suite traffic so this is observable.
- The TLS connection from the browser to your edge is outside this module. Deploy hybrid/PQ key exchange there for the leg this module does not cover.
- The page is the trust root; an active edge or XSS defeats the design.
- Gateway availability and DoS (challenge store, KEM and HKDF work, about 22 KB per request at F=128 with suite 3); browser WASM timing behaviour is unmeasured. The production bundle is about 409 KB (159 KB gzipped) and the signed policy about 12 KB.
- Operators may leave routes in observe mode indefinitely.

## 13. Implementation status (2026-12-15)

**Built and verified** (`rust/src/shield/`, `rust/src/wasm.rs`, `napqes-portal-shield/`):

- HPKE export-only for two KEMs: DHKEM(X25519) (RFC 9180 A.7.1 reproduced byte for byte) and X-Wing (the draft's official vectors reproduced: public key, ciphertext and shared secret). Key schedule, prime derivation and nested NAPQES v8 + AES-256-GCM seal/open work for both suites; relabelling a suite never opens.
- An independent Python implementation (`napqes-portal-shield/gateway/py/shield_ref.py`: HPKE/HKDF from the RFCs, X-Wing from the draft on `kyber-py`, ML-DSA via `dilithium-py`, v8 from `napqes.py`) produces byte-identical exports, v8 keys and full envelopes to Rust for all six vectors in `tests/kat/shield_vectors.json` (3 per suite; `tests/test_shield_vectors.py`) and matches the official X-Wing vectors. The wasm build reproduces the same envelopes and passes the repo's 23 positive and 12 tamper v8 KATs (`test/wasm_vectors.test.cjs`, 76 tests).
- Hybrid policy signatures (Ed25519 `verify_strict` AND ML-DSA-65, threshold of roots, ML-DSA key pinned by hash, parsed only after verification) and a signed freshness bundle. Policies in `tests/kat/shield_policy_vectors.json` are signed by the independent Python implementation and verified by Rust and wasm, including a classical-only forger, a post-quantum-only forger, and tampering in each part of the signature block.
- Reference gateway (`gateway/py/gateway.py`): structural length gate, server-side suite/key-id/route-flag enforcement, challenge MAC prefilter, atomic challenge state machine with cached byte-identical retries, 428 for plaintext on sealed-only routes, one generic error for every failure after the gate, per-suite usage counts.
- Client (`src/shield.js`, `src/loader.js`) and 18 end-to-end tests against the real gateway (`test/e2e.test.mjs`): default suite is post-quantum, no plaintext on the wire, fixed envelope size, replay and different-body rejection, tampered or classical-only-pinned or foreign-root policy, stale policy, suspend, rollback, wrong origin, oversize, lone surrogates, gateway down, and the agility cases (denied classical suite refused server-side, require-PQ route refuses classical, visible fall-back to classical only when policy allows it, no-PQ-suite refusal, all-suites-denied refusal).
- Verified in a real browser (integrated Chromium): drop-in loaded, hybrid-signed policy verified in browser wasm, client chose suite 3, the form was submitted as a 22,053-byte envelope (1,177 + 12 + 20,848 + 16) with no plaintext in the request, the gateway counted the PQ suite, and a plaintext POST was refused with 428.
- Test totals: 223 Rust lib tests (20 new), 462 Python tests (excluding `tests/test_kem.py`, which needs the `oqs` module absent from this environment), 94 Node tests. Production bundle: 409,038 bytes wasm (158,894 gzipped), before `wasm-opt`.

**Deviations from the earlier text of this spec**

- GCM nonce is synthetic and transmitted (section 4); `core_ct` starts with it.
- Policy and freshness use a fixed binary layout, not CBOR; `mode` is `observe | enforce | suspend` (no `off`).
- v1 carries the form fields inside the NAPQES core (JSON, byte to U+00xx mapping). A route's frame must therefore exceed the JSON size: F=128 admits about 127 bytes, F=256 about 255, F=1024 about 1,023. This suits logins and short decisions.
- The post-quantum KEM is X-Wing inside HPKE (not the repo's FrodoKEM hybrid).

**Not built yet**

- Chunked bulk bodies (`cek`/`mh` manifest, 16 KiB AES-GCM chunks, padded final chunk).
- Rust production gateway (only the Python reference exists; its challenge store is in-memory and single-process, with no linearizable shared store, no session-bound issuance or rate limits, no KMS/HSM key handling; pure-Python ML-KEM and v8 make it slow).
- Multi-browser Playwright suite (one browser checked manually), CSP/SRI deployment guide, bundle hash reporting to the gateway, CBOM generation, root-rotation objects and a policy-signing tool with HSM/offline workflow (`gen_policy_vectors.py` and the demo use fixed seeds and are test-only).
- A post-quantum freshness signature, per-session KEM, and a post-quantum TLS deployment guide for the edge leg.
- Independent review of the HPKE glue, key schedule, envelope and the PQ crates; WASM timing measurements; latency and bandwidth benchmarks on low-end mobile.
- Build prerequisites: `cargo install wasm-bindgen-cli --version 0.2.130` and the `wasm32-unknown-unknown` target (`node scripts/build-wasm.mjs`); the wasm build relies on `rust/.cargo/config.toml` (getrandom backend).
