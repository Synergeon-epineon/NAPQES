# NAPQES and the November 2026 Lattice Cryptanalysis Results

**Issued by:** Epineon
**Date:** 1 December 2026
**Version:** 1.0
**Refers to:**
- Cryptography Incident Review Group (CIRG), *Initial Assessment of
  Anthropic's Findings on Lattice Cryptography*, 30 November 2026 —
  <https://cirg.org/statements/1/>
- Anthropic, *Four papers on lattices: a Lean 4 formalization*, November
  2026 — <https://github.com/anthropics/formal-math/tree/main/lattices>

**Applies to:** NAPQES at commit `[[TO CONFIRM: commit hash at publication]]`
(Python reference, Rust core, LegacyShield gateway)
**Contact:** security@epineon.com

> **Status of this document.** This is a vendor statement by Epineon.
> CIRG, Anthropic and our auditors have not reviewed it. It explains how
> recently published research bears on NAPQES. It is **not a vulnerability
> advisory**: no vulnerability in NAPQES has been identified. We will revise
> it if the assessment of these results changes.

---

## Summary

- On 30 November 2026 Anthropic published four papers on lattice problems,
  with machine-checked proofs in Lean 4. The main result is a **quantum**
  algorithm that runs in quasi-polynomial time on certain **structured
  (module) lattice** problems. Those problems include random instances of
  Module-LWE, which underlies ML-KEM (FIPS 203) and ML-DSA (FIPS 204). The
  other three papers **strengthen** the theory behind **unstructured**
  lattice cryptography.
- The attack is asymptotic and, in the authors' word, "galactic". It does
  **not** threaten ML-KEM or ML-DSA at their standardized parameters. CIRG
  estimates that even 2^1000 quantum operations would fall far short of the
  cost of breaking their smallest parameter sets. No classical attack was
  improved. CIRG recommends continuing the post-quantum transition.
- **NAPQES is not directly affected.**
  - Its message cipher (NAPQES v8) is a symmetric construction built on
    HMAC-SHA256 and makes no lattice assumption.
  - Its post-quantum key establishment uses FrodoKEM, which relies on
    **unstructured** LWE. The attack does not reach this problem family,
    and the companion papers reinforce it.
  - NAPQES contains no structured-lattice scheme.
- **The results exposed gaps; we have closed some and are working on the
  rest.**
  - Until this release, NAPQES used only **FrodoKEM-640, NIST security
    level 1**, the lowest level the scheme offers. CIRG recommends the
    highest level that each application can support, and BSI recommends
    FrodoKEM only at levels 3 and 5.
  - The LegacyShield gateway now defaults to **FrodoKEM-1344-SHAKE (level
    5)**. It adds an ephemeral X25519 exchange and an algorithm identifier
    bound into the key derivation.
  - The general-purpose hybrid API still uses FrodoKEM-640 and carries no
    algorithm identifier.
  - Section 4 lists what is done and what remains.
- **These results do not require any customer action.** Section 5 gives our
  recommendations.

---

## 1. What was published

Anthropic shared the papers with CIRG members on 16 November 2026 and
published them on 30 November. They come with a Lean 4 formalization of
the main theorems, checked by Lean's kernel and by an independent kernel.
According to the repository, an internal Claude research model discovered
the results.

| # | Title | Direction |
|---|---|---|
| 1 | Galactic quasi-polynomial quantum algorithms for integral and module lattices | Attack: quantum, structured lattices |
| 2 | Approximate search SVP reduces to SIS and SIVP and, quantumly, to LWE and GapSVP | Foundations: unstructured lattices |
| 3 | A converse of the dual attack, and a quantum equivalence of SIVP and LWE at small noise rates | Foundations: unstructured lattices |
| 4 | Public-key encryption from GapSVP within Õ(n), classically | Foundations: unstructured lattices |

**Paper 1 in brief.** Structured lattice schemes work over the polynomial
ring Z[x]/(x^n + 1), where n is a power of two. A rank-k module lattice over
this ring is a lattice of dimension kn with extra algebraic symmetry.
Paper 1 gives quantum algorithms that exploit this symmetry. For rank k up
to polylogarithmic in n, they:

- approximate the shortest-vector, shortest-independent-vectors and
  closest-vector problems within a factor O(kn);
- solve random search Module-LWE with short secret and error, for suitable
  polynomial-size moduli;
- find the densest rank-one submodule of an NTRU lattice whose key has norm
  below √q;
- approximate short vectors in ideals of cyclotomic fields.

CIRG gives the running time as n^(poly(k)·log n). That is quasi-polynomial
in the ring degree n, but exponential in a polynomial of the rank k.

**Why "galactic".** The constants are astronomical. Paper 1 notes that for
ML-KEM-512 (n = 256, rank 2), some intermediate sampling instances have
dimension greater than 2^10400 (Section 9.6). The advantage grows only as
the ring degree n grows. ML-KEM and ML-DSA keep n = 256 fixed and raise
security by increasing the rank k (CIRG, footnote 3). The paper's abstract
states that "the algorithms are not practical for the parameter sets of
ML-KEM and ML-DSA".

---

## 2. Impact on cryptography globally

### 2.1 Where the results land

| Family | Examples | Paper 1 (quantum attack) | Papers 2–4 |
|---|---|---|---|
| Module-LWE / Module-SIS over power-of-two cyclotomic rings, fixed n | ML-KEM (FIPS 203), ML-DSA (FIPS 204) | Asymptotic quantum attack on search Module-LWE as n grows. Not practical at standardized parameters: CIRG puts the cost far above 2^1000 quantum operations even for the smallest parameter sets. ML-DSA's Module-SIS parameters are not treated. | Module-LWE analogues are not treated. Paper 2 extends its SIS reduction to Module-SIS (Theorem 10.2). |
| Ring-LWE with large ring degree | Homomorphic encryption (BGV family) | Paper 1 notes that, as n grows, the parameter regime of Ring-LWE homomorphic encryption falls within the range of its algorithm (pp. 76–77). These schemes raise security by increasing n, which is the direction in which the attack gains. The cost remains galactic. | — |
| NTRU over power-of-two cyclotomic rings | FN-DSA (Falcon) | Finds the densest rank-one submodule when the key norm is below √q. "The keys of Falcon are not treated" (Section 9.6). The rings of NTRU-HPS, NTRU-HRSS and NTRU Prime are outside the scope. | — |
| Lattice isomorphism problem (LIP) | HAWK | Quasi-polynomial quantum algorithms for search LIP on Z^m, and for a module version of LIP that the paper compares with the problem underlying HAWK (Table 1, Theorem 31.5) | — |
| Unstructured LWE / SIS | FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) | **None.** "Decoding and sampling in general lattices, LWE, SIS [...] are not treated." For lattices without module structure, the bounds "give no sub-exponential bound for LWE and SIS" (Overview, Section 9.6). | **Strengthened** (Section 2.3) |
| Hash-based and code-based | SLH-DSA (FIPS 205), LMS/XMSS, HQC, Classic McEliece | Not addressed | Not addressed |
| RSA and elliptic curves | RSA, ECDH, X25519, ECDSA | Not addressed. These remain breakable by Shor's algorithm on a large quantum computer. | — |

### 2.2 Why this matters even though nothing practical broke

1. **The structural question is no longer hypothetical.** In 2015,
   Langlois and Stehlé wrote that "no weakness is currently known for
   module lattices of module rank greater than 1" (quoted in Paper 1,
   Section 9.8). Paper 1 is a proven algorithm that exploits exactly this
   structure. It does not reach the parameters in use, but it ends the
   assumption that the algebraic structure gives an attacker nothing. CIRG
   expects the attack to improve. The open question is whether the
   improvements will reach practical parameters.
2. **The proofs are machine-checked.** The main theorems are formalized in
   Lean 4 and rest only on Lean's three standard axioms. Their correctness
   can be confirmed by rebuilding the proofs rather than through months of
   refereeing. As the authors note, readers must still judge whether the
   formal statements match the papers. The remaining uncertainty is how far
   the attack can be pushed, not whether it is correct.
3. **Cryptanalysis is moving faster.** In late October 2026, OpenAI and
   Anthropic announced claimed refutations of the Exponential Time
   Hypothesis; independent examination was still under way at last report.
   These lattice results followed about five weeks later. Hardness
   assumptions that must protect data for 10 to 30 years should be chosen
   with this pace in mind. That favours conservative assumptions, high
   security margins and the ability to change algorithms quickly.
4. **The transition must continue.** A large quantum computer breaks RSA
   and elliptic-curve cryptography with far fewer resources than this
   attack needs. CIRG's first recommendation is to continue the
   post-quantum transition. Its others are to:
   - use the highest security level that each application supports;
   - combine schemes with different mathematical foundations;
   - design for algorithm agility;
   - standardize more diverse alternatives.

### 2.3 What the companion papers add for unstructured lattices

Papers 2 to 4 extend the worst-case to average-case reductions that
underpin LWE and SIS.

- **Paper 2** shows that the *search* version of approximate SVP reduces
  to SIS classically and to LWE quantumly. This answers a question that
  Lyubashevsky and Micciancio asked in 2009, for SIS-based primitives and,
  quantumly, for encryption.
- **Paper 3** proves a converse of the dual attack: any efficient
  distinguisher for Gaussian noise modulo a lattice yields, by a quantum
  algorithm, a short dual vector. It also shows that at small noise rates,
  LWE is quantumly equivalent to approximate SIVP at the root Hermite
  factor where the basic dual attack is estimated to succeed. Informally:
  against unstructured LWE, the lattice-reduction attacks that parameter
  estimates already model are, asymptotically, the best possible.
- **Paper 4** bases public-key encryption on GapSVP within a near-linear
  factor Õ(n), using a classical reduction. The previous factors were
  Õ(n²) classically and Õ(n^1.5) quantumly.

CIRG calls these results "meaningful evidence in support of the
post-quantum security of mainstream unstructured-lattice systems". Two
caveats apply:

- The reductions are asymptotic. In the papers' own words, they "give no
  meaningful bounds for concrete parameters".
- Papers 2 and 3 state that they do not treat Module-LWE, so the added
  support for LWE applies to unstructured LWE only. (Paper 2 does extend
  its SIS reduction to Module-SIS.)

### 2.4 Related classical results

CIRG notes that the quantum result is separate from recent classical,
slightly subexponential attacks that build on the refutation of the
Exponential Time Hypothesis. Paper 1 (Section 12.5) surveys classical
algorithms that run in time 2^O(N / log log N) on LWE of dimension N with
small errors, and on Module-LWE.

These results cover **unstructured** LWE as well. In principle, that
includes the small-error regime that FrodoKEM uses. They are asymptotic,
and neither CIRG nor Paper 1 identifies any effect on standardized
parameter sets. We are tracking them. They are one more reason to move
beyond security level 1 (Section 4).

---

## 3. Impact on NAPQES

### 3.1 What NAPQES uses

| Component | Primitive | Security rests on | Affected by Paper 1? |
|---|---|---|---|
| Message cipher (NAPQES v8 AEAD) | HMAC-SHA256 only; key = 256-bit `sk` and a 13-prime tuple | PRF security of HMAC-SHA256 | **No.** No public-key or lattice assumption. Quantum attacks reduce to Grover search (128-bit post-quantum security). |
| Hybrid key establishment (`*_hybrid` API, Python and Rust) | FrodoKEM-640-SHAKE + X25519, combined with HKDF-SHA256 over a transcript that binds both public keys and both ciphertexts | Unstructured LWE **or** the elliptic-curve discrete logarithm | **No** |
| LegacyShield gateway key exchange (LSK2) | FrodoKEM-1344-SHAKE by default (976 and 640 configurable) + ephemeral X25519; the session key is derived under a pre-shared key of at least 256 bits (HMAC-SHA256); the suite identifier is bound into the derivation | Unstructured LWE **or** the elliptic-curve discrete logarithm **or** secrecy of the pre-shared key | **No** |
| Authentication | Pre-shared keys and HMAC-SHA256 confirmation tags | Symmetric cryptography | **No** |
| Structured-lattice schemes (ML-KEM, ML-DSA, Falcon, NTRU) | **None**, in the code or in its dependencies | — | — |

### 3.2 Why NAPQES is not directly affected

1. **The message cipher is symmetric.** NAPQES v8 encrypts and
   authenticates with HMAC-SHA256 alone. No lattice result, structured or
   unstructured, applies to it.
2. **FrodoKEM has no ring or module structure.** Its public matrix is a
   square integer matrix generated pseudorandomly from a seed, with no
   algebraic structure: 640 × 640 modulo 2^15 for FrodoKEM-640, and
   1,344 × 1,344 modulo 2^16 for FrodoKEM-1344. Paper 1's
   algorithms require module structure over Z[x]/(x^n + 1). For lattices
   without that structure, the paper states that it gives no
   subexponential bound. Avoiding exploitable algebraic structure was the
   documented reason for choosing FrodoKEM over ML-KEM. In exchange we
   accepted larger messages (a 9.6 KB public key and a 9.7 KB ciphertext)
   and a scheme without a NIST standard.
3. **Both key-establishment modes combine FrodoKEM with a second,
   independent secret.**
   - Against a classical adversary, the hybrid API stays secure if either
     FrodoKEM or X25519 holds. LSK2 stays secure if any one of FrodoKEM,
     X25519 or the pre-shared key holds.
   - Against a quantum adversary, X25519 contributes nothing, so the hybrid
     API then rests on FrodoKEM alone. LSK2's pre-shared key remains a
     quantum-resistant second factor.

### 3.3 What the companion papers mean for FrodoKEM, and what they do not

- They **do** strengthen the theory of the exact problem family that
  FrodoKEM relies on. They also add asymptotic evidence that the attacks
  which concrete FrodoKEM security estimates model are the right ones.
- They **do not** prove that FrodoKEM-640 is secure. FrodoKEM's concrete
  noise level is below what these theorems require, as it was for Regev's
  original 2005 reduction. FrodoKEM's concrete security still rests on
  estimates of the cost of the best known lattice attacks.

### 3.4 Gaps these results expose

1. **Security level.** Until this release, NAPQES used only FrodoKEM-640,
   which is NIST level 1.
   - CIRG's third recommendation is to use the highest level each
     application can support.
   - BSI's TR-02102-1 recommends FrodoKEM for long-term confidentiality
     only at levels 3 and 5 (FrodoKEM-976 and FrodoKEM-1344).
   - That left our margin against future progress in unstructured-lattice
     cryptanalysis the smallest the scheme offers.
   - **Status:** closed for the LegacyShield gateway, which now defaults to
     FrodoKEM-1344-SHAKE. Open for the hybrid API.
2. **Algorithm agility.** Our key-establishment wire formats carried no
   algorithm identifier, so changing the KEM required a code change and a
   coordinated upgrade of both ends.
   - **Status:** closed for LSK2, which now carries a suite identifier
     bound into its key derivation. Open for the hybrid API.
3. **Post-quantum diversity.** Our only post-quantum public-key component
   is a lattice scheme. This attack does not touch unstructured lattices.
   If lattice cryptanalysis advanced generally, however, the hybrid API
   would have no post-quantum fallback. LSK2 would still have its
   pre-shared key.
4. **Authentication.** NAPQES has no post-quantum signature yet. The
   signature scheme we eventually choose must take these results into
   account.
5. **Specification revision.** NAPQES implements the NIST Round-3 encoding
   of FrodoKEM. The current reference specification (2023 revision) adds a
   salt to ciphertexts. The hardness assumption is the same, but the two
   are not wire-compatible.

---

## 4. Our position and commitments

**Position.**

- We continue to base NAPQES key establishment on unstructured LWE. These
  results support that choice, though they do not prove it correct.
- We will not make NAPQES depend on a structured-lattice scheme alone. A
  deployment may need FIPS 203 compliance. In that case, ML-KEM may be
  added as an *additional* component combined with FrodoKEM, never as a
  replacement for it, and at its highest parameter set, ML-KEM-1024.
  `[[TO CONFIRM: product decision]]`
- We are not advising anyone against ML-KEM or ML-DSA. Against a quantum
  adversary they remain far stronger than RSA and elliptic curves, and CIRG
  recommends continuing the transition.

**Commitments.**

| # | Action | Addresses | Status / target |
|---|---|---|---|
| C1 | Add FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE, with known-answer self-tests from the official reference vectors | Gap 1; CIRG rec. 3; BSI | **Done in Rust** (power-on self-tests check both). Python: `[[TO CONFIRM]]` |
| C2 | Make FrodoKEM-1344-SHAKE the default for LegacyShield gateways, and FrodoKEM-976-SHAKE the minimum for other new deployments. FrodoKEM-640 stays available for migrating existing deployments. | Gap 1 | **Done for LegacyShield.** Other deployments: `[[TO CONFIRM]]` |
| C3 | Add a KEM-suite identifier, bound into the key derivation so that rewriting it causes key confirmation to fail, to the LSK2 and hybrid formats | Gap 2; CIRG rec. 4 | **Done for LSK2.** Hybrid format: `[[TO CONFIRM]]` |
| C4 | Evaluate a code-based KEM (HQC or Classic McEliece) as an optional extra component for deployments that require post-quantum diversity | Gap 3; CIRG rec. 4 | Evaluation report by `[[TO CONFIRM]]` |
| C5 | When signature-based authentication ships, base it on a hash-based scheme (SLH-DSA, FIPS 205), whose security rests only on properties of the hash function | Gap 4 | Roadmap `[[TO CONFIRM: product decision]]` |
| C6 | Track follow-up work on these results and on classical subexponential LWE algorithms. Revise this statement within 30 days of any result that changes the assessment for unstructured LWE. | — | Ongoing |
| C7 | Assess moving to the 2023 revision of FrodoKEM, as new suite identifiers alongside the current ones | Gap 5 | `[[TO CONFIRM]]` |

---

## 5. Guidance for NAPQES users

- **No action is required because of these results.** Data protected by
  NAPQES is not exposed by them.
- **Use the hybrid API** (`keygen_hybrid`, `encapsulate_hybrid`,
  `decapsulate_hybrid`) rather than the legacy FrodoKEM-only API. This was
  already our recommendation.
- **LegacyShield operators:**
  - Upgrade both gateways of a pair together. The new exchange
    (FrodoKEM-1344-SHAKE + X25519 + PSK) does not interoperate with
    earlier gateway builds.
  - Protect the commissioning pre-shared key as a long-term credential.
    Besides authenticating the exchange, it keeps session keys
    confidential even if FrodoKEM were broken.
  - On links slower than about 64 kbit/s, raise
    `kem_exchange_timeout_secs`.
- **Data that must stay confidential for many years:** move to
  FrodoKEM-976 or FrodoKEM-1344, which is already the gateway default.
  Start with links whose traffic an adversary could record today and
  decrypt later.
- **Other systems that use ML-KEM or ML-DSA:** follow CIRG. Use the
  highest parameter sets, combine schemes with different mathematical
  foundations, and build in algorithm agility.

---

## 6. What this statement does not claim

- **That FrodoKEM or unstructured LWE is proven secure.** The supporting
  reductions are asymptotic and do not apply to FrodoKEM's concrete
  parameters.
- **That NAPQES is immune to future cryptanalysis.** Our assessment covers
  the results published to date.
- **That ML-KEM or ML-DSA is broken.** Neither is.
- **That X25519 offers any protection against a quantum adversary.**
- **Anything about products other than NAPQES.**
- **That CIRG, Anthropic or our auditors endorse this assessment.**

---

## 7. References

**The results**

- CIRG, *Initial Assessment of Anthropic's Findings on Lattice
  Cryptography*, 30 November 2026. <https://cirg.org/statements/1/>
- Anthropic, Papers 1–4 and their Lean 4 formalization, November 2026.
  <https://github.com/anthropics/formal-math/tree/main/lattices>
- A. Langlois, D. Stehlé, "Worst-case to average-case reductions for
  module lattices", *Designs, Codes and Cryptography*, 2015.
- V. Lyubashevsky, D. Micciancio, "On bounded distance decoding, unique
  shortest vectors, and the minimum distance problem", CRYPTO 2009.
- O. Regev, "On lattices, learning with errors, random linear codes, and
  cryptography", STOC 2005; *J. ACM* 56(6), 2009.

**Standards and recommendations**

- ISO/IEC 18033-2:2006/Amd 2:2026 (FrodoKEM).
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
- BSI TR-02102-1, *Cryptographic Mechanisms: Recommendations and Key
  Lengths*, version 2026-01.

**NAPQES sources**

- Hybrid KEM: [`napqes_kem.py`](../napqes_kem.py),
  [`rust/src/kem.rs`](../rust/src/kem.rs)
- LegacyShield key exchange (LSK2):
  [`rust/src/kem_exchange.rs`](../rust/src/kem_exchange.rs)
- Key management and caveats:
  [`docs/fips/KEY_MANAGEMENT.md`](fips/KEY_MANAGEMENT.md),
  [`docs/CAVEATS.md`](CAVEATS.md)

---

## Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-01 | First issue |
