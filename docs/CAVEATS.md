# NAPQES Known Caveats — Issue Triage

**Status:** Phase 0 baseline (2026-05-12)
**Wire format:** v7 (frozen — see [`SPEC.md`](../SPEC.md)); supersedes v6 as of the CVF1 fix (2026-07-06)
**Owner placeholders:** replace with GitHub username when repo is published.

This file serves as the issue-tracker stand-in until the repository moves to
a public host with native issue tracking. Migrate each entry to a GitHub issue
at that point and update this file to reference the issue number.

---

## CVF1 — Ciphertext byte-length leaks plaintext content (IND-CPA theorem false)

| Field | Value |
|---|---|
| **ID** | CVF1 |
| **Category** | Flaw |
| **Severity** | Critical (IND-CPA distinguishing advantage ≈ 1) |
| **Affects** | `encrypt_bytes` / `decrypt_bytes` / `encrypt_str` / `decrypt_str` (napqes.py block mode); `docs/napseq-eprint-preprint.tex` Theorem 1 (IND-CPA) |
| **Introduced** | v6 (LEB128 token encoding) |
| **Owner** | TBD |
| **Status** | **Fixed** (v7 wire format, 2026-07-06) |
| **Risk retired** | — (new finding from external audit review) |

**Description.** Each token is `token = codepoint × key_element + addend`
with `key_element ≈ 10⁶–10⁷` (≈ 2²⁰–2²³). The retired v6 format serialised
tokens with unsigned LEB128 (variable-length) *before* XOR-masking. Because
the LEB128 byte-length of a value grows with its magnitude, and token
magnitude scales with the plaintext codepoint, the serialised token blob's
byte-length — and hence the final ciphertext's byte-length — depended on
plaintext codepoint *values*, not just the padded codepoint *count*. Two
plaintexts of equal padded length (same padding bucket, same
HMAC-derived noise pattern) could still produce ciphertexts of different
byte-length: e.g. `n` copies of U+0001 (token ≈ 2²⁰, ~3 LEB128 bytes) vs.
`n` copies of U+FFFF (token ≈ 2³⁶, ~6 LEB128 bytes). The domain-0x07 XOR
mask is length-preserving, so it does not hide this — the distinguisher
gives an IND-CPA advantage ≈ 1, even under fresh nonces.

This also invalidated a step of the IND-CPA hiding lemma in
`docs/napseq-eprint-preprint.tex` (Theorem 1), which asserted "since $B$ is
the same length for both plaintexts $m_0, m_1$ (they have equal padded
lengths by the IND-CPA requirement)" without justification: equal padded
codepoint count does not imply equal serialised byte-length under a
variable-width encoding.

**Fix (v7 wire format).** Block-mode tokens are now serialised with a
constant-width, 8-byte big-endian field
(`napqes._fixed_encode_tokens` / `_fixed_decode_tokens`) instead of LEB128.
Every token occupies the same number of bytes regardless of magnitude, so
the serialised blob's length is `token_count * 8` — a function only of the
token *count*, which is itself a function of the padded codepoint count and
the HMAC-derived, content-independent noise schedule (domain `0x00`), never
of codepoint values. This restores the hiding-lemma step: for a fixed
challenge nonce, equal padded length now provably implies equal blob
byte-length. See `SPEC.md` §4–§5 and
`docs/napseq-eprint-preprint.tex` (Section "Wire Format (Version 7 —
CVF1 fix)" and the erratum remark on the hiding lemma) for the full
corrected argument.

Legacy v6 ciphertexts remain fully authenticated and readable via explicit
opt-in (`decrypt_bytes(..., legacy_v6_varint=True)`); they were never
vulnerable to tampering, only to this length side channel. The fix has been
applied consistently across the Python reference implementation, the C
port (`C/napqes.c`), and the Rust core (`rust/src/lib.rs`); all three
produce byte-identical v7 ciphertexts (verified via
`tests/kat/v6_vectors.json`, regenerated under the new encoding, and
`tests/test_cross_lang.py`).

**Not fixed (tracked as a CVF1 follow-up).** `encrypt_stream` /
`encrypt_stream_ae` (napqes.py streaming API) still serialise tokens as
LEB128 varints and therefore exhibit the same magnitude-dependent
byte-length pattern. This does not break an IND-CPA claim for streaming
mode specifically, because streaming mode already discloses the exact
plaintext length (no padding is applied there) — but the pattern is present
and should be closed in a future fix for defence in depth.

---

## CVF3 — Nonce reuse yields key recovery via the length channel (and, more directly, via the affine token structure alone)

| Field | Value |
|---|---|
| **ID** | CVF3 |
| **Category** | Flaw |
| **Severity** | Critical (key recovery under nonce reuse) |
| **Affects** | `napqes.py`, `rust/src/lib.rs`, `C/napqes.c` (all block-mode encrypt paths); `docs/napseq-eprint-preprint.tex` Table 4 ("Nonce-reuse key recovery" row) |
| **Introduced** | v1 (affine token construction: `token = codepoint * key_element + addend`) |
| **Owner** | TBD |
| **Status** | **Fully closed for v8** (misuse-resistant synthetic-IV key schedule shipped 2026-07-07, `encrypt_bytes_v8`/`decrypt_bytes_v8`, `rust/src/lib.rs`) — v7's random-nonce API keeps the documented residual below for callers who have not migrated |
| **Risk retired** | — (new finding from external audit review) |

**Description.** Every internal value NAPQES derives — noise positions
(domain `0x00`), noise characters (`0x04`), addends (`0x01`, `0x05`),
padding (`0x06`), and the XOR keystream (`0x07`) — is a deterministic
function of `(key_bytes, nonce)` alone via
`Derive_d(kb, N, ctx) = HMAC(kb, d‖N‖ctx)`; nothing else is random. A
repeated nonce therefore reproduces an identical keystream and identical
noise/addends (a two-time pad). `docs/napseq-eprint-preprint.tex` Table 4
advertised `Nonce-reuse key recovery: No` as an advantage over AES-GCM and
ChaCha20-Poly1305 — this was false.

The audit finding describes one escalation route: under a fixed nonce,
varying a real-plaintext codepoint `c` at a chosen position and watching
the (pre-CVF1) LEB128 ciphertext-length channel for the boundary transition
recovers `k_j` via a binary search, without ever attacking the mask. Since
the CVF1 fix (fixed-width 8-byte token encoding), this exact length-boundary
route is closed for the block API — but a strictly more direct route
remains, and does **not** depend on the length channel at all: the
domain-`0x07` mask is a plain XOR, so under a reused nonce, XOR-cancelling
two ciphertexts recovers the plain XOR of their fixed-width token fields
exactly; combined with one known plaintext codepoint at a given real-token
position, this yields the *exact* integer token value at that position for
a second, unknown codepoint. Two such known-plaintext tokens at the same
position give two equations `t = c*k + a` in the two unknowns `k, a`,
solved exactly by ordinary linear algebra (`k = (t1-t2)/(c1-c2)`). This
needs only known-plaintext, not chosen-plaintext, and is unaffected by the
CVF1 fix. Recovering `k_j` for each of the `K` key-tuple positions (cycled
via `real_idx mod K`) fully recovers the key. This is strictly worse than
an ordinary stream cipher's nonce-reuse confidentiality loss, and worse
than AES-GCM/ChaCha20-Poly1305 losing only their authentication key under
nonce reuse.

**Fix shipped (2026-07-06).**
- **Table 4 corrected.** `docs/napseq-eprint-preprint.tex` now states
  `Nonce-reuse key recovery: Yes (catastrophic)` for NAPQES, with a footnote
  proving the exact algebraic recovery above, and a new subsection
  ("Nonce Reuse Is Key-Recoverable, Not Merely Confidentiality-Losing")
  explaining why this is worse than a standard two-time pad and why the
  CVF1 fix does not (and cannot) close it. `comparator.py`'s
  "Nonce-reuse consequence" row and `docs/SECURITY_TARGET.md`'s "Nonce
  reuse" / "Key-recovery from ciphertext" rows were corrected to match —
  they previously repeated the same false "HMAC prevents direct algebraic
  recovery" / "standard AEAD limitation" claims.
- **Caller-chosen-nonce entry points restricted.** `rust/src/lib.rs`'s
  `encrypt_bytes_with_nonce` (an explicit-nonce encrypt used only by the
  FIPS power-on self-test and KAT verification) was `pub`, i.e. part of the
  crate's public API — any external consumer could call it in production
  with an attacker-influenced or accidentally-reused nonce. It is now
  `pub(crate)`; the external `rust/tests/kats.rs` integration test (which
  required `pub` visibility) was moved in-crate as
  `rust/src/kat_cross_check.rs` (a `#[cfg(test)]` unit-test module), and
  `tests/test_cross_lang.py` was updated to invoke
  `cargo test --lib kat_cross_check` instead of `cargo test --test kats`.
  Similarly, C's `napqes_encrypt_bytes_with_nonce` (`C/napqes.c` /
  `C/napqes.h`) is now compiled only when `NAPQES_ENABLE_TEST_NONCE_API` is
  defined; the default `napqes.o` / `napqes_demo` build does not define it,
  so the symbol is absent from the production library, and only the
  `make kat-test` target (which defines the macro) compiles and links it.
  The Python reference (`napqes.py`) never exposed a public encrypt
  function accepting a caller-supplied nonce — its one internal nonce-taking
  helper (`tests/gen_kats.py`'s `_encrypt_with_nonce`) was already
  underscore-private and test-only, so no change was needed there.
- Full regression suite re-run after these changes: 245 Python tests (1
  pre-existing, unrelated skip), 76 Rust unit tests (including the moved
  `kat_cross_check` module and the FIPS self-test, which still exercises
  the now-`pub(crate)` `encrypt_bytes_with_nonce` internally), and
  `tests/test_cross_lang.py`'s Rust↔Python cross-language checks all pass.
  The C side could not be compiled/verified in this environment (no C
  toolchain available — same known residual as CVF2).

**Not fixed for v7 — tracked as future work for callers who do not migrate.**
Correcting the documentation and removing the public misuse entry point
did not, by itself, change the underlying cryptographic property of the
*v7* wire format: NAPQES v7 nonce reuse remains catastrophic and
key-recoverable whenever a nonce is reused, by whatever means (DRBG
failure, restart-and-replay, a future caller-supplied-nonce API, etc.).
The 128-bit random nonce makes *accidental* reuse a ≈ 2⁶⁴ birthday event,
and the Rust core additionally runs a consecutive-nonce CRNG check
(`generate_nonce_with_crng_check`, SP 800-140B §4.9.2) that catches
back-to-back identical nonces from a failed DRBG — but this catches only
the immediately-previous nonce, not reuse across restarts, processes, or
replayed ciphertext, and no equivalent check exists in the Python or C
reference implementations.

**Fully closed (2026-07-07) via the v8 key schedule.** `rust/src/lib.rs`
now ships `generate_v8_key`/`encrypt_bytes_v8`/`decrypt_bytes_v8`, which
replace the CSPRNG nonce with a synthetic IV (RFC 5297/AES-GCM-SIV style):
`N = HMAC(sk, 0x0A‖be8(|aad|)‖aad‖message)[0:16]`, keyed by the
independently-sampled `sk` introduced by the same fix (see CVF8/CVF13
below). Because the nonce is now a deterministic PRF of `(sk, aad,
message)`, two *different* `(aad, message)` pairs can only share a nonce
via an HMAC-SHA256 collision (cryptographically negligible) — the
affine-cancellation key-recovery route above requires two *different*
known plaintexts under one *reused* nonce, which the v8 schedule makes
infeasible by construction rather than merely improbable. This is the
standard MRAE trade-off (misuse resistance in exchange for determinism):
re-encrypting the *identical* `(aad, message)` pair under the same v8 key
reproduces the identical ciphertext, which discloses only plaintext
equality — never a key-recovery or confidentiality break. See
`docs/napseq-eprint-preprint.tex`, "V8 Key Schedule and Synthetic Nonce",
for the full specification and updated security argument.

Callers who need probabilistic ciphertexts even for repeated identical
messages (rather than misuse resistance) should keep using the v7
random-nonce API (`encrypt_bytes`), which retains the residual described
above. The v7 and v8 wire-layouts are byte-shape-identical but **not**
interoperable with each other (different key schedule, different nonce
derivation); per the CVF7 format-selection philosophy, callers must agree
out-of-band on which schedule a given key/ciphertext uses. The Python and
C reference implementations have not yet been ported to the v8 schedule;
this is tracked as a follow-up so all three languages offer the
misuse-resistant path.

---

## CVF8 — IND-CPA bound ignores the actual key entropy and key size

| Field | Value |
|---|---|
| **ID** | CVF8 |
| **Category** | Algorithm |
| **Severity** | Critical for small `K` (theorem false as stated for `K` below the derived floor); imprecise (non-standard assumption) for the default `K=10` |
| **Affects** | `docs/napseq-eprint-preprint.tex` Theorem 1 (IND-CPA, `thm:ind-cpa`) |
| **Introduced** | Original theorem statement (no key-entropy term) |
| **Owner** | TBD |
| **Status** | Proof-level correction shipped 2026-07-07; **residual non-standard-assumption fully closed for v8** (2026-07-07, `generate_v8_key`/independent `sk`, `rust/src/lib.rs`) — see "Not fixed" below for v7's remaining scope |
| **Risk retired** | — (new finding from external audit review) |

**Description.** Theorem 1 bounded the adversary's IND-CPA advantage by
`Adv^PRF_HMAC-SHA256(B1) + q²/2^128`, with no term depending on `K` or
`|𝒫|`. The HMAC key `kb = key_bytes(k)` is not a uniform bit-string — its
min-entropy is `H∞(k) = log2(|𝒫|!/(|𝒫|−K)!)` (≈196 bits for `K=10`, ≈20
bits for `K=1`) — so the standard uniform-key HMAC-SHA256 PRF conjecture
does not, by itself, rule out an adversary that recovers `k` by offline
exhaustive search at cost `≈2^H∞(k)`. For small `K` this search is cheap,
making the original theorem false as stated for admissible small key
sizes, and the `≈2^196` key-space figure never entered the bound even at
the paper's own default `K=10`.

**Fix (proof-level).** Theorem 1 is restated with an explicit key-guessing
term `q_F·2^(−H∞(k))`, proved via a new key-guessing lemma. A new remark
states precisely that, once the guessing term is paid for, the residual
PRF advantage is against the *actual* prime-tuple key distribution — a
non-standard, weaker assumption than the conventional uniform-key
conjecture — rather than silently treating the two as equivalent. A
minimum-key-size remark derives `K≥7` as the floor required for the
guessing term to be negligible against the paper's own ≈128-bit
post-Grover target, and states it as a normative requirement. See
`docs/napseq-eprint-preprint.tex`, Theorem 1 and the subsection
"CVF8: Minimum Key Size and Removing the Residual Non-Standard
Assumption" (`sec:cvf8-fix`), for the full corrected argument.

**Not fixed for v7 (tracked as a CVF8 follow-up).** The v7 theorem still
rests on a non-standard "PRF under the prime-tuple key distribution"
assumption rather than the conventional uniform-key one, for callers who
have not migrated to v8. `KeyGen`'s default `K=10` already exceeds the
derived `K≥7` floor with margin, and no reference implementation
currently permits configuring `K<7`, so there is no known exploitable gap
at default v7 settings today.

**Fully closed (2026-07-07) via the v8 key schedule.** The fully rigorous
fix anticipated above — an HMAC subkey independent of the prime-tuple
entropy — is now shipped: `rust/src/lib.rs`'s `generate_v8_key` samples a
256-bit `sk` via CSPRNG *independently* of the prime tuple (not derived
from it by any function, unlike an HKDF-over-`kb` design, which would
remain correlated with `k` and would not by itself close CVF13's
simulation gap below). `encrypt_bytes_v8`/`decrypt_bytes_v8` key every
domain derivation with this independent `sk`, so `H∞(sk) = 256` exactly
and the conventional uniform-key HMAC-SHA256 PRF assumption applies
directly — no key-guessing term, and no non-standard key-distribution
hypothesis, is needed for v8. See `docs/napseq-eprint-preprint.tex`, "V8
Key Schedule and Synthetic Nonce", for the restated theorem under the v8
schedule. The Python and C reference implementations have not yet been
ported to v8; this is tracked as a follow-up.

---

## CVF9 — INDCPA was never formally defined, and the challenge-equality constraint was ill-specified

| Field | Value |
|---|---|
| **ID** | CVF9 |
| **Category** | Architecture |
| **Severity** | Theorem 1 was not well-defined (no formal notion, ambiguous length metric, circular use of an unproved precondition) |
| **Affects** | `docs/napseq-eprint-preprint.tex` Theorem 1 (IND-CPA, `thm:ind-cpa`) and its proof |
| **Introduced** | Original theorem statement (informal, inline experiment sketch only) |
| **Owner** | TBD |
| **Status** | **Fixed** (proof-level correction, 2026-07-07) |
| **Risk retired** | — (new finding from external audit review) |

**Description.** The paper claimed the scheme "is IND-CPA secure" and
proved it via "the standard IND-CPA experiment", but no formal IND-CPA
definition (adversary, oracles, challenge, advantage) appeared anywhere —
the experiment was only sketched inline inside the proof. The sketch's
challenge constraint, "`A` submits a challenge pair `(m0,m1)` of equal
padded length", is non-standard (the textbook constraint is `|m0|=|m1|`,
equal plaintext length, with no padding precondition) and never states
which of three genuinely different quantities — codepoint count, on-wire
byte length, or the padded bucket `B` — "length" refers to. Because the
metric was undefined, the theorem was not well-defined, and the hiding
lemma's proof later invoked "equal padded lengths by the IND-CPA
requirement" as an unproved assumption to close a step that would
otherwise be circular.

**Fix (proof-level).** `docs/napseq-eprint-preprint.tex` now states a
formal `Definition~\ref{def:ind-cpa}` (adversary, encryption oracle,
challenge, advantage) immediately before Theorem 1, using the standard
constraint `|m0|=|m1|` measured in Unicode codepoints — the only metric
NAPQES's algorithm triple (`Definition~\ref{def:aead-triple}`) is typed
against — with no "equal padded length" precondition imposed on the
adversary. A new remark (`rem:equal-padded-derived`) then *derives* equal
padded length as a consequence of `|m0|=|m1|`, from the padding formula
`B = max(16, 2^ceil(log2(n+1)))` being a deterministic function of
codepoint count alone: this closes the circularity, since the fact the
proof needs is now proved from the definition rather than assumed
alongside it. Every subsequent occurrence of "equal padded length" in
Game `G0`'s challenge step and the hiding lemma's proof now cites this
derived fact instead of an unproved requirement. A further remark
(`rem:cvf9-byte-metric`) states the residual scope limitation explicitly:
the guarantee is with respect to `M`'s codepoint metric only, and does not
extend to external byte-string encodings of unequal codepoint count but
equal on-wire byte length — that scenario is cross-referenced to CAV-003
(padding length-bucket leakage), which was already open and is not
resolved by this fix.

**Scope of the fix:** `docs/napseq-eprint-preprint.tex` only — a new
audit-finding remark, a new formal `Definition~\ref{def:ind-cpa}`, two new
remarks deriving equal padded length and stating the codepoint/byte scope
limit, and small edits to Theorem 1's statement and proof (Game `G0`'s
challenge step, the hiding lemma's "equal byte-length of `B`" paragraph)
to cite the new definition and remarks instead of the old inline,
ambiguous phrasing. No change to `napqes.py`, `rust/src/lib.rs`, or
`C/napqes.c`, and no change to the theorem's bound or proof structure:
this finding is that the security *notion* and one proof step's
justification were underspecified, not that the underlying argument
(once the definition is fixed) fails to go through — `|m0|=|m1|` in
codepoints was already, in substance, what the original argument needed,
it was just never stated as the formal constraint and was instead
re-derived informally and circularly at the point of use.

**Not fixed (residual, tracked as a CVF9/CAV-003 cross-reference).** The
fix formalizes the definition and metric for NAPQES's own message space
(Unicode codepoint sequences) but does not address CAV-003 (padding
length-bucket leakage) itself: ciphertext length still reveals the padding
bucket, so two plaintexts that are equal-length only when measured in
some other metric (e.g. on-wire byte length of an external encoding) than
the codepoint metric NAPQES's IND-CPA definition uses are not covered by
Theorem 1. This is the same open, low-severity gap already tracked as
CAV-003, now explicitly cross-referenced from the theorem's proof.

**Requested action:** please confirm CVF9 can be marked **Fixed** as a
proof-level, definitional correction, with the pre-existing CAV-003
length-bucket gap remaining open and tracked separately.

---

## CVF13 — INTCTXT and INDCPA reductions cannot simulate the encryption oracle without the prime vector k

| Field | Value |
|---|---|
| **ID** | CVF13 |
| **Category** | Architecture |
| **Severity** | Theorem 1 (IND-CPA), Theorem 2 (INT-CTXT), and Theorem 3 (IND-CCA)'s reductions are not established for the real scheme as written — a simulation gap, not a false bound |
| **Affects** | `docs/napseq-eprint-preprint.tex` Lemma `lem:prf-hop` (B1), Theorem 2 (`thm:int-ctxt`, B2, Case 1), Theorem 3 (`thm:ind-cca`, composed) |
| **Introduced** | Original reduction sketches ("forward all HMAC calls to their own PRF oracle") |
| **Owner** | TBD |
| **Status** | Proof-level gap documented 2026-07-07; **fully closed for v8** (2026-07-07, decoupled `sk`/`k`, `rust/src/lib.rs`) — v7's reductions retain the documented simulation gap below |
| **Risk retired** | — (new finding from external audit review) |

**Description.** `B1` and `B2` are described as simulating NAPQES
encryption for the adversary by forwarding every HMAC call to their PRF
oracle. This is incomplete: `NAPQES.Enc` also uses the prime vector `k`
directly, outside of any HMAC call — token emission computes
`c * k_j + a`, and the addend range `[1, k_j - 1]` depends on the specific
prime `k_j`. A PRF oracle never reveals its hidden key, so the reduction
cannot extract `k` from oracle access and cannot run this arithmetic as
written. Sampling an independent `k'` locally does not repair this: in
the real-world branch there is no reason the oracle's true key equals
`key_bytes(k')` for that unrelated `k'`, so the simulation would compute
arithmetic under `k'` while tags/addends come from an oracle keyed by a
different, true `k` — an inconsistent hybrid, not the real scheme.
Conversely, supplying `k'` to the PRF challenger so the two match means
the reduction already knows the tested key, trivializing (and thus
invalidating) its "distinguishing advantage." Since the IND-CCA bound
composes `B1` and `B2`'s advantages (Bellare–Namprempre), it inherits the
same gap.

**Fix (proof-level).** `docs/napseq-eprint-preprint.tex` adds a new
remark (`rem:cvf13`) spelling out the gap and both failed repairs, with
cross-reference pointers at `B1`'s construction, `B2`'s construction, and
the IND-CCA composition proof. It specifies the concrete resolution:
reusing the KDF-subkey design already recorded as a residual under CVF8
(`rem:cvf8-kdf`) — deriving an independent, uniformly-distributed HMAC
subkey `sk = HKDF(kb)` and keying every domain derivation with `sk`
instead of `kb`, while `k` is used only for the public arithmetic layer.
Once `sk` is decoupled from `k`, the reduction may legitimately sample `k`
locally (no longer correlated with the tested key) while genuinely
forwarding domain-derivation calls to an oracle keyed by the PRF
challenger's independent, hidden `sk`, closing the gap under the standard
uniform-key HMAC-PRF assumption.

**Scope of the fix:** `docs/napseq-eprint-preprint.tex` only — one new
remark, an updated cross-reference in `rem:cvf8-kdf`, and short pointer
sentences at the three affected proof steps. No change to any theorem's
stated bound or game structure. No change to `napqes.py`,
`rust/src/lib.rs`, or `C/napqes.c`: the KDF-subkey change that would fully
close this gap is a wire-format and key-schedule change, out of scope for
a proof-only correction (same boundary as the CVF8 residual).

**Not fixed for v7 (residual, shared with the CVF8 residual above).**
Without the key-schedule change, v7's Theorems 1–3 reductions still lack
a valid, fully-specified simulation, for callers who have not migrated.

**Fully closed (2026-07-07) via the v8 key schedule.** `generate_v8_key`
now samples the arithmetic-layer prime tuple `k` and the HMAC subkey `sk`
**independently** — `sk` is fresh CSPRNG output, never a function of `k` or
`key_bytes(k)`. Under this decoupling, a reduction can sample its own
`k'` locally (identically distributed to `KeyGen`'s output, and never
required to equal the real `k`, since the CVF4 hiding lemma already shows
the masked blob is independent of the token structure's content) to run
the arithmetic layer, while genuinely forwarding every domain-derivation
call to an external PRF oracle keyed by the real, hidden `sk` — the
simulation the audit finding showed was impossible under v7's single-key
schedule. See `docs/napseq-eprint-preprint.tex`, "V8 Key Schedule and
Synthetic Nonce", for the restated reductions under the v8 schedule. The
Python and C reference implementations have not yet been ported to v8;
this is tracked as a follow-up.

**Requested action:** please confirm CVF13 can be marked **Fixed** for
the v8 key schedule, with v7 retaining the previously-disclosed residual
for callers who have not migrated.

---

## CAV-001 — Streaming API releases unverified plaintext (RUP)

| Field | Value |
|---|---|
| **ID** | CAV-001 |
| **Severity** | High (API misuse could propagate attacker-controlled data before auth fails) |
| **Affects** | `decrypt_stream` (napqes.py) |
| **Introduced** | v5 streaming API |
| **Owner** | TBD |
| **Status** | **Fixed — basic streaming format deprecated and forbidden for new ciphertext (CVF7)**; use `encrypt_stream_ae` / `decrypt_stream_ae` |
| **Risk retired** | R9 |

**Description.** `decrypt_stream` yields plaintext characters to the caller
before the HMAC-SHA256 authentication tag at the end of the stream has been
verified. An active attacker who can truncate or modify the stream causes
partial plaintext to be emitted before the `ValueError` is raised.

**Interim mitigation (still in place).** `decrypt_stream` requires
`enable_unauthenticated_streaming=True` (keyword-only, default `False`).
Calling without the flag raises `ValueError` with a message directing the
caller to `decrypt_stream_strict`. `decrypt_stream_strict` buffers all
decrypted characters and only returns after successful tag verification — no
plaintext escapes on auth failure.

**Phase 3 fix (implemented).** `encrypt_stream_ae` / `decrypt_stream_ae` in
`napqes.py` implement a v6s-ae wire format with per-chunk HMAC-SHA256 tags.
Each chunk (default 1024 bytes of masked_blob) carries its own
authentication tag computed as:

```
chunk_tag = HMAC(key_bytes,
    b'\x08' || uint32_be(len(aad)) || aad || nonce || uint32_be(chunk_idx) || masked_chunk)
```

`decrypt_stream_ae` verifies the chunk tag before yielding any plaintext from
that chunk — no unverified plaintext is ever released. A final sentinel tag
(domain `0x09`) authenticates the total chunk count, preventing silent
truncation at a chunk boundary. See SPEC.md §8.1 for the full wire format.

**Recommendation.** New code MUST use `encrypt_stream_ae` /
`decrypt_stream_ae`; as of the CVF7 fix (see
`docs/napseq-eprint-preprint.tex` §sec:format-applicability and
`SPEC.md` §8), the basic streaming format is **deprecated and forbidden**
for producing new ciphertext — `encrypt_stream` / `decrypt_stream` are
retained solely to decrypt streams produced before this fix. No protocol
may be designed to accept the basic streaming format for new traffic, and
no application should implement a "try v6s-ae, then fall back to
`decrypt_stream`" negotiation: the wire layout carries no version/format
discriminator byte, so such a fallback would recreate the exact
induced-unsafe-decode hazard this fix closes. Format selection (block vs.
streaming, v6s-ae vs. the deprecated basic format) is an out-of-band API
contract agreed by both endpoints, not something inferred from ciphertext
bytes.

**Restated for the v8 streaming format (round 5, CVF-V5-2).** The v8
streaming format (`SPEC.md` §8.2) verifies each chunk tag before that
chunk is decoded, but truncation is detected only at the sentinel. How
much plaintext a decryptor releases before the sentinel verifies is
therefore an implementation property, and the three ports differ:

| Port | Behaviour | Unverified plaintext released? |
|---|---|---|
| Rust `decrypt_stream_ae_v8` | Buffers every chunk; returns only after the sentinel verifies | No |
| C `napqes_decrypt_stream_ae_v8_bytes` | Verifies the sentinel first, then every chunk; returns the whole plaintext | No |
| Python `decrypt_stream_ae_v8` (generator) | Yields chunk *i* once chunk *i + 1* (or the sentinel) has been read; the final chunk only after the sentinel | **Yes** — a truncated or spliced stream yields every chunk before the cut, then raises |

A caller of the Python generator MUST treat the yielded text as
provisional until the generator finishes without an exception (for
example, collect it with `"".join(...)` and discard it on error), exactly
as for the deprecated `decrypt_stream`.

---

## CAV-002 — 16-bit plaintext length cap (65535 codepoints)

| Field | Value |
|---|---|
| **ID** | CAV-002 |
| **Severity** | Low (hard error; no silent truncation) |
| **Affects** | `_pad_message` (napqes.py L174–195); `encrypt_bytes`, `encrypt_str` |
| **Owner** | TBD |
| **Target phase** | Deferred; requires a future wire-format bump (v8+) |
| **Risk retired** | R10 (partial) |

**Description.** The padding scheme stores the plaintext length as a
2-byte big-endian integer (`len_hi, len_lo`) at the head of the padded
block. This caps block-mode plaintext at `MAX_PLAINTEXT_CODEPOINTS = 0xFFFF`
(65535) codepoints. Exceeding the cap raises `ValueError` immediately —
there is no silent truncation. This is unrelated to and unaffected by the
v7/CVF1 token-encoding fix, which changed token serialisation width, not
the length-prefix width.

**Current mitigation.** Named constant `napqes.MAX_PLAINTEXT_CODEPOINTS`
exported at module level; error message references it and `docs/CAVEATS.md`.
Callers needing larger messages must split at the application layer.

**Future fix.** A future wire-format version could raise the length prefix
to 4 bytes (cap 2³²), shipped behind a feature flag only after ≥ 2
customers are blocked by the current cap.

---

## CAV-003 — Padding length-bucket leakage

| Field | Value |
|---|---|
| **ID** | CAV-003 |
| **Severity** | Low for v7 (deliberate design trade-off; documented in datasheets); **fixed for v8** (see V2-CVF2 below) |
| **Affects** | `_pad_message` (napqes.py L174–195); all block-mode callers |
| **Owner** | TBD |
| **Target phase** | Phase 5 step 5.4 (v7 fixed-frame option) — or never if no customer demand |
| **Risk retired** | R10 |

**Description.** `_pad_message` pads plaintext to the next power-of-two
block size (minimum 16). A passive observer seeing ciphertext length can
therefore infer which power-of-two bucket `{16, 32, 64, …, 65536}` the
plaintext length falls into. That is **at most `log₂13 ≈ 3.70` bits** per
message — the set has 13 members — and at most `m · 3.70` bits over `m`
messages, with no independence assumption (Corollary `cor:length-leak`,
`docs/napseq-eprint-v4.tex`). An earlier revision of this entry quantified
the leak as `⌈log₂(n)⌉` bits; that was backwards — it is the *bucket index*
that leaks, not the length, and the bound is independent of `n`. This is a
distinct, deliberate leak from **CVF1** (fixed): CVF1 was about ciphertext
length leaking codepoint *values* even *within* the same bucket; CAV-003 is
about the bucket boundary itself, which is an accepted design trade-off.

**v8 escalation, since fixed (V2-CVF2, second-round audit, 2026-07-19).**
Under v8, the synthetic nonce is derived from the message itself
(`N = HMAC(sk, 0x0A‖be4(|A|)‖A‖M)`), so the noise-token count — and hence
ciphertext length — used to vary with message content, not just the
padding bucket, letting an observer who obtains several ciphertexts of one
fixed target message under varying associated data average out the noise
and recover the padding bucket *reliably* instead of merely
probabilistically. This is now fixed by padding the v8 token count up to a
fixed per-bucket ceiling (see "V2-CVF2" below).

**Current mitigation.** Leakage is disclosed in BRD.md §6 item 5,
module docstring (napqes.py L11–14), and SPEC.md §6. It is also *bounded*:
the scheme meets LH-IND-CPA-det (Theorem `thm:lh-ind-cpa`), so nothing
beyond the bucket leaks. Callers requiring **exactly zero** length leakage
no longer need an external fixed-frame transport: they pass
`pad_profile=("frame", F)` to `encrypt_bytes_v8` / `encrypt_str_v8`, which
reduces the reachable set to one size and therefore `I(n;|C|)` to 0. The
profile is a sender-side parameter only — it changes no wire format and
decryption needs no matching argument. (This residual applied equally to v7
and the now-fixed v8: both disclose the padding bucket itself, exactly as
documented here — only the *additional* v8 oracle amplification is what
V2-CVF2 closes. `frame` is available on the v8 API only.)

**Important — the bound is average-case.** A small `I(n;|C|)` does not mean
a *specific* distinguisher fails. Under the default `bucket` profile, an
adversary separating short commands (12–20 codepoints) from long ones
(300–500) succeeds with probability **1.0**, because those classes land in
different buckets. See `traffic_analysis_bench.py` and V3-CVF2 below.

**Future option.** `frame(F)` is available in all three implementations
(`napqes.py`, `rust/src/lib.rs`, `C/napqes.c`); see V3-CVF2 below.

---

## V2-CVF2 — v8's message-derived nonce turns the padding-bucket leak into a reliable oracle under varied AAD

| Field | Value |
|---|---|
| **ID** | V2-CVF2 (second-round ABDK Consulting audit, 2026-07-19, "NAPQES v2 — AEAD Scheme Audit"; internal doc label `rem:v8-length-oracle`, `docs/napseq-eprint-v2.tex`) |
| **Category** | Flaw |
| **Severity** | Major |
| **Affects** | v8 synthetic nonce (`Definition~\ref{def:synthnonce}`); `Theorem~\ref{thm:ind-cpa-v8}`'s proof; CAV-003; v8 token-emission loop in `napqes.py`, `rust/src/lib.rs`, `C/napqes.c` |
| **Owner** | TBD |
| **Status** | **Fixed** (2026-07-21, code fix shipped in all three reference implementations) |
| **Risk retired** | — (new finding) |

**Description.** The v8 IND-CPA proof asserted that the traffic-analysis
lemma ("ciphertext length is decorrelated from plaintext content",
`Lemma~\ref{lem:tar}`) "applies verbatim ... only on it being fresh" once
`kb` is replaced by `sk`. This is incorrect: `Lemma~\ref{lem:tar}` requires
both compared plaintexts to be encrypted under *the same nonce* `N`, which
holds for v7 (the challenger samples `N*` independently of which message is
encrypted) but can never hold for two distinct messages under v8, since
`N = HMAC(sk, 0x0A‖be4(|A|)‖A‖M)` is itself a function of `M`. Because the
noise-token count is pseudorandom in the nonce, and the nonce differs per
message under v8, v8 ciphertext length depends on plaintext content beyond
the padding bucket. Concretely, an observer who can obtain several
ciphertexts of one fixed target message `M` under varying associated data
`A` (mild, since AAD is ordinarily unauthenticated routing metadata) gets
independent noise-count samples that all share the same real-token count;
averaging them recovers `M`'s padding bucket with confidence approaching
certainty, turning the single-shot CAV-003 leak into a reliable oracle for
an otherwise-passive observer. It does not recover the exact codepoint
count, only the power-of-two bucket.

**Fix (proof + code, 2026-07-21).** `docs/napseq-eprint-v2.tex`: the false
citation of `Lemma~\ref{lem:tar}` has been removed from
`Theorem~\ref{thm:ind-cpa-v8}`'s proof, which now states only that the
hiding argument (`Lemma~\ref{lem:hiding}`) carries over to v8 (it depends
only on the nonce being fresh, not on how it is generated). A new scope
remark (`rem:cvf2-v2-tar-scope`) explains why `Lemma~\ref{lem:tar}`'s
"same nonce" hypothesis fails for v8, and a new remark
(`rem:v8-length-oracle`) formalises the averaging attack described above
and documents the code fix below. The "Scope and residual" remark for the
v8 construction now records that CVF2 required a dedicated fix to the
token-emission schedule, distinct from CVF3/CVF8/CVF13's synthetic-nonce
fix.

**Code fix shipped, all three languages (2026-07-21).** The v8
token-emission loop now pads the emitted token count up to a fixed,
bucket-only ceiling of `real_token_count * (MAX_NOISE_RUN + 1)` tokens
(`MAX_NOISE_RUN = 19`, the same constant already used to bound worst-case
expansion), using additional filler tokens structurally identical to
genuine noise tokens:

- `napqes.py`: `_encrypt_v8_core` pads to the ceiling; `_decrypt_v8_core`
  now recovers the real-token count directly from the total token count
  (`n_tokens // (MAX_NOISE_RUN + 1)`) instead of consuming until the blob
  is exhausted, and stops once that many real tokens are extracted.
- `rust/src/lib.rs`: `encrypt_bytes_v8` gained the same
  `MAX_NOISE_RUN`-capped loop plus ceiling padding (Rust's v8 previously
  had no noise-run cap at all); a new `decrypt_core_v8` (separate from the
  shared, v7-only `decrypt_core`) mirrors the Python decoder logic.
- `C/napqes.c`: `encrypt_core_det_v8` and `decrypt_core_v8` updated
  identically (encode-side ceiling loop; decode-side upfront `real_count`
  derivation). Not compile-verified in this environment (no C toolchain
  available), mirrored carefully against the Python/Rust logic.

Because the ceiling depends only on the real-token count (hence only on
the padding bucket), every v8 ciphertext of a given bucket now has
*exactly* the same length regardless of key, AAD, or message content
within that bucket — verified by `tmp/test_v8_smoke.py` (200 trials, one
fixed message, distinct keys/AAD, single resulting length) and a new Rust
unit test (`v8_ciphertext_length_is_deterministic_across_varied_aad`, 50
trials). All existing tests continue to pass (245 Python `pytest` tests,
84 Rust `cargo test` tests).

**Trade-off.** v8 now always pays the worst-case `MAX_NOISE_RUN + 1 = 20x`
ciphertext expansion (previously the average case was `~13.4x`); v7 is
unaffected and keeps its original, uncapped-ceiling behaviour.

**Requested action:** confirm V2-CVF2 can be marked **Fixed**.

---

## CAV-004 — Ciphertext expansion bound

| Field | Value |
|---|---|
| **ID** | CAV-004 |
| **Severity** | Informational (no security impact; relevant to bandwidth-constrained deployments) |
| **Affects** | `encrypt_bytes`, `encrypt_str`; token-layer expansion |
| **Owner** | TBD |
| **Target phase** | Documented in SPEC.md; no fix planned |
| **Risk retired** | None |

**Description.** Each plaintext codepoint is encrypted as one integer token
encoded as a base-128 varint. Token values are of order `char × key_element`
where `key_element ∈ [1 000 000, 9 999 999]` by default, producing values in
roughly `[32 × 10⁶, 127 × 10⁷]` — typically 3–4 varint bytes per token.
Noise tokens (HMAC-derived probability ∈ [0.75, 0.99]) inflate ciphertext
further. Plus 16-byte nonce + 32-byte tag overhead.

Compared to AES-GCM the expansion is substantial (typically 8–20× for v7;
a flat 160 bytes per codepoint for v8's fixed-width encoding). Per-message
content confidentiality (IND-CPA) rests entirely on the domain-`0x07`
keystream and the domain-`0x03` HMAC tag.

**Attribution correction (V3-CVF2, third-round audit, 2026-08-08).** This
entry previously credited the noise/prime-token layer with ciphertext
length-decorrelation, i.e. with a traffic-analysis benefit. That is wrong,
and it is the same error the third-round audit found in the paper. Ciphertext
length is a deterministic function of the **padding bucket alone**
(`lem:length-det`) — not of the noise-position oracle, not of the noise
probability, not of `k`, not of `K`. What the noise layer actually
contributes is length-*neutrality*: the `MAX_NOISE_RUN` cap and the
per-bucket ceiling remove a leak the layer would otherwise create. All
length confidentiality that exists comes from the coarseness of the padding
map, which survives deletion of the arithmetic layer intact
(Proposition `prop:expansion-neutral`). The expansion buys no theorem. See
V3-CVF2 below and `docs/audit_mitigation_responses.md` (V3-CVF2).
The v6 binary format is ~53% smaller than the legacy v3 hex encoding.

**No fix planned.** Expansion is a core property of the design. Document
the expansion bound explicitly in all datasheets.

---

## CAV-005 — v8 streaming AE is not misuse-resistant (accepted design residual)

| Field | Value |
|---|---|
| **ID** | CAV-005 |
| **Category** | Algorithm |
| **Severity** | High if misused; accepted trade-off if respected |
| **Affects** | `encrypt_stream_ae_v8` / `decrypt_stream_ae_v8` in Python (`napqes.py`), Rust (`rust/src/lib.rs`, feature `experimental-stream`) and C (`C/napqes.c`) — including `StreamV8Encryptor` (Rust; there is no Rust incremental decryptor, see CVF-V5-10) and `napqes_encrypt_stream_ae_v8_bytes` (C) |
| **Owner** | TBD |
| **Status** | Documented (by-design residual) |
| **Risk retired** | N/A |

**Description.** Unlike v8 block mode (which uses a synthetic IV derived
under domain `0x0A` from `(sk_fmt, aad, message)`), the v8 streaming
construction draws the 16-byte per-stream nonce from a CSPRNG. SIV
requires hashing the *entire* message to compute the nonce, which is
incompatible with streaming — the message is not available up front.
Consequently, nonce reuse across two streams under the same `sk` is a
CVF3-class hazard: for any two known-plaintext codepoint pairs aligned at
the same chunk index and the same intra-chunk position, an attacker can
recover the prime tuple via `k = (t1 - t2) / (c1 - c2)`.

**Mitigations shipped.**
1. The public entry points (`encrypt_stream_ae_v8` in every port; the
   Rust `StreamV8Encryptor::new`; `napqes_encrypt_stream_ae_v8_bytes` in
   C) draw the nonce internally via a 16-byte CSPRNG. There is no
   external-nonce parameter on any production API.
2. The Rust port runs its CRNG conditional self-test
   (`generate_nonce_with_crng_check`) on every stream, matching the
   FIPS 140-3 SP 800-140B §4.9.2 continuous-RNG test. Two consecutive
   identical nonces are refused with a DRBG-failure error.
3. The nonce-injecting helpers (`_encrypt_stream_ae_v8_with_nonce` in
   Python, `pub(crate) fn encrypt_stream_ae_v8_with_nonce` in Rust,
   `napqes_encrypt_stream_ae_v8_bytes_with_nonce` under
   `NAPQES_ENABLE_TEST_NONCE_API` in C) exist for KAT reproducibility
   only and are unreachable from production builds.
4. The v8 block API (`encrypt_bytes_v8`) remains the recommended default
   for messages that fit in memory; it preserves the full SIV/MRAE
   guarantee.

**Deployment guidance.** Draw a fresh CSPRNG nonce for every stream. The
data limit counts **chunks**, not streams (corrected in round 5,
CVF-V5-2): every chunk is keyed by a 128-bit truncated sub-nonce
`HMAC(sk_fmt, 0x0E || nonce || be4(i))[:16]`, so the relevant birthday
quantity is the total number of chunks `q` encrypted under one `sk`
across all streams. Keep `q <= 2^48` per key (collision probability at
most `q^2 / 2^129 = 2^-33`); with the default `F = 128` that is about
`2^55` codepoints. Do NOT persist a "session key + stream counter" pattern
with a deterministic nonce derivation — a snapshot-and-restore of the
counter state reproduces a nonce and triggers the CVF3 hazard.

**Status of the format (CVF-V5-2).** The v8 streaming format has no
security definition or proof in the paper; it is compiled into the Rust
crate only with the `experimental-stream` feature and is outside the
audited claims. Its byte-level specification is `SPEC.md` §8.2. The
release-of-unverified-plaintext caveat that applies to it is restated
under CAV-001 above.

**Follow-up under V2-CVF11.** The v8 streaming format switches from
LEB128 tokens (retained by the v7 stream_ae format) to fixed-width 8-byte
tokens plus a per-chunk padding ceiling of `F * (MAX_NOISE_RUN + 1)`
tokens. Per-chunk ciphertext length is therefore a pure function of `F`,
which is public — the LEB128 length leak documented in V2-CVF11 for v7
streaming is closed for v8 streaming.

**No fix planned.** Streaming requires either SIV (incompatible with
unbounded messages) or fresh-nonce discipline. We ship fresh-nonce
discipline enforced at the API boundary and document the caveat here.

---

## V2-CVF4 — Ciphertext-expansion range 4–20x was inconsistent with the 0.99 noise-probability ceiling

| Field | Value |
|---|---|
| **ID** | V2-CVF4 (second-round ABDK Consulting audit, 2026-07-19, "NAPQES v2 — AEAD Scheme Audit"; internal doc label `rem:v2cvf4`, `docs/napseq-eprint-v2.tex`) |
| **Category** | Algorithm |
| **Severity** | Moderate |
| **Affects** | `Table tab:comparison`'s ciphertext-expansion row; the "primary trade-off" paragraph; `CAV-004` above; v8 token-emission loop (already capped) |
| **Owner** | TBD |
| **Status** | **Fixed for v8** (2026-07-21, documentation only — the code fix already shipped as part of V2-CVF2); **open residual for legacy v7** (by design) |
| **Risk retired** | — (documentation correction; v8's underlying risk was already retired by the pre-existing `MAX_NOISE_RUN` cap) |

**Description.** An uncapped geometric noise run has expected length
`1/(1-p)`: `4×` at `p=0.75`, but `100×` — not `20×` — at the paper's own
stated ceiling `p=0.99`, with no upper bound on any single run. The
paper's "primary trade-off" paragraph claimed the `4–20×` range was
"mitigated ... by the noise-probability ceiling of 0.99," which has the
argument backwards: `p=0.99` is the worst case, not a mitigant.

**Resolution.** The v8 token-emission loop (`napqes.py`
`_encrypt_v8_core`; `rust/src/lib.rs` `encrypt_bytes_v8`; `C/napqes.c`
`encrypt_core_det_v8`) already caps consecutive noise tokens at
`MAX_NOISE_RUN=19` — the same cap shipped for `V2-CVF2` above — which
turns the probabilistic ceiling into a hard, deterministic worst case of
exactly `MAX_NOISE_RUN+1 = 20×` per real codepoint, regardless of `p`.
This makes v8's documented `4–20×` figure accurate. What was missing was
the write-up: the paper's prose, the `CAV-004` entry, and this file did
not previously explain the cap or correct the backwards "mitigated by
0.99" framing. `docs/napseq-eprint-v2.tex` has been updated (new
`rem:v2cvf4` remark, rewritten trade-off paragraph, corrected `CAV-004`
item) to state this accurately.

**Residual (legacy v7, not fixed, by design).** `MAX_NOISE_RUN` is
deliberately **not** applied to the legacy v7 construction, so that
previously-issued v7 ciphertexts remain decodable exactly as originally
produced. v7's ciphertext expansion therefore remains bounded only in
expectation (`≈13.4×` mean at typical `p`), with an uncapped tail as
`p→0.99`. This is an accepted trade-off since v7 is retained for backward
compatibility only and is no longer the recommended construction.

**Requested action:** confirm V2-CVF4 can be marked **Fixed for v8, v7
residual accepted**.

---

## V2-CVF11 — Streaming format retains the codepoint-length leak (CAV-003/first-round CVF1), undocumented

| Field | Value |
|---|---|
| **ID** | V2-CVF11 (second-round ABDK Consulting audit, 2026-07-19, "NAPQES v2 — AEAD Scheme Audit"; internal doc label `rem:v2cvf11`, `docs/napseq-eprint-v2.tex`) |
| **Category** | Documentation |
| **Severity** | Minor |
| **Affects** | Online-AE streaming format (`Section~\ref{sec:streaming-ae}`, `encrypt_stream_ae`/`decrypt_stream_ae`); basic streaming format |
| **Owner** | TBD |
| **Status** | **Fixed (documentation)**; **residual retained by design** |
| **Risk retired** | — (clarifies an existing, accepted trade-off; no new exposure) |

**Description.** Both streaming formats mask a `varint(·)` (LEB128) blob,
not the fixed-width `be8` encoding that the first-round `CVF1` fix
introduced for block mode (`Section~\ref{sec:wire-format-v7}`).
Consequently a token's serialised byte-length in streaming mode still
grows with the plaintext codepoint value — precisely the channel `CVF1`
closed for block mode. This was never a newly introduced defect: a
streaming ciphertext already discloses the exact plaintext length by
construction (each chunk's `be4(ℓ_i)` length prefix is sent in the
clear), so the additional, finer-grained per-token length variation adds
no confidentiality cost beyond what streaming mode already concedes. The
paper simply never stated this scoping explicitly, risking a reader
wrongly assuming the block-mode `CVF1` fix applies universally across
every wire format.

**Fix (documentation only, 2026-07-21).** `docs/napseq-eprint-v2.tex`,
Section~\ref{sec:streaming-ae}: added `Remark~\ref{rem:v2cvf11}` stating
explicitly that the streaming format deliberately retains the codepoint
length leak and why that is acceptable.

**Residual (accepted, by design).** Streaming-mode ciphertexts leak
codepoint-level length information beyond the chunk-length prefix already
disclosed in the clear. This is a deliberate trade-off tied to streaming
mode's threat model (which already concedes exact plaintext length via
`be4(ℓ_i)`), not a defect, and is the same class of residual as
`CAV-003` above, scoped specifically to streaming ciphertexts (block-mode
v7 ciphertexts do not have this residual, per the `CVF1` fix).

**Requested action:** confirm V2-CVF11 can be marked **Fixed
(documentation), with the by-design residual accepted**.

**Update (v8 streaming, 2026-09-18).** The v8 streaming format
(`FORMAT_STREAM_AE_V8`, SPEC.md §8.2) uses fixed-width 8-byte tokens
identical to v8 block mode and pads each chunk to a fixed ceiling of
`F * (MAX_NOISE_RUN + 1)` tokens, where `F` is the sender-chosen frame
parameter carried in the clear in the header. Per-chunk masked_blob
length is therefore a pure function of `F` — the per-token
codepoint-magnitude leak documented here is **closed for v8 streaming**.
The residual described above applies only to the legacy v7 streaming
formats (`encrypt_stream_ae`, `encrypt_stream`), which remain LEB128-encoded
for byte compatibility.

---

## V2-CVF12 / V2-CVF13 — Legacy v7 retained with conditional security proofs; decision recorded against removing it

| Field | Value |
|---|---|
| **ID** | V2-CVF12 and V2-CVF13 (second-round ABDK Consulting audit, 2026-07-19, "NAPQES v2 — AEAD Scheme Audit"; internal doc label `rem:v2cvf12-13`, `docs/napseq-eprint-v2.tex`) |
| **Category** | Procedural (CVF12) / Architecture (CVF13) |
| **Severity** | Minor |
| **Affects** | `Theorem~\ref{thm:ind-cpa}`, `Theorem~\ref{thm:int-ctxt}`, `Theorem~\ref{thm:ind-cca}` (legacy v7); `Section~\ref{sec:algorithm-triple}` |
| **Owner** | TBD |
| **Status** | **Fixed (CVF12, hardened wording)**; **Acknowledged, v7 retained by decision (CVF13)** |
| **Risk retired** | — (same underlying residual as the first-round `CVF8`/`CVF13` entries below; this documents its second-round reaffirmation) |

**Description.** CVF12: the legacy v7 theorems were stated as ordinary,
unconditional theorems even though this paper's own remarks concede two
open v7-specific gaps — the simulation-gap caveat (first-round `CVF13`:
the reduction cannot simulate `NAPQES.Enc` from oracle access alone, since
the arithmetic layer uses `k` directly, outside any HMAC call) and the
non-standard key-distribution caveat (first-round `CVF8`: the PRF
advantage invoked is against a non-uniform, low-min-entropy prime-tuple
distribution, not the standard uniform-key assumption). Only
`Theorem~\ref{thm:ind-cpa}` previously surfaced this inline. CVF13: given
v7 is superseded by v8 as the recommended default, the audit recommends
removing the legacy v7 construction and its proofs from the paper
entirely, rather than carrying two parallel, non-interoperable schemes
with different (v7: conditional, v8: unconditional) guarantees side by
side.

**Fix (CVF12, documentation, 2026-07-21).** `docs/napseq-eprint-v2.tex`:
added `Remark~\ref{rem:v2cvf12-13}` (immediately before the "IND-CPA
Security" subsection) stating plainly that every v7 theorem in
`Section~\ref{sec:security}` is conditional on the two gaps above, and
that only v8 (`Theorem~\ref{thm:ind-cpa-v8}`, `Corollary~\ref{cor:v8-security}`)
carries unconditional guarantees; `Theorem~\ref{thm:int-ctxt}` and
`Theorem~\ref{thm:ind-cca}`'s own preambles now state the same
conditional caveat directly, matching `Theorem~\ref{thm:ind-cpa}`.

**Decision (CVF13, acknowledged, not actioned).** We considered removing
the legacy v7 construction entirely and decided to retain it, unmodified,
for backward compatibility with existing v7 ciphertexts and deployments.
v7 is already explicitly retitled as legacy-only and no longer the
recommended default (`Section~\ref{sec:algorithm-triple}`); removing a
wire format that deployed systems may depend on is a breaking change out
of proportion to a documentation/architecture finding. CVF12's hardened
conditional-theorem wording is the mitigation shipped in response to this
finding, in place of removal.

**Residual (accepted, by decision).** The legacy v7 construction, and its
conditional security proofs (tracked since the first-round audit as
`CVF8` and `CVF13` below), remain part of the normative document. Closing
the underlying gaps for real would require the KDF-subkey wire-format
change already noted as a residual against those first-round entries —
still deferred, not part of this fix.

**Requested action:** confirm V2-CVF12 can be marked **Fixed**, and
V2-CVF13 can be marked **Acknowledged, with the decision to retain v7
recorded**.

## V3-CVF1 — v8 AAD length prefix widened to 8 bytes; v7/streaming remain at 4

**Status:** fixed in the v8 block-mode construction; residuals below are
accepted and documented.

The third-round audit (`docs/audit_mitigation_responses.md`, V3-CVF1) found
that `docs/napseq-eprint-v4.tex` tagged over `be8(|A|)` on encryption but
`be4(|A|)` on decryption. The document has been corrected to `be8`
everywhere (the tag input is now stated once, as `TagIn(A, B~)`), and the
v8 block-mode code in `napqes.py`, `rust/src/lib.rs` and `C/napqes.c` has
been widened to match, in both domain `0x03` (auth tag) and domain `0x0A`
(synthetic nonce). No shipped implementation was ever vulnerable to the
forgery the finding describes: all three used 4 bytes on *both* sides.

**Residual 1 — dual width across formats.** Only v8 block mode uses the
8-byte prefix. Legacy v7 block mode and the streaming-AE domains
`0x08`/`0x09` still use a 4-byte prefix, deliberately, so that existing v7
and streaming ciphertexts stay verifiable. There is no in-band indicator of
which width a given ciphertext used; per the CVF7 format-selection
philosophy, callers must agree out-of-band on the format, exactly as they
already must for the key schedule. A caller who supplies AAD longer than
`2^32 - 1` bytes to the v7 or streaming APIs would silently truncate the
length field; the v8 APIs are unaffected up to the declared `|A| < 2^64`.

**Residual 2 — v8 ciphertexts are not backward compatible.** Both the tag
and the synthetic nonce change, so every byte of a v8 ciphertext changes.
v8 ciphertexts produced before this fix will fail authentication under the
current code, and there is no version discriminator inside a v8 ciphertext
to distinguish "old format" from "tampered".

**Residual 3 — RESOLVED (2026-08-14). The C implementation is now
compile-verified.** MSVC 14.44 (Visual Studio 2022) was located in the
maintainer environment, and `C/napqes.c` compiles clean at `/W3 /O2` and at
`/W4 /Od /RTC1`. Its output was compared byte-for-byte against the Python
reference: v7 vector V002 (via `napqes_encrypt_bytes_with_nonce`) and v8
vectors W001/W003/W012 from `tests/kat/v8_vectors.json` all match exactly,
and all four round-trip. See the follow-up note on `C/test_kats.c` below.

**Residual 4 — RESOLVED (2026-08-14). Rust v8 is now byte-compatible with
Python/C v8.** See "V3-CVF1 follow-up" immediately below.

## V3-CVF1 follow-up — Rust/C v8 brought to byte parity with the Python reference

Two v8 divergences were found while verifying the V3-CVF1 fix. Neither was
caused by that fix; both predate it, and both were invisible to the test
suite because the KAT corpus (`tests/kat/v6_vectors.json`) covered only v7
and streaming-AE. Both are now fixed, and the gap that hid them is closed.

**Divergence 1 — Rust never derived the domain-`0x0B` format subkey.**
`rust/src/lib.rs` keyed every v8 derivation (synthetic nonce, noise
probability, padding, noise positions, noise characters, both addend
domains, the `0x07` keystream and the `0x03` tag) with `sk` directly, while
`napqes.py` and `C/napqes.c` first derive
`sk_fmt = HMAC(sk, 0x0B ‖ FORMAT_BLOCK_V8)` and key everything with that.
Rust v8 ciphertexts were therefore the correct *length* but the wrong
*bytes*, and could not be decrypted by any other implementation. Fixed by
adding `derive_format_subkey` plus the `FORMAT_BLOCK_V8` /
`FORMAT_STREAM_AE_V8` identifiers, and threading `sk_fmt` through
`encrypt_bytes_v8` and `decrypt_bytes_v8`.

Security note: the missing subkey did not weaken v8 in isolation — `sk` is
itself a uniformly random 256-bit HMAC key — but it removed the
cross-format binding that domain `0x0B` exists to provide, so a v8
block-mode tag and a streaming-AE tag computed under the same `(primes,
sk)` shared one effective key.

**Divergence 2 — Rust and C short-circuited the empty message.**
`encrypt_bytes_v8("")` returned empty bytes in Rust, and
`napqes_encrypt_bytes_v8`/`napqes_encrypt_str_v8` returned an empty buffer
in C, while `napqes.py` pads the empty string through the normal path and
emits a full 2928-byte authenticated ciphertext (the documented v8
minimum). The short-circuit produced an unauthenticated, trivially forgeable
"ciphertext" for the empty plaintext and made the empty message the one
input whose length leaked exactly. The matching `decrypt` shortcuts
(`ciphertext.is_empty() -> Ok("")`, `ct_len == 0 -> ""`) accepted a
zero-byte ciphertext as a valid encryption of the empty string — a trivial
forgery. All four shortcuts were removed; a zero-length or undersized
ciphertext is now a parse error in every implementation.

**Coverage added.** `tests/gen_kats_v8.py` generates
`tests/kat/v8_vectors.json` (12 positive + 5 negative vectors) directly
from the public `encrypt_bytes_v8` API — v8 is deterministic in
`(primes, sk, aad, message)`, so no KAT-only nonce-injection entry point is
needed. `W001` pins the padded empty-message behaviour and `W011` pins the
8-byte AAD length prefix. The corpus is checked by
`tests/test_kats.py` (Python) and `rust/src/kat_cross_check.rs` (Rust,
byte-exact encrypt + decrypt + negative), and regenerated under
`--check` in CI.

**Residual — `C/test_kats.c` does not run correctly on Windows/MSVC.** The
C *library* is byte-exact (verified directly, see Residual 3 above), but
the C KAT *harness* reports 41 spurious failures when built with MSVC: the
`ciphertext_hex` / `nonce_hex` values it recovers from the JSON belong to
the previous vector and are truncated, so every positive vector fails on
both the decrypt and re-encrypt checks while all eight negative vectors
pass. The harness's hand-rolled JSON reader is the suspect; the defect is
not in `C/napqes.c`, is not triggered by the `/RTC1` runtime checks, and
predates this work (a build from the pre-fix `HEAD` fails identically).
`tests/test_cross_lang.py::test_c_kat_harness_passes` skips when no
compiler is on `PATH`, which is why this was never observed. The harness
should be replaced with a real JSON parser, or the C corpus checked the way
`tests/kat/v8_vectors.json` is checked, before any Windows-hosted audit
relies on it.

---

## V3-CVF2 — The 160x expansion buys no theorem; length hiding comes from the padding bucket alone

| Field | Value |
|---|---|
| **ID** | V3-CVF2 (third-round ABDK Consulting audit, 2026-08-08, "NAPQES v3 — AEAD Scheme Audit," Report 0.2) |
| **Category** | Documentation / Algorithm |
| **Severity** | Medium |
| **Affects** | `rem:key-roles`, `tab:comparison` and the caveats section of `docs/napseq-eprint-v4.tex`; `CAV-003` and `CAV-004` above; `docs/SECURITY_TARGET.md` 2.2; `comparator.py`; all commercial collateral asserting traffic-analysis resistance |
| **Owner** | TBD |
| **Status** | **Fixed** (2026-08-13) — property restated and proved; residual disclosed below |
| **Risk retired** | Partially — the *claim* is now correct; the *cost* remains |

**Description.** The paper justified `K = 10` on traffic-analysis grounds
while citing a lemma (`lem:length-det`) that proves ciphertext length depends
on the message *only* through the padding bucket — i.e. the citation pointed
at evidence against the claim. The auditor asked us either to delete the
justification or to state and prove whatever property the multi-prime layer
actually provides, against a defined adversary, and to compare the
construction with the same construction minus the arithmetic layer.

**Resolution.** We did both. `Theorem "LH-IND-CPA-det"` now states and proves
a real length-hiding property (challenge plaintexts need only share a bucket,
not a length) at the same bound as IND-CPA-det, and
`Corollary "Quantified length leakage"` bounds the leak at `log2(13) ~= 3.70`
bits per message. But the property belongs to the **padding map**, not to the
arithmetic layer: `|C| = 48 + 160(B+2)` is a *public injective* function of
the bucket, so multiplying by 160 leaks exactly as much as multiplying by 1
(`Proposition "Expansion is length-neutral"`). `Section "The Construction
Without the Arithmetic Layer"` specifies NAPQES-L and proves all four
theorems hold verbatim with the layer deleted, at `48 + 3(B+2)` bytes —
102 bytes minimum against 2,928.

**Residual (accepted, not fixed).** The 160x expansion is retained for
patent- and interoperability reasons and is **not justified by any theorem**.
Deployments choosing NAPQES over AES-GCM on traffic-analysis grounds should
understand that the relevant knob is the padding profile, not the expansion:
`pad_profile=("frame", F)` takes the leak to exactly zero at no wire-format
cost, while the default `bucket` profile leaves a specific short-vs-long
distinguisher succeeding with probability 1.0 (measured;
`traffic_analysis_bench.py`).

**Implementation status.** All three profiles are implemented in all three
languages: Python (`pad_profile=` on `encrypt_bytes_v8`/`encrypt_str_v8`),
Rust (`encrypt_bytes_v8_with_profile`, `PadProfile`), and C
(`napqes_encrypt_bytes_v8_profiled` / `napqes_encrypt_str_v8_profiled`,
`napqes_pad_profile_t`; a NULL profile selects `bucket`). The profile is a
sender-side parameter, is never transmitted, and the decoder is
profile-agnostic — every profile draws B from the same 13-element set
`{2^4, ..., 2^16}`. No KAT or cross-language parity test is affected, since
`bucket` is byte-identical to the previous behaviour in all three
(verified: 276 Python tests, 93 Rust tests, 33 C KATs).

**Residual (beyond-model).** The nonce-collision degradation argument in
`Section "What the Arithmetic Layer Does and Does Not Buy"` is explicitly
labelled as *not* a security property. It admits no bound we can state and
must not be relied on.

## V3-CVF6 — The C port is byte-oriented; Python and Rust are codepoint-oriented

| Field | Value |
|---|---|
| **ID** | V3-CVF6 (third-round ABDK Consulting audit, 2026-08-08, Report 0.2) |
| **Category** | Cross-implementation divergence |
| **Severity** | Medium |
| **Affects** | `C/napqes.c` v8 encode path vs `napqes.py` and `rust/src/lib.rs`; any deployment mixing the C port with the Python or Rust implementations on non-ASCII plaintext |
| **Owner** | TBD |
| **Status** | **Documented, not fixed** (2026-08-15) — deliberate |
| **Risk retired** | No |

**Description.** The message space is now normatively defined as Unicode
**scalar values** — codepoints excluding the surrogate range U+D800-U+DFFF,
which is excluded because a surrogate has no UTF-8 encoding and the
synthetic nonce is therefore undefined on it. `napqes.py` iterates `ord(c)`
and `rust/src/lib.rs` iterates `chars()`, so both implement that domain.
`C/napqes.c` does `cp[i] = (uint8_t)message[i]`, i.e. it maps each **byte**
of the input to a token.

The three implementations therefore produce byte-identical ciphertext only
for **ASCII** plaintext. On any input containing a codepoint above U+007F,
the C port emits a different token sequence (one token per UTF-8 byte
rather than one per codepoint), a different ciphertext length, and a
different tag. A C-encrypted non-ASCII message will not decrypt under the
Python or Rust implementations, and vice versa.

**Why it is not fixed.** Aligning the C port would change the wire format
for all non-ASCII plaintext and invalidate every deployed ciphertext
produced by it. That is a breaking change and must be scheduled
deliberately, not folded into an audit-remediation pass.

**Mitigation.** Deployments that mix the C port with the Python or Rust
implementations must restrict plaintext to ASCII, or must use a single
implementation on both ends. The divergence is recorded in the paper as
`Remark "Implementation domains"` (`rem:impl-domain`) and in the
`Known Caveats` section as `Message domain and the C port`.

**Also shipped under this finding.** `napqes.py` now rejects surrogate
codepoints explicitly (`_validate_message_domain`, called from
`encrypt_bytes_v8`) rather than failing later with an opaque UTF-8 encoding
error. The token-fit obligation is discharged in the paper
(`rem:token-fit`): the largest possible token is `11,029,707,685,887`
(about `2^43.33`), leaving over `1.6 x 10^6` of headroom in the 64-bit
field.

## V3-CVF12 — Keys generated before 2026-08-15 may hold primes outside the normative interval

| Field | Value |
|---|---|
| **ID** | V3-CVF12 (third-round ABDK Consulting audit, 2026-08-08, Report 0.2) |
| **Category** | Key compatibility |
| **Severity** | Low |
| **Affects** | Any `k` produced by `napqes.generate_prime_numbers` / `generate_v8_key` or their Rust and C equivalents before this change |
| **Owner** | TBD |
| **Status** | **Fixed with a compatibility guard** (2026-08-15); **superseded 2026-09-07 by the "PQ-128" profile** — see below |
| **Risk retired** | Yes (no security impact) |

> **Superseded (2026-09-07).** The normative interval and default `K` have
> since been changed to `P = [10^6, 1.5 x 10^7)` with `K = 13` (the
> "PQ-128" profile) in order to reach the 128-bit post-quantum target. The
> entry below is retained as the historical record of the 2026-08-15
> reconciliation; see the "PQ-128" entry immediately following it for the
> current normative values. Keys generated under **either** interval remain
> accepted by validation and decryption.

**Description.** The normative prime interval is `P = [10^6, 9.9 x 10^6]`,
with `|P| = 579,947` (sieve-verified; both endpoints are composite). Before
this change, `napqes.py` defaulted to `[10^6, 1.5 x 10^7]` and the Rust and
C call sites used `[10^6, 9,999,999]`. All generators are now unified at
`[1,000,000, 9,900,000]` via `MIN_KEY_PRIME` / `MAX_KEY_PRIME` (Python),
`MIN_KEY_PRIME` / `MAX_KEY_PRIME` (Rust), and `NAPQES_MIN_KEY_PRIME` /
`NAPQES_MAX_KEY_PRIME` (C).

**Compatibility guard.** Only **generation** was narrowed. `_validate_key`
and every decryption path still accept any prime `>= MIN_KEY_PRIME`, so
existing keys containing primes in `(9.9 x 10^6, 1.5 x 10^7]` continue to
work unchanged. The wire format is unaffected and no KAT vector changed.

**Residual.** Such keys are **not conformant** to the normative interval
and will not be reproduced by the current generator. There is no security
impact — their entropy is higher, not lower — but a conformance checker
will flag them. Regenerate at the next scheduled key rotation.

**Out of scope.** `napqes_kem.py` and `rust/src/kem.rs` deliberately retain
`[10^6, 1.5 x 10^7]` with `K = 13`. That is a separate v6 FrodoKEM
component, internally consistent, and not the scheme this audit round
covers. Do not "unify" it without a separate decision.

**Derived figures, recomputed.** `log_2 P(579947, 10) = 191.4555`;
post-Grover `95.7278`; key space `4.304 x 10^57`. The paper's previous
`~586,000 / 2^191.6 / 2^95.8 / 4.8 x 10^57` were the figures for an upper
bound of `10^7`, not `9.9 x 10^6`.

## PQ-128 — Prime interval and default `K` changed to reach 128-bit post-quantum security

| Field | Value |
|---|---|
| **ID** | PQ-128 (parameter change, 2026-09-07) |
| **Category** | Key parameters / post-quantum security level |
| **Severity** | Informational (strengthening) |
| **Affects** | Newly generated keys only; no wire-format or ciphertext change |
| **Owner** | TBD |
| **Status** | **Shipped** in Python, Rust and C |
| **Risk retired** | Yes |

**Description.** The normative prime interval is now
`P = [10^6, 1.5 x 10^7)` — equivalently the inclusive `[1,000,000,
14,999,999]` — with `|P| = 892,206` (sieve-verified), and the default key
element count is now `K = 13` (`DEFAULT_KEY_COUNT` in Python and Rust,
`NAPQES_DEFAULT_KEY_COUNT` in C).

**Rationale.** Using the falling-factorial min-entropy
`H_inf(k) = log2(|P|! / (|P|-K)!)`:

| Interval | \|P\| | K | `H_inf` | Post-Grover | >= 128? |
|---|---|---|---|---|---|
| `[10^6, 9.9 x 10^6]` | 579,947 | 10 | 191.4555 | 95.7278 | No |
| `[10^6, 9.9 x 10^6]` | 579,947 | 13 | 248.8921 | 124.4461 | **No** |
| `[10^6, 9.9 x 10^6]` | 579,947 | 14 | 268.04 | 134.02 | Yes |
| `[10^6, 14,257,301]` | 847,186 | 13 | 256.00 | 128.00 | Yes |
| `[10^6, 1.5 x 10^7)` | 892,206 | 13 | **256.9711** | **128.4855** | **Yes** |

Raising `K` alone over the previous interval would also have reached the
target: `K = 14` gives `H_inf = 268.04` bits (`134.02` post-Grover).
*(Corrected in round 5, CVF-V5-3: an earlier version of this entry said
raising `K` alone was not sufficient, and the paper called the new set
"the smallest parameter set in this family"; both were wrong. At `K = 13`
an inclusive upper bound of `14,257,301` already suffices.)* The upper
bound `1.5 x 10^7` was chosen to align `P` with the interval the
key-establishment component already used. On v8 no theorem depends on
`H_inf(k)` (`sk` is the only HMAC key); the post-quantum figure matters
only for legacy v7. Key space is now `~2.27 x 10^77`.

**Versioning (CVF-V5-3).** This is a normative parameter change: the paper
(revision v4.1) names it parameter set `P2`, the v8 corpus carries a
top-level `"prime_interval": [1000000, 14999999]` marker, and vectors
`W023` (`K = 13`, elements 9,900,047 / 12,000,017 / 14,999,981) and
`W-E02` (element 15,000,017, rejected) fail on any port still enforcing
the round-4 interval.

**Secondary benefit.** `P` is now identical to the interval the
key-establishment component (`napqes_kem.py`, `rust/src/kem.rs`) has always
used, and `K = 13` matches its `NAPQES_KEY_COUNT`. The AEAD/KEM parameter
divergence recorded as "out of scope" in the V3-CVF12 entry above is
therefore closed.

**Compatibility.** Only **generation** changed. Validation and decryption
still accept any prime in `[MIN_KEY_PRIME, 2^40 - 1]`, so keys provisioned
under either earlier interval remain usable without rekeying. `K` is not
transmitted and does not appear in the wire format; both parties must agree
on it out of band exactly as they agree on `k` itself. Verified: both KAT
corpora (`v6_vectors.json`, 37 vectors; `v8_vectors.json`, 20 vectors)
regenerate byte-identically, and `|C| = 48 + 160(B+2)` is unchanged since
ciphertext length depends on the padding bucket, not on `K`.

**Cost.** Stored key material grows from `5K + 32 = 82` bytes to `97` bytes.
There is no ciphertext-size, bandwidth or throughput cost.

**New upper bound on key elements.** Validation now also rejects elements
above `2^40 - 1`, the largest value representable in the 5-byte key
serialisation. Previously the Rust and C ports would silently truncate such
an element to its low 5 bytes, producing a different key than Python
(which raised); the three implementations now agree on every accepted key.

## CVF-V5-15 — A 13-prime key tuple was committed in `meta.json` (compromised)

| Field | Value |
|---|---|
| **ID** | CVF-V5-15 (audit round 5) |
| **Category** | Key management / secret hygiene |
| **Severity** | Moderate (operational) |
| **Affects** | The tuple formerly in `meta.json` at the repository root, commits `fa246a8`..`f6ced5d` |
| **Status** | **Fixed** — file purged from history, tuple declared compromised |

**Description.** Commit `fa246a8` added a demo `meta.json` that carried a
complete 13-prime key tuple. The file has been removed from every commit with
`git filter-repo --path meta.json --invert-paths`; the audited commit
`f6ced5d` is now `acbf9d0`, whose tree differs from `f6ced5d` only by the
absence of `meta.json`. The original history is archived offline and is not
published.

**Required action.** Treat the tuple as **compromised**: it must never be
provisioned, and any deployment that used it must rekey (new primes and a
new `sk`). Any clone made before the purge still contains the file and must
be re-cloned.

**Prevention.** `meta.json` and `*.key.json` are in `.gitignore`, and CI
runs gitleaks (`.gitleaks.toml`) with a NAPQES prime-tuple rule and an `sk`
hex rule on every push and pull request.

## HYBRID-KEM — Key establishment hybridised with X25519

| Field | Value |
|---|---|
| **ID** | HYBRID-KEM (2026-09-07) |
| **Category** | Key establishment |
| **Severity** | Informational (strengthening) |
| **Affects** | `napqes_kem.py`, `rust/src/kem.rs` |
| **Owner** | TBD |
| **Status** | **Shipped** (Python + Rust) |

**Description.** `keygen_hybrid` / `encapsulate_hybrid` /
`decapsulate_hybrid` combine FrodoKEM-640-SHAKE with X25519
(ephemeral-static). Both shared secrets are concatenated
(`ss_frodo || ss_x25519`, fixed order) into a single HKDF-SHA256 extract
under a dedicated salt, with the full session transcript — both public keys
and both ciphertext halves, each length-prefixed — bound in as HKDF `info`.
Because HKDF-Extract is a PRF keyed by the salt, the derived seed stays
secret as long as **either** component holds.

**Rationale.** ANSSI's post-quantum migration doctrine requires
hybridisation of a post-quantum mechanism with a well-understood classical
one until the post-quantum assumptions have matured. The previous
FrodoKEM-only exchange did not satisfy this.

**Mandatory check.** An all-zero X25519 output is rejected. RFC 7748 §6.1
leaves this optional, but omitting it here would let a peer supplying a
small-order point silently degrade the exchange to FrodoKEM-only.

**Domain separation.** The hybrid schedule uses a distinct HKDF salt from
the legacy Frodo-only one, so the same FrodoKEM shared secret can never
yield the same NAPQES key under both.

**Residuals.**

- The **C port has no KEM at all** (AEAD only) and therefore no hybrid
  exchange; C deployments must obtain keys out of band.
- The legacy Frodo-only API is retained for already-provisioned
  deployments. It is **not** hybrid and should not be used for new ones.
- There is still no FrodoKEM KAT corpus and no liboqs↔`pqcrypto-frodo`
  encapsulation parity test; cross-language agreement is pinned only at the
  derivation layer (`test_derive_hybrid_cross_language_vector`).
- The candidate reduction `digest[:8] mod 14,000,000` is not unbiased range
  sampling. The bias is bounded by `14 x 10^6 / 2^64 < 2^-40` per draw and
  is negligible, but it is not zero.

## LSK2-SUITES — LegacyShield key exchange: FrodoKEM-1344, X25519, suite identifier

| Field | Value |
|---|---|
| **ID** | LSK2-SUITES (2026-12-01) |
| **Category** | Key establishment |
| **Severity** | Informational (strengthening) |
| **Affects** | `rust/src/kem.rs` (`KemSuite`), `rust/src/kem_exchange.rs`, `rust/src/gateway.rs`, `rust/src/self_test.rs` |
| **Owner** | TBD |
| **Status** | **Shipped** (Rust gateway) |

**Description.** The LegacyShield key exchange (LSK2) now:

- defaults to **FrodoKEM-1344-SHAKE** (NIST level 5). FrodoKEM-976-SHAKE
  and FrodoKEM-640-SHAKE remain configurable (`kem_suite` on the server,
  `kem_accept_suites` on the client);
- carries a one-byte **suite identifier** in the responder's hello and binds
  it into the transcript hash, so rewriting it fails key confirmation;
- adds an **ephemeral X25519** exchange. Against a passive attacker, the
  session key stays secret while any one of FrodoKEM, X25519 or the PSK
  holds;
- has a configurable timeout (`kem_exchange_timeout_secs`, default 15 s)
  for slow links.

**Rationale.** CIRG's 30 November 2026 assessment of new lattice results
recommends the highest security level an application can support, hybrids
of different mathematical foundations, and algorithm agility. BSI
recommends FrodoKEM only at levels 3 and 5. Gateways re-key periodically, so
the cost of 1344 is small: about 31 ms of CPU and 43 KB per exchange on the
development machine (release build), against 8 ms and 19 KB for 640. See
`docs/NAPQES_STATEMENT_LATTICE_CRYPTANALYSIS_2026-12.md`.

**Evidence.** The 976 and 1344 known answers are vector 0 of the official
FrodoKEM reference KAT files (microsoft/PQCrypto-LWEKE at `d7037cc`), run in
POST KAT-8. `kem_exchange` tests cover every suite: suite refusal, unknown
identifier, size mismatch, small-order X25519 point, substituted keys,
transcript binding, timeout. The `ls_gateway` integration test
`suite_below_policy_never_opens_the_link` checks fail-closed behaviour
between two gateways.

**Residuals.**

- **FrodoKEM encoding.** `pqcrypto-frodo` 0.4 implements the NIST Round-3
  encoding. The current reference implementation (2023 revision) adds a
  salt and changes ciphertext sizes (640: 9,752 B; 976: 15,792 B; 1344:
  21,696 B). We expect the ISO/IEC 18033-2 amendment to follow the 2023
  revision; this still has to be checked against the published ISO text. Moving to it needs another
  implementation and new suite identifiers; the identifier field makes this
  possible without another format change.
- **Not interoperable** with gateways running the earlier LSK2 working-tree
  builds (no suite byte, no X25519) or the committed pre-LSK2 exchange.
  Upgrade both gateways of a pair together.
- The hybrid API (`napqes_kem.py`, `kem::*_hybrid`) still uses
  FrodoKEM-640-SHAKE and carries no suite identifier.
- No public-key (certificate) authentication; the PSK remains the only
  authenticator.

## V3-CVF14 / V3-CVF24 — Only the tag comparison is constant-time

| Field | Value |
|---|---|
| **ID** | V3-CVF14, V3-CVF24 (third-round ABDK Consulting audit, 2026-08-08, Report 0.2) |
| **Category** | Side channels |
| **Severity** | Medium |
| **Affects** | All three reference implementations; any deployment where an adversary can measure encryption or decryption time on inputs it influences |
| **Owner** | TBD |
| **Status** | **Documented, not fixed** (2026-08-15) |
| **Risk retired** | No |

**Description.** Every claim in the paper's security section is a black-box
statement. Side channels — wall-clock time, cache state, branch predictor
state, power, EM — are explicitly outside that model and no theorem says
anything about them.

**Constant-time.** Tag comparison only: `hmac.compare_digest` (Python),
`constant_time_eq` from `subtle` (Rust), and an OR-accumulator loop (C).
This is the property that matters for forgery attempts, since it prevents
byte-at-a-time tag search. The C accumulator is **not** declared
`volatile`, so nothing in the C standard prevents an aggressive compiler
from reintroducing an early exit.

**Not constant-time.**

- The token-emission and token-inversion loops iterate a noise-dependent
  number of times.
- Both directions perform integer division by a key element; division
  latency is data-dependent on many microarchitectures.
- The padding loop performs `B - n` derivations, so encryption time depends
  on the **exact** codepoint count `n`, not merely on its padding bucket
  `B`. A timing channel can therefore in principle reveal more about the
  message length than the `log_2 13 ~ 3.70` bits that ciphertext length
  leaks (see `CAV-003` / V3-CVF2).
- The Python reference implementation offers no timing guarantees of any
  kind.
- The structural checks added under V3-CVF8 reject at different points and
  in different time. They are reachable only after the tag verifies, i.e.
  only by a party already holding `sk`, so this is not an oracle for an
  outside adversary.

**What an attacker gets.** A precise timing channel against a decrypting
party may reveal something about the noise realisation, hence about
`theta(N)` and indirectly about `N`. `N` is transmitted in the clear in any
case, so this particular leak is not by itself a break — but **no bound is
offered** on what else such a channel exposes.

**Mitigation.** `docs/DUDECT_ATTESTATION.md` covers the tag comparison
only. A TVLA or dudect study of the full encode/decode path is future work.
Until then, do not deploy NAPQES where an adversary can measure
encryption or decryption timing on attacker-influenced inputs.

## V3-CVF21 — The per-key data limit is not enforced in code

| Field | Value |
|---|---|
| **ID** | V3-CVF21 (third-round ABDK Consulting audit, 2026-08-08, Report 0.2) |
| **Category** | Operational limit |
| **Severity** | Low |
| **Affects** | All three reference implementations; the wire format |
| **Owner** | TBD |
| **Status** | **Documented, not enforced** (2026-08-15) |
| **Risk retired** | No |

**Description.** The `q^2 / 2^128` term in the IND-CPA and IND-CCA theorems
is an ordinary **birthday bound** over the 128-bit synthetic nonce. NAPQES
therefore has a data-complexity limit of roughly `2^64` encryptions per
key, the same order as any 128-bit-nonce AEAD. Synthetic nonce derivation
removes the *caller-error* and *DRBG-failure* routes to nonce reuse; it
does **not** remove the birthday bound, and earlier text that described the
event as "a negligible HMAC-SHA256 collision rather than a birthday-bound
event" has been corrected.

**Recommended cap.** `q <= 2^48` encryptions per `(k, sk)` pair, at which
the term is `2^-32`, followed by rekeying.

**Residual.** Neither the reference implementations nor the wire format
count encryptions or refuse to continue past a threshold. Enforcement is a
**deployment obligation**. Key-management guidance is in
`docs/fips/KEY_MANAGEMENT.md`.

## V3-CVF9 — NAPQES is not tidy: valid ciphertexts are not unique per (A, M)

| Field | Value |
|---|---|
| **ID** | V3-CVF9 (third-round ABDK Consulting audit, 2026-08-08, Report 0.2) |
| **Category** | Protocol composition |
| **Severity** | Low |
| **Affects** | Any protocol built on NAPQES that treats ciphertext equality as a proxy for plaintext equality |
| **Owner** | TBD |
| **Status** | **Documented, deliberate** (2026-08-15) |
| **Risk retired** | No |

**Description.** `Dec` reads `N` from the ciphertext rather than
re-deriving it from `(A, M)`. A holder of `sk` can therefore pick an
arbitrary `N' != N`, rebuild the masked blob and the tag under it, and
obtain a second, equally valid ciphertext for the same plaintext. `Enc` is
a function, but `Dec` is **not injective** on valid ciphertexts, so NAPQES
is not *tidy* in the sense of Namprempre-Rogaway-Shrimpton.

**Why it is deliberate.** Adding the re-derivation check would give
ciphertext uniqueness and make the RFC 5297 analogy exact, but it would
make `Dec` depend on the plaintext it is recovering, cost an extra HMAC
over the recovered plaintext, and require a decoder change in three
languages. No theorem in the paper needs the property: INT-CTXT measures
freshness over the submitted pair `(c, A)`, not over the underlying
plaintext, so an alternative encoding of an already-queried message is a
legitimate forgery attempt and is counted as one.

**Mitigation.** Do **not** build deduplication, replay detection by
ciphertext hash, or equality-preserving storage on NAPQES ciphertexts
without an external mechanism. Documented in the paper as
`Remark "Valid ciphertexts are not unique per (A, M)"` (`rem:not-unique`).

