# Proposal and build specification: crypto-agile JavaScript portal

- **Status:** Superseded by [NAPQES_PORTAL_SHIELD_SPEC.md](NAPQES_PORTAL_SHIELD_SPEC.md) (browser drop-in with mandatory NAPQES). Kept for its server-side replay, key-lifecycle and acceptance-test material. Not an implementation or security certification
- **Date:** 2026-12-14
- **Audience:** Portal product, security architecture, engineering and operations
- **Example:** An insurer's portal for short, sensitive treaty decisions

## 1. Decision

Build a JavaScript/TypeScript portal and backend-for-frontend (BFF) with
standard web security controls and a server-side, policy-controlled crypto
service. Use a standard AES-256-GCM envelope as the mandatory baseline.
Evaluate NAPQES v8 as an **optional inner layer** for small, sensitive
records, initially only in an isolated pilot. The browser does not receive
NAPQES keys and NAPQES is not used for login, TLS, sessions or authorization.

This is a defense-in-depth experiment, not a claim that two layers are
automatically stronger. There is no production approval for the optional
layer until its precise build, key handling, interoperability, independent
review and operational costs pass the gates below. An organization requiring
an approved-only service must use its validated provider in its approved
configuration; an inner NAPQES layer remains a non-approved service even
when surrounded by approved primitives.

**Assumptions:** A first-party portal and backend are operated by the same
organization; they may read the submitted data; the first release handles
small decisions rather than document uploads; and a managed identity
provider, transactional database and KMS are available. The BFF and service
can initially be deployed together but remain separate logical boundaries.
This is not end-to-end encryption against the portal operator.

The pilot tests whether an independently keyed inner layer is operationally
useful for stored records and algorithm migration. It does **not** conceal
decision-message lengths on the browser-to-edge connection, where the
plaintext is carried inside TLS before server-side NAPQES is applied.

## 2. War-room: positions and decisions

| Challenge | Decision |
|---|---|
| An attacker records TLS traffic for later decryption. | Track TLS key-establishment and certificate posture separately in the crypto inventory. NAPQES on the server does not retroactively protect browser-to-edge traffic. Plan interoperable standards-based PQ/hybrid TLS separately; do not claim PQ transport until deployed and verified. |
| An attacker injects JavaScript or compromises the origin. | Browser encryption cannot protect plaintext or actions from malicious same-origin code. Invest in XSS prevention, strict CSP, dependency governance and strong authentication; treat a compromised origin as an incident. |
| An attacker replays an authenticated decision. | AAD authenticates context but does not detect verbatim replay. Use a server-issued, single-use intent and a transactional consume-and-write operation. |
| A header, policy or service is downgraded. | Server policy selects the write profile; clients cannot choose it. Authenticate envelope metadata, maintain a monotonic policy generation and reject unknown, disabled or forbidden profiles. Never silently fall back. |
| KMS, key material or a service is compromised. | Isolate keys, minimize permissions, monitor use, rotate/revoke, recover from tested backups and re-encrypt where possible. Neither layer protects data from an authorized, compromised decrypting service. |
| Marketing treats padding or key format as proof of security. | Bucket padding does not hide timing, volume or all size information. Prime-list checks do not prove entropy, dual control or secure rotation; never put key material in an audit record. |

**Adversarial exchange.** The integration architect proposed a server-side
adapter because the checkout has Python and Rust v8 APIs but no ready-to-use
JavaScript crypto SDK. The cryptanalyst objected to making a custom AEAD the
sole control and to treating the repository's hybrid KEM as authenticated
browser login. The portal attacker argued that even browser-side
encryption would not protect a user from a compromised origin, and that
encrypted messages can still be replayed. The resulting decision is a
standard baseline, server-enforced replay state and a gated optional NAPQES
adapter, not a bespoke browser protocol.

**Rebuttal and resolution.** All three reviewers challenged the benefit
of a second layer when the same service can access both keys. AES-GCM
already protects against a database-only reader without its DEK. The inner
layer is worth evaluating only for a named additional threat, such as
exposure of the outer DEK without access to independently controlled inner
keys, or a separately justified at-rest size-leakage requirement. Use
separate key custody, workload identities, policies and administration;
otherwise omit the layer. A compromised authorized portal may still
request decryption, so independent authorization and rate limits reduce
exposure but do not make it end-to-end secure. Reviewers also flagged the
text-oriented Rust API and potentially very large expansion. The baseline
ships independently; the pilot must show a measurable benefit worth those
costs.

The integration review found that the README advertises a demo not present
in this checkout and describes an older API. Python has explicit v8
functions in [napqes.py](../napqes.py); Rust exposes its own API in
[rust/src/lib.rs](../rust/src/lib.rs). A Node addon, HTTP service or browser
WASM package would be new integration work, not an existing turnkey SDK.
The [audit summary](review/NAPQES-security-audit-summary.md) limits the
reviewed scope; do not extend its findings to this proposed portal or
adapter. No agent performed a new cryptanalysis or certified a deployment.

The insurance brief is useful for scenarios, but claims that a no-S-box
construction eliminates power analysis, that auditors should inspect actual
keys, or that padding eliminates traffic analysis are not acceptance
criteria for this design. See [the brief](NAPQES_Insurance_Brief.md),
[the known caveats](CAVEATS.md) and
[the security target](SECURITY_TARGET.md). Repository documents describe
different versions and make inconsistent claims; implementation and
interoperability must be established against a pinned revision, not a
marketing version label.

## 3. Scope and trust boundaries

```text
Browser JS -- HTTPS --> edge / BFF -- authenticated service transport -->
                           |             decision service
                           |                |       |
                        OIDC IdP       KMS/HSM    transactional DB
                                             crypto adapter (optional Rust sidecar)
```

1. The browser renders data and holds plaintext while in use. It receives
   an opaque session cookie, never a long-lived encryption key or access
   token in web storage. Browser extensions, endpoint malware and a
   compromised origin remain outside the protection of this design.
2. The BFF validates the session, CSRF defenses and authorization on every
   action. The service independently enforces tenant, resource and operation
   permissions, including on reads. Authenticated service transport does not
   replace user authorization.
3. The decision service encrypts data before persistence and decrypts only
   for an authorized request. The KMS controls key wrapping, not authorization
   to access business records. Database readers without KMS access should
   see only ciphertext and the minimum operational metadata.
4. TLS protects transport to the edge; service-to-service links use TLS with
   workload identity. Ordinary TLS terminates at the edge, so edge compromise
   exposes plaintext. The storage envelope is not a browser-to-server tunnel.

**Out of scope for release 1:** bulk files, offline clients, shared secret
delivery to browsers, custom TLS, client-side post-quantum KEM, traffic-shape
anonymity, and transparent encryption of an unrelated third-party portal.
Integrating a third-party portal requires its cooperation and a separate
identity, trust and API design.

## 4. Functional specification

### 4.1 Portal access and session

- Use OIDC authorization code flow with PKCE and a vetted BFF/IdP library.
  Validate issuer, audience, signature, expiration, state and nonce as
  applicable; use exact registered redirect URIs.
- Require phishing-resistant WebAuthn for access to sensitive decisions,
  with user verification required and server verification of challenge,
  origin, RP ID, signature and credential state. Define recovery and
  enrollment controls with the identity team. A successful step-up is not
  proof that an authenticator displayed or signed transaction details.
- Issue a fresh opaque session after login and privilege changes; store it
  server-side. Cookie: `__Host-` prefix, `Secure`, `HttpOnly`, `Path=/`,
  no `Domain`, and `SameSite=Strict` where the login flow permits, otherwise
  `Lax` with documented CSRF controls. Set idle and absolute expiration,
  logout/revocation, and reauthentication policy.
- All state-changing requests require a session-bound CSRF token and
  origin validation. Never use GET for state changes. Use authorization
  checks for both issuer and target tenant/resource; do not rely on obscurity
  of IDs or encryption for access control.
- Output encoding, input validation, dependency pinning, a nonce/hash-based
  strict CSP, `frame-ancestors 'none'`, HSTS, no third-party scripts on
  sensitive screens, and restrictive cache headers are required. Disallow
  CORS credentials for untrusted origins. CSP complements, not replaces,
  XSS prevention.
- Isolate build and release permissions, sign and verify release provenance,
  and independently monitor production assets and deployment changes.
  Define supported browsers and fail safely if required WebAuthn or session
  protections are unavailable. Do not promise offline access.

### 4.2 Small-decision workflow and replay protection

Example JSON body: `{"decision":"accept","note":"..."}`. The only allowed
decision values are `accept`, `decline` and `hold`; `note` is an optional
string. Reject unknown fields and validate the tenant/resource relationship.
Initial limits: **16 KiB raw request** before parsing and **4 KiB UTF-8
encoded canonical body** before encryption; configure separate measured
ciphertext and server-memory limits.

| Endpoint | Contract |
|---|---|
| `POST /api/treaties/{treatyId}/intents` | Requires session, authorization, CSRF and step-up within five minutes. Creates an opaque intent with at least 128 CSPRNG bits, bound server-side to tenant, user, treaty, operation and expiry; returns intent ID and expiry. Default validity: five minutes. |
| `POST /api/treaties/{treatyId}/decisions` | Requires the same controls and an `Idempotency-Key` equal to the issued intent ID. Atomically verify its binding and expiry, consume it, and create one encrypted decision. Return `201` and an opaque decision ID. |
| `GET /api/treaties/{treatyId}/decisions/{decisionId}` | Recheck session, required WebAuthn assurance, tenant and object authorization; authenticate and decrypt the record before returning it with `Cache-Control: no-store`. |

Intent creation returns `201` with `{"intentId":"...","expiresAt":"..."}`;
decision creation returns `201` with `{"decisionId":"..."}`. An authorized,
identical retry returns `200` with the same decision ID. IDs and expiry are
server-generated; timestamps use UTC RFC 3339.

The intent table is authoritative and transactional, not a best-effort
cache. In the **same database transaction**, enforce a unique intent ID,
check the pending state and expiry using server time, mark it consumed and
insert the business record. A concurrent duplicate cannot create another
decision. A retry of the same consumed intent by the same authorized user
with the same canonical request returns the original result, including after
the intent expires; a different body or binding returns `409`. Use a
server-keyed request fingerprint, not a plain hash of low-entropy decisions,
and protect that key separately from data keys. Retain the consumed result
and fingerprint for at least 24 hours; after deletion, an unknown/expired
intent must be rejected, never recreated from client input. Revoked or
unauthorized sessions cannot obtain a retry result.

KMS calls and encryption may occur before the transaction; discard their
result if the transaction fails. Any later external business side effect
must use a transactional outbox and a deduplicating recipient. If the
authoritative intent store is unavailable, state-changing requests fail
closed. Rate-limit issuance and submission. For disaster recovery, preserve
an independently protected checkpoint or journal of consumed intents and
committed/outbox operations. After restoring an older snapshot, keep writes
disabled until replay state and downstream effects have been reconciled
against that evidence; recipient deduplication retention must cover the
restore/retry horizon. If that evidence is unavailable, require explicit
incident recovery rather than asserting at-most-once execution.

Public error categories: `400` malformed, `401` no valid session, `403`
forbidden or CSRF failure, `409` intent conflict or expired/unknown intent,
`413` too large, `429` rate limit, and `503` dependency unavailable.
Authentication failures during decryption return a generic `500` and
generate a security event; do not disclose key, tag or parsing details.
No error returns partial plaintext or reports a write as successful.

## 5. Crypto-agility and envelope specification

### 5.1 Profiles and selection

The initial allowlist contains exactly these proposed, immutable profiles:

| Profile ID | New writes | Meaning |
|---|---|---|
| `aes256gcm-v1` | Default | AES-256-GCM outer envelope only. |
| `aes256gcm-napqes8-v1` | Pilot only, explicitly enabled | AES-256-GCM outer envelope around an independently keyed NAPQES v8 block ciphertext. |

IDs are application identifiers, **not claims of standardization**. Bind
each profile to exact algorithms, wire version, adapter version, encoding,
key-generation procedure and test vectors in a reviewed profile registry.
Read policy and write policy are separate: retiring a profile for new writes
must not automatically make existing permitted ciphertext unreadable.
Reject missing, unknown or disallowed IDs and malformed input. No client
negotiation, auto-detection, trial-decryption or downgrade fallback.

The BFF never accepts a profile from the browser. A centrally managed policy,
scoped by tenant and data class, determines the write profile. Policy
deployment must be authenticated, authorized, auditable, versioned and
monotonic; persist the highest accepted generation in durable protected
state so restart or rollback cannot reactivate an older policy. A rollback
is a new, higher-generation policy subject to approval, not reuse of an old
policy. Define a separately approved incident procedure for decrypting
legacy data without silently permitting new writes. Fence each write against
the current active generation at commit using authoritative transactional
policy state or an equivalent strongly consistent mechanism; if policy
changes while encryption is in progress, abort and retry under the new
policy. Unreachable or stale policy state must not permit a new write.

### 5.2 Record envelope

Use a reviewed, deterministic JSON canonicalization implementation
([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) for the header and
body, UTF-8 encoding and unpadded base64url for binary values. Canonicalize
valid input before use; reject duplicate JSON keys, invalid UTF-8, unknown
fields, oversized values and noncanonical binary encodings. Numeric fields
below are non-negative safe integers.
Identifiers are opaque, constrained ASCII strings; no sensitive plaintext
belongs in the header.

```json
{
  "header": {
    "envelopeVersion": 1,
    "profile": "aes256gcm-v1",
    "tenantId": "tenant-opaque-id",
    "treatyId": "treaty-opaque-id",
    "recordId": "record-opaque-id",
    "revision": 1,
    "purpose": "treaty-decision",
    "policyGeneration": 7,
    "kekId": "kms-key-version-id",
    "wrappedDek": "base64url"
  },
  "iv": "base64url",
  "ciphertext": "base64url",
  "tag": "base64url"
}
```

`header` canonical bytes are AES-GCM AAD. The outer payload is either the
canonical body bytes or the complete inner NAPQES ciphertext, as dictated
by the authenticated profile. For the pilot profile, add `innerKeyId` and
`wrappedInnerKey` to the header; the exact versioned serialization of the
complete v8 key must be pinned and reviewed before the profile is enabled.
The inner AAD is the canonical JSON object containing `envelopeVersion`,
`tenantId`, `treatyId`, `recordId`, `revision` and `purpose`, copied from
the header. Reject unexpected fields for either profile.

Generate a fresh 256-bit DEK for **each record revision** and wrap it under
an authorized KMS KEK. For the pilot, independently generate a complete
NAPQES v8 key through the pinned library, wrap it separately, and never
derive it by naively converting an AES key into primes. Include the wrapped
key material and references in the header before computing its AAD. Use the
DEK for exactly one AES-GCM encryption with a 96-bit CSPRNG IV and a
128-bit tag. The KMS wrap context must bind tenant, treaty, record, revision
and purpose when supported; if a provider cannot enforce equivalent context
binding, it cannot be used for this profile. Keys are never logged or
returned to the browser.

On read, derive the expected tenant, treaty, record, revision and purpose
from trusted authorization and record-routing state; compare them with the
bounded header before using any key reference. Allowlist the KEK and profile
for that tenant. Unwrap with expected context, authenticate the *entire*
outer header and ciphertext, then, only for the pilot, authenticate and
decrypt the inner ciphertext using the pinned v8 block API and expected inner
AAD.
Return plaintext only after every required verification succeeds. The
authenticated header prevents substitution, but cannot alone detect
rollback of a complete old, valid record: use a trusted transactional
revision/anti-rollback mechanism and protected backups for that threat.

Do not use the legacy unauthenticated streaming API. Do not mix v7 and v8
key schedules, auto-detect formats, reuse v7 nonces, or assume ciphertexts
from different implementations interoperate. Keep old read keys for the
approved retention period; a key-reference change alone is not data-key
rotation. The v8 block construction is deterministic for the same key,
AAD and message; equality leakage is possible when a key/context is reused.
This design's fresh per-revision key is intended to limit that linkage,
not to hide timing, traffic volume or ciphertext size.

### 5.3 Key lifecycle and operations

- Separate key purposes and access: KMS KEKs, per-revision AES DEKs,
  NAPQES keys, request-fingerprint keys, TLS keys and signing keys. Generate
  keys from vetted CSPRNGs. Use least-privilege workload identities and
  environment/tenant isolation.
- Record only opaque key-version references, profile, policy generation,
  actor, event time and outcome. No prime lists, raw keys, session tokens,
  plaintext or unredacted ciphertext in logs or tickets. Audit evidence
  comes from controlled KMS events, approvals and independent review, not
  disclosure of keys.
- Rotation creates a new key version and changes new writes. Because wrapped
  key material and KEK references are authenticated header fields, do not
  simply replace them: authenticate, decrypt and re-encrypt each affected
  record with a fresh DEK and new header when rotating its KEK, rotating
  data keys or changing profiles. Track progress, failures, backlog and
  rollback; retain old keys until live data, backups, legal retention and
  recovery tests permit retirement. For compromise, revoke access first,
  assess exposure and migrate from trusted sources; re-encryption cannot
  undo past disclosure.
- Document ownership, dual approval, break-glass authorization, recovery,
  KMS outages, backups, incident response and cryptographic inventory.
  Measure and alert on authentication failures, policy violations, replay
  conflicts, stale profiles, KMS errors and migration failures without
  leaking sensitive values.

## 6. Implementation plan

1. **Foundation:** model portal roles and data flows; set up TypeScript BFF,
   OIDC/WebAuthn, sessions, CSRF, secure headers, database and KMS integration.
   Deliver the decision and single-use intent flow using synthetic data.
2. **Baseline crypto:** implement `aes256gcm-v1`, authenticated envelopes,
   profile registry, policy control, audit events, migration tools and
   recovery. Perform threat modeling and security review before a limited
   production rollout.
3. **NAPQES feasibility:** pin a Rust revision, use a small isolated
   authenticated service or reviewed native binding, and expose only a
   bounded block encrypt/decrypt interface. Establish stable key encoding,
   zeroization expectations, interop vectors, deployment and failure
   semantics. The adapter is new work, not assumed to be a shipped JS SDK.
   Benchmark representative messages, expansion, CPU, tail latency and
   concurrency; assess memory and denial-of-service limits. The repository's
   [sizing model](../tools/napqes_azure_sizing.py) estimates roughly
   `160 * padded_codepoints + 368` bytes; an 8,192-codepoint bucket is roughly
   1.25 MiB before the outer envelope. This is a capacity estimate, not a
   measurement or a claim that every 4 KiB request reaches that bucket.
4. **Controlled pilot:** after independent review and risk approval,
   enable the inner layer for test tenants only. Compare against the
   standard baseline, perform a restore and profile migration exercise,
   then decide whether its benefits justify its costs. Disabling new pilot
   writes must preserve authorized reads and a migration path.
5. **PQC transport workstream:** inventory actual browser-to-edge and
   service TLS key exchange, versions and retention sensitivity. Evaluate
   interoperable standards-based hybrid/PQ TLS supported by deployed
   clients and servers; measure negotiation and failure behavior. ML-KEM
   establishes shared keying material, not peer identity by itself. Use
   authenticated, reviewed protocols rather than inventing a KEM handshake.

For the sidecar option, define two internal operations: `seal(context,
canonicalText)` returns a bounded ciphertext and wrapped inner key;
`open(context, ciphertext, wrappedKey)` returns canonical text only after
authentication. Rust's recommended v8 interface is text-oriented: for
this JSON-only release pass the exact UTF-8 decoding of the canonical
body, without normalization; require that re-encoding it reproduces the
original canonical bytes. Arbitrary binary payloads are out of scope.
The context consists of the exact inner-AAD fields in section 5.2. The
sidecar generates and wraps the complete v8 key itself and unwraps it
using the expected context; raw keys do not cross its interface.
Authenticate the calling workload, independently enforce the authorized
tenant, user, object and purpose using trusted authorization context,
constrain size and rate, and protect IPC or network transport. It is not
a public arbitrary-decrypt endpoint. Finalize the concrete schema,
authorization mechanism and key serialization only after checking the
selected library revision and KMS capabilities.

## 7. Release acceptance tests

| ID | Required evidence |
|---|---|
| A1 | Unauthorized user, cross-tenant or cross-treaty substitution, revoked session, CSRF and wrong WebAuthn origin/challenge all fail; legitimate login and authorized access succeed. |
| A2 | Concurrent identical submissions produce one decision; same-body retries return that result; changed body, wrong binding, unknown or expired unused intent fails, including after server restart. Simulated store outage fails closed; restored stale state cannot resume writes before replay reconciliation. |
| A3 | Tamper independently with header fields, IV, ciphertext, tag, wrapped key and, for the pilot, inner AAD; no plaintext is returned, and a security event is generated. Malformed, duplicate-key, oversized and unknown-profile inputs fail safely. |
| A4 | A disabled write profile cannot be selected by the client, by replaying an old policy or by racing a policy change; permitted legacy records remain readable. Stale/unavailable policy, KMS failure, unknown key version and unavailable adapter never trigger fallback. |
| A5 | Baseline round-trip and wrong-key/AAD tests pass across restart. For the pilot, pinned known-answer and cross-implementation tests prove the precise v8 adapter, key serialization, Unicode handling and AAD bytes; a v7/v8 mismatch fails rather than being auto-detected. Demonstrate separate key custody and enforcement against cross-tenant/object and unauthorized bulk decrypt requests. |
| A6 | Rotate KEK, rotate data keys, migrate profile and restore an encrypted backup in a representative environment; validate authorization, record revision, integrity, audit trail and old-key retirement criteria. |
| A7 | Run browser XSS/CSRF/session tests, dependency and infrastructure scanning, bounded-input and concurrency tests, and an independent application/crypto review. Findings are triaged with documented owners and risk sign-off. |
| A8 | Record measured p50/p95/p99 latency, throughput, maximum memory and ciphertext expansion for the 4 KiB limit under representative concurrency. Product and operations approve explicit SLOs and capacity before production; no unmeasured speed or length-hiding claims. |

Production promotion requires A1-A8 for the baseline, excluding only the
explicitly pilot-specific portion of A5. The pilot also requires all of A5,
independent review of the exact adapter and build, explicit security approval
and an acceptable measured cost. Tests demonstrate behavior, not a
cryptographic proof or certification.

## 8. Sources and claim boundaries

- Repository: [insurance brief](NAPQES_Insurance_Brief.md),
  [caveats](CAVEATS.md), [security target](SECURITY_TARGET.md),
  [specification](../SPEC.md) and [repository overview](../README.md).
- [NIST FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and
  [NIST SP 800-227, KEM recommendations](https://csrc.nist.gov/pubs/sp/800/227/final).
- [W3C WebAuthn](https://www.w3.org/TR/webauthn-3/),
  [OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html),
  [OWASP cryptographic storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html),
  and [OWASP CSP](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html).

No claim is made here that the portal, NAPQES, the proposed profile, or any
particular deployment is certified, compliant, quantum-proof, constant-time,
or resistant to a compromised browser or server. Regulatory applicability
and validated-module status require assessment of the actual deployment.
