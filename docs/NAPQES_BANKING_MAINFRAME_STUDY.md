# NAPQES and LegacyShield in Banking: Mainframe and COBOL Estates

Internal strategy study, 2026-11-27. Status: draft for discussion.

All NAPQES performance figures come from the measured reference numbers in
[NAPQES_USE_CASES_AND_AZURE_SIZING.md](NAPQES_USE_CASES_AND_AZURE_SIZING.md)
(Rust core, v8, `K = 13`, one reference laptop core, slower of two runs).
Figures marked *estimate* are derived from those numbers rather than measured.
Statements about IBM products, regulation and competitors reflect knowledge
up to mid-2026. Section 11 lists the facts to re-check before any of this
goes in front of a customer.

---

## 1. Bottom line

1. **The mainframe transaction path is not a market for NAPQES as it stands.**
   Core banking and card flows run thousands to tens of thousands of messages
   per second. At 160–320× ciphertext expansion and about 9 ms to seal a
   300-byte message, a 2,000 TPS card link would need about 34 cores per side
   and 1.3 Gbit/s per direction, where the plaintext needs 5 Mbit/s
   (section 7). TLS 1.3 with a hybrid ML-KEM key exchange does the same job
   at 1× bandwidth, with approved algorithms and FIPS-validated modules.
2. **The real quantum gap in a mainframe bank is key exchange and signatures,
   not the symmetric cipher.** Data at rest under AES-256 (z/OS pervasive
   encryption) is not what Shor's algorithm threatens. RSA and ECDH in TLS,
   SWIFT PKI and interbank links are. IBM already ships ML-KEM and ML-DSA in
   z16/z17 hardware and ICSF. NAPQES's symmetric layer does not close this
   gap. Its hybrid FrodoKEM + X25519 exchange does, but so does IBM's own
   offering.
3. **There are three credible entry points, all next to the mainframe rather
   than on it:**
   - **A. LegacyShield for the bank's own OT (ready now).** This covers the
     Modbus-controlled UPS, chillers, generators and fire suppression in the
     data centres that house the mainframes. It needs no new code, and DORA
     brings physical and environmental ICT risk into scope.
   - **B. A LegacyShield adapter for ATM–host links (6–9 months).** The
     messages are small and infrequent, the endpoints are hard to upgrade,
     and host-spoofing attacks against ATMs are documented. The numbers fit
     the NAPQES cost model well.
   - **C. A second-layer, post-quantum key wrap for long-retention archives
     and key-ceremony transport.** The volume is tiny, which is NAPQES's
     cheapest use. It is only sellable as an addition to the bank's approved
     cryptography, never as a replacement.
4. **The biggest barrier is not technical but how banks are governed.** Bank
   crypto policies, PCI DSS "strong cryptography", supervisors and many
   procurement rules accept only standardised algorithms in validated
   modules. NAPQES is a new, non-standardised cipher with no FIPS 140-3
   validation yet, built on unvalidated `sha2`/`hmac` crates. Until that
   changes, every banking deployment must be framed as **defence in depth
   on top of approved cryptography**.
5. **Recommendation:** do not build a mainframe product now. Sell entry
   point A to banks immediately, as a door-opener with existing code. Scope
   entry point B with one ATM vendor or processor partner. Prepare entry
   point C as a ~20-page integration note plus a z/OS-callable library
   prototype, timed to land with the FIPS 140-3 submission.

---

## 2. What a mainframe bank actually runs

### 2.1 Workloads

| Layer | Typical technology | Notes for NAPQES |
|---|---|---|
| Online transactions | CICS, IMS TM, COBOL (often PL/I, Assembler) | 1,000–50,000+ TPS per bank; messages 100 B–4 KB |
| Data | Db2 for z/OS, IMS DB, VSAM | Billions of rows; field sizes 8–100 B |
| Batch | JCL, COBOL batch, sort utilities | Nightly files of GB–TB: interest, statements, clearing |
| Messaging | IBM MQ (channels to distributed systems and partners) | High volume; MQ supports TLS and AMS (message-level protection) |
| File transfer | Connect:Direct, FTP/SFTP, MFT products | Bulk interbank and clearing files |
| Terminals | TN3270 (green screens), still common in back offices and branches | z/OS TN3270 server supports TLS through AT-TLS |
| Legacy networking | SNA over IP (Enterprise Extender), occasionally LU 6.2 | Shrinking, but still in some interbank and branch links |
| Character set | EBCDIC, packed decimal (COMP-3), fixed-length records | NAPQES binary mode is byte-oriented, so EBCDIC is not an issue |

### 2.2 The cryptography already there

| Component | What it does |
|---|---|
| CPACF | On-chip AES, SHA-2/3 and related functions on every core, at line rate |
| Crypto Express (CEX7S/CEX8S) | FIPS 140-validated HSM card running CCA or EP11 (PKCS#11). z16 and later add ML-KEM and ML-DSA |
| ICSF | z/OS crypto API over CPACF and Crypto Express. Holds key stores (CKDS, PKDS, TKDS) |
| Pervasive encryption | Transparent AES-256 encryption of data sets, Db2, coupling facility and network links |
| AT-TLS / System SSL | TLS for any TCP application without code changes |
| RACF / ACF2 / Top Secret | Access control. SMF records feed the SIEM (Splunk or QRadar via connectors) |
| Distributed payment HSMs | PIN translation, card verification and key blocks (TR-31), under PCI PIN rules |

**Consequence:** a mainframe bank already has hardware-accelerated,
validated, quantum-ready cryptography in the box. Anything NAPQES adds must
offer a property this stack cannot provide, and must not touch the
transaction path's CPU budget or latency.

### 2.3 Where the external links are

| Link | Protocol | Volume | Who controls the crypto |
|---|---|---|---|
| Card authorisation (acquirer ↔ issuer host, scheme ↔ processor) | ISO 8583 dialects over TCP | Very high | Bank and card scheme. Scheme interfaces are not negotiable |
| SWIFT FIN / ISO 20022 | SWIFTNet over SWIFT's PKI | Medium | **SWIFT, not the bank** |
| Instant and bulk payments (SEPA, TARGET services) | Scheme-defined | High, bulk files | Scheme / central bank |
| ATM fleet ↔ ATM host | Vendor protocols (NDC, DDC, others) over TCP, often through 4G or MPLS routers | Low per ATM | Bank / processor |
| Branch ↔ data centre | TN3270, HTTPS, MQ | Medium | Bank |
| Data centre facilities | Modbus TCP, BACnet/IP, SNMP | Low | Bank facilities team, often outside the CISO's view |

Only the last three are links a bank can change freely. That is where an
add-on vendor can play.

---

## 3. Where the quantum risk sits in a mainframe bank

| Asset | Quantum exposure | Does NAPQES help? |
|---|---|---|
| Data at rest under AES-256 (data sets, Db2, tape) | Low. Grover at most halves the security level, leaving about 128 bits | Marginal. Algorithm diversity only |
| TLS / IPsec sessions using RSA or ECDH key exchange | **High. Harvest now, decrypt later** | Only through the FrodoKEM + X25519 hybrid exchange in LegacyShield, the same job as TLS 1.3 with ML-KEM |
| Digital signatures (SWIFT PKI, code signing, certificates) | High (forgery once a quantum computer exists) | **No.** NAPQES has no signature scheme |
| Long-retention records (AML 5–10 years, mortgages 25+ years, archives) | High, if their keys were ever sent under RSA or ECDH | Yes, as a second, post-quantum wrap of the archive keys (entry point C) |
| Payment HSM key exchange (TR-34 uses RSA) | Medium–high | Possible in key-ceremony transport, but PCI PIN rules govern this tightly |
| Traffic patterns: message size reveals message type | Not a quantum issue. A passive observer works this out today | **Yes. This is NAPQES's unique property** (bounded leak under `Bucket`, zero leak under `Frame(F)`) |

**Key point for sales:** the honest pitch to a bank is *"post-quantum key
establishment plus length hiding, on links you cannot otherwise upgrade"*.
It is not *"replace AES"*. A bank's crypto team will reject the second pitch
straight away, because their entire estate and their HSMs run on AES. That
is consistent with the no-AES product policy: NAPQES does not implement AES,
but it does not ask the customer to remove theirs.

---

## 4. What NAPQES and LegacyShield bring that the mainframe stack does not

| Property | Value to a bank | Strength of the argument |
|---|---|---|
| **Length hiding** (bucket ≤ 3.70 bits; `Frame(F)` = 0 bits) | Hides message type on links: withdrawal vs balance enquiry, payment vs cancellation, small vs large order | Real and unusual, but most bank threat models do not rank it highly. Strongest in treasury, trading and central-bank links |
| **Single-primitive design** (HMAC-SHA256 only) | Diversity: a break in AES or in lattice KEMs does not break this layer | Defence-in-depth argument. Credible only as a second layer |
| **Hybrid FrodoKEM + X25519** | Conservative, unstructured-lattice post-quantum key exchange | Good, but see the parameter-set gap in section 5 (FrodoKEM-640 vs the BSI-recommended 976/1344) |
| **Bump-in-the-wire, no endpoint change** | Protects systems that cannot be patched (ATMs, facilities controllers, closed appliances) | **Strongest argument for banks**, the same as in OT |
| **Per-frame binding** (device, direction, sequence, channel) with fail-closed behaviour | Blocks replay and injection, such as a forged "dispense" command or a forged setpoint | Strong for ATM and facilities links |
| **Per-frame SIEM events** (CEF) | Fits a bank SOC directly | Expected rather than a differentiator |
| **Human-auditable prime keys** | A compliance officer can check key structure without tools | Weak in banks. Key custodians work with HSM key components and check values, and auditors will ask about secrecy, not structure. Do not lead with this |

---

## 5. Barriers, ranked by severity

| # | Barrier | Severity | Mitigation |
|---|---|---|---|
| 1 | **Non-standard algorithm.** Bank crypto policies, PCI DSS v4 ("strong cryptography": industry-tested and accepted algorithms) and the DORA ICT risk RTS (leading practices for encryption) all favour standardised schemes. NAPQES is not NIST-, ISO- or ANSSI-standardised | **Blocking** for any role where NAPQES is the only protection | Deploy only *inside or alongside* approved crypto (approved TLS / IPsec / AT-TLS underneath, NAPQES as an extra layer). Publish the ABDK audit summary. Push the IETF draft and IACR ePrint |
| 2 | **No FIPS 140-3 validation; unvalidated `sha2`/`hmac` crates** | **Blocking** for US banks and many EU banks. The business plan's claim that "the EU market does not require FIPS 140-3" is too broad: many EU bank policies still ask for FIPS 140 or Common Criteria | Phase 4 CAVP provider work. On IBM Z, ICSF's FIPS-validated HMAC services could serve as the provider (section 8.3) |
| 3 | **Cost model vs mainframe volumes:** 160–320× expansion, CPU-heavy | Blocking for the transaction path; fine for low-volume links | Target only low-volume, high-value links (section 6) |
| 4 | **IBM is the incumbent and already ships PQC:** ML-KEM and ML-DSA in Crypto Express and ICSF, plus crypto-inventory tooling | High | Never position against IBM on the mainframe itself. Position around it, on links IBM's stack does not reach (ATMs, facilities, third-party appliances) |
| 5 | **Third-party risk under DORA** (Art. 28–30): contractual clauses, exit strategy, register of information, deep due diligence on a small crypto vendor in a critical function | High | Sell through an established integrator (mainframe services firms, ATM vendors or processors) who carries the contract. Offer source escrow and a documented exit plan |
| 6 | **FrodoKEM-640 parameter set.** Germany's BSI recommends FrodoKEM-976 and -1344. ANSSI expects hybrid exchanges at adequate security levels | Medium. Fatal in German banks if unaddressed | Offer FrodoKEM-976-SHAKE as a configuration (larger keys and ciphertexts, still SHAKE, so the no-AES policy holds) |
| 7 | **Gateway outside the audit scope.** The ABDK audit covered the core, not the gateway, key exchange or adapters | Medium | Extend the next audit round to `gateway.rs`, `kem_exchange.rs` and any new adapter |
| 8 | **No mainframe-native integration:** no z/OS build, no COBOL bindings, no ICSF key custody, no SMF logging | Medium (only relevant to entry point C) | Section 8 |
| 9 | **Marketing claims that bank crypto teams will challenge** (AES-GCM framed as broken, the "Möbius Bridge" narrative, prime-key auditability as a DORA fix) | Medium. Credibility risk in the first meeting | Bank-specific collateral that leads with the honest positioning in section 3 |

---

## 6. Opportunity map

Score: fit (technical and economic) × readiness × how easy it is to sell to a bank.

| Use case | Technical fit | Readiness | Competition | Verdict |
|---|---|---|---|---|
| **A. Data-centre OT** (UPS, chillers, generators, fire suppression, power distribution on Modbus TCP; DNP3 in some utility feeds) | Excellent (small, infrequent polls on a LAN) | **Ready now** for Modbus/DNP3. BACnet/IP would need an adapter | OT firewalls and monitoring tools; few encrypt | **Pursue now** |
| **B. ATM ↔ host links** | Very good (≈200 B messages, dozens per hour per ATM) | Needs a protocol adapter and an ATM-side appliance (hardware appliance is roadmap M3b) | VPN routers with TLS / IPsec; vendor message MACs (often disabled or weak) | **Scope with a partner** |
| **C. Second-layer PQ key wrap** (archive keys, key-ceremony transport, data-key escrow; VALE for regulated lawful access) | Excellent (32 B secrets, bucket 64) | Core ready. Needs a z/OS-callable library and ICSF integration | ICSF ML-KEM wrapping (IBM) | **Prepare; sell with FIPS** |
| D. Treasury / FX / trading signals between bank sites (zero length leak with `Frame(F)`) | Good if messages are below 256 B and rates are tens per second | Needs a generic framed-TCP or FIX adapter | TLS / IPsec (leaks length) | Niche, opportunistic |
| E. Card authorisation links (ISO 8583) | Poor (volume) | Adapter needed | TLS 1.3 + ML-KEM | **Do not pursue** |
| F. TN3270 / SNA-over-IP tunnels | Poor (screens of 1–4 KB give 330–660 KB ciphertexts) and pointless (z/OS already does TLS) | Adapter needed | AT-TLS | **Do not pursue** |
| G. Field-level encryption in Db2 / VSAM (card numbers, account numbers) | Very poor (a 16-byte card number becomes 5.5 KB; 100 M cards ≈ 550 GB instead of ≈ 2 GB) | — | Format-preserving encryption, tokenisation | **Do not pursue** |
| H. Bulk files, backups, MQ payloads | Very poor directly. Only the envelope pattern works (the bank's existing encryption for the data, NAPQES for the key) | Envelope pattern is documented | Bank's existing tools | Covered by C |
| I. SWIFT / scheme links | Not controllable by the bank | — | — | Out of scope |

---

## 7. Sizing of banking scenarios

Per-core costs (reference laptop core): seal / open = 0.19 / 0.05 ms
(bucket 16), 0.63 / 0.23 (32), 1.01 / 0.24 (64), 4.54 / 1.50 (256),
8.95 / 3.05 (512), 32.7 / 8.6 ms (2,048). Bucket 128 ≈ 2.2 / 0.7 ms
*(estimate, interpolated)*. Ciphertext = 160 × bucket + 368 bytes. Cores are
quoted at 70% target load and per gateway side, before high-availability
duplication. One Azure Falsv6 vCPU ≈ 0.65 reference cores (an estimate,
from the sizing document).

### 7.1 A. Data-centre OT, one mainframe site

300 Modbus devices (UPS, chillers, power meters), each polled every 2 s =
150 polls/s. Requests fall in bucket 16, responses in bucket 32.

| | Value |
|---|---|
| CPU, master side | 150 × (0.19 + 0.23) ms ≈ 0.06 core, so **0.1 core** |
| LAN traffic | 150 × (2.9 + 5.5) KB ≈ 1.3 MB/s ≈ **10 Mbit/s** (plaintext ≈ 0.1 Mbit/s) |
| Added latency per poll | < 1 ms |
| Verdict | **Trivial load. Deployable today** on two small VMs or industrial PCs |

### 7.2 B. ATM fleet of 3,000 terminals

20 transactions per ATM per hour, about 4 messages of ≤ 255 B each
(bucket 256). Average 67 messages/s; peak (3×) 200 messages/s, half sealed
and half opened at the host side.

| | Value |
|---|---|
| CPU, host side, at peak | 100 × 4.54 + 100 × 1.50 ms ≈ 0.6 core-s/s, so **≈ 1 core** |
| Host aggregate bandwidth, average | 67 × 41.3 KB ≈ 2.8 MB/s ≈ **22 Mbit/s** |
| Per-ATM data | ≈ 3.3 MB per busy hour, **≈ 1.2 GB/month** (12 busy hours/day). Plaintext ≈ 0.5 MB/month |
| Added latency per message | ≈ 6 ms (seal + open) plus ≈ 30 ms to send 41 KB over 10 Mbit/s 4G uplink *(estimate)* |
| Verdict | **CPU trivial. The cost to check is the 4G SIM data plan.** Use the 2ⁿ − 1 rule: a 256 B message doubles the cost |

### 7.3 C. Key wrapping for archives and key ceremonies

50,000 archive or data keys wrapped per day, plus occasional key-ceremony
transfers. Bucket 64: 1.01 ms to wrap, 0.24 ms to unwrap, 10.6 KB per
wrapped key.

| | Value |
|---|---|
| CPU | ≈ 50 core-seconds per day, which is negligible |
| Storage | ≈ 530 MB per day of wrapped keys |
| Verdict | **Negligible cost.** The barrier is purely governance (sections 5.1 and 5.2) |

### 7.4 E. Card authorisation link (why not)

A mid-size issuer at 2,000 TPS peak with ≈ 300 B ISO 8583 messages (bucket
512). Each side seals one message and opens one per transaction.

| | Mid-size (2,000 TPS) | Large processor (20,000 TPS) |
|---|---:|---:|
| CPU per side | 2,000 × (8.95 + 3.05) ms = 24 core-s/s, so **≈ 34 cores** | **≈ 340 cores** |
| Wire, per direction | 2,000 × 82.3 KB ≈ **1.3 Gbit/s** (plaintext ≈ 5 Mbit/s) | ≈ 13 Gbit/s |
| Added round-trip latency | ≈ 24 ms plus transmission | Same |
| TLS 1.3 + ML-KEM, for comparison | A fraction of one core, ≈ 5 Mbit/s | A few cores, ≈ 50 Mbit/s |

Running the same work on the mainframe is worse. General-purpose processor
time drives monthly software charges, so a CPU-heavy cipher on the
transaction path is the most expensive place to run it.

### 7.5 F. TN3270 for 1,000 tellers (why not)

One 1–2 KB screen per teller every 10 s (bucket 2,048) plus ≈ 100 B inputs.

| | Value |
|---|---|
| CPU, host side | 100 × (32.7 + 0.7) ms ≈ 3.3 core-s/s, so **≈ 5 cores** |
| Wire to branches | 100 × 328 KB ≈ **262 Mbit/s** (plaintext ≈ 1.6 Mbit/s) |
| Added time per screen on a 20 Mbit/s branch link | ≈ 0.17 s |
| Verdict | It works, but z/OS already encrypts TN3270 with TLS at no extra licence cost |

---

## 8. Integration paths into a mainframe estate

### 8.1 Off-host gateway (recommended for A and B)

LegacyShield runs on x86 (VM or appliance) next to the protected equipment
and at the host side. The mainframe is untouched. SIEM events go to the
bank SOC as CEF. This is the only path that is ready now, and it avoids all
mainframe change-management.

### 8.2 Linux on IBM Z / LinuxONE / z/OS Container Extensions

The Rust core can target `s390x-unknown-linux-gnu`, a supported Rust target.
The code uses explicit big-endian helpers (no native-endian conversions were
found in `rust/src`), so the port should be clean. **It has never been
built or tested on s390x.** Required work:

- Cross-build, then run the KAT and cross-language suites under QEMU s390x,
  then on real hardware (IBM's LinuxONE Community Cloud gives free access).
- Package as a container for z/OS Container Extensions, so a host-side
  gateway can run *on* the mainframe. zCX work runs largely on zIIP
  processors, which avoids general-purpose software charges.

Use case: banks that want the host-side gateway inside the mainframe
footprint for audit reasons.

### 8.3 Native z/OS library callable from COBOL (for C)

- **Build:** compile the existing C port (`C/napqes.c`) with IBM Open XL
  C/C++ as an LE-conforming DLL. There is no official Rust z/OS target, so
  the C port is the practical route. Keep it byte-identical to Rust through
  the existing KATs.
- **COBOL binding:** a thin `NAPQSEAL` / `NAPQOPEN` entry point taking
  fixed-length buffers, called as
  `CALL 'NAPQSEAL' USING BY REFERENCE KEY-HANDLE PLAINTEXT PT-LEN AAD AAD-LEN CIPHERTEXT CT-LEN RC`.
  Binary mode only (EBCDIC is just bytes). Return codes in the usual z/OS
  style (0 / 4 / 8 / 12).
- **FIPS route on Z:** route HMAC-SHA256 to ICSF's validated HMAC services
  (CSNBHMG / CSNBHMV) or CPACF instead of the bundled implementation. This
  could close the Phase 4 CAVP gap *for the Z platform specifically*.
  Caution: NAPQES calls HMAC many times per padded character, and the
  overhead of each ICSF call could slow it down substantially. Benchmark
  before committing.
- **Key custody:** store NAPQES keys in ICSF key stores so they sit under
  the HSM master key, with RACF access control and SMF auditing.
  **Decision for you:** ICSF master keys are AES. NAPQES itself would still
  never perform AES, but its keys would be protected by AES in custody.
  Decide whether the no-AES policy covers custody of keys, or only the
  NAPQES cipher and key exchange.
- **Logging:** write SMF records (a user record type, 128–255) so
  existing SIEM connectors pick up NAPQES events without new plumbing.

Rough effort *(estimate)*: s390x Linux port and tests 2–4 weeks. z/OS
library and COBOL binding 2–3 months. ICSF key custody and FIPS provider
routing a further 3–4 months, plus an IBM Z test environment (IBM partner
programmes provide one).

---

## 9. Positioning and go-to-market

### 9.1 Message for bank CISOs

> *"Keep your approved cryptography. We add post-quantum key exchange,
> length hiding and per-message replay protection on the links your
> mainframe stack cannot reach: data-centre facilities, ATM fleets and
> closed appliances. No change to the endpoint, fail-closed, every event in
> your SOC."*

Lead with entry point A: it is concrete, cheap, ready, and hits a blind spot
(facilities OT is usually owned by facilities, not the CISO). Use it to earn
the right to discuss B and C.

### 9.2 Messages to avoid with bank crypto teams

- "AES-GCM is broken" or the "Möbius Bridge" framing. They will ask for the
  CVE and the cryptanalysis paper, and the meeting ends there if the answer
  is weak.
- "Replace your HSM / AES." Their HSMs, PCI PIN processes and IBM Z
  investment are not negotiable.
- "Prime-number keys close DORA findings." DORA Art. 9 asks for sound key
  management and secrecy, not human-readable key structure.
- Any suggestion that NAPQES alone satisfies PCI DSS or DORA encryption
  requirements.

### 9.3 Channel

| Partner type | Why | Examples (to qualify) |
|---|---|---|
| Mainframe and infrastructure integrators | Already hold DORA-compliant contracts with banks; carry vendor-risk burden | Large European IT services firms with mainframe practices |
| ATM vendors and ATM processors | Own the ATM-host protocol and the fleet roll-out | Major ATM manufacturers; independent ATM deployers; national switches |
| Data-centre facilities and BMS integrators | Own the Modbus estate in bank data centres | Electrical and BMS integrators serving banks |
| Payment HSM vendors | Key-ceremony and key-wrap use case (C) | Payment HSM manufacturers |

North Africa: the current prospect list ([legacy_shield_northafrica_prospects.md](../verticals/legacy_shield/documentation/legacy_shield_northafrica_prospects.md))
has no banks. The large Moroccan banking groups and the national
interbank switch are natural additions for entry points A and B,
alongside the existing OT targets.

### 9.4 Regulatory hooks (to verify, section 11)

- **DORA** (in force since January 2025) and its ICT risk-management RTS:
  an encryption and key-management policy that tracks developments in
  cryptanalysis, explicitly including quantum. Physical and environmental
  security of ICT is also in scope, which supports entry point A.
- **EU coordinated PQC roadmap** (2025): start migration by end-2026,
  high-risk systems by 2030. Banks are now building crypto inventories,
  which opens a window for "what about the links IBM does not cover?"
- **PCI DSS v4.0.1 req. 12.3.3:** an annual crypto inventory and review.
  Same window. Remember that PCI also limits what can be used ("strong
  cryptography").
- **National supervisors** (ACPR and ANSSI in France, BaFin and BSI in
  Germany, Bank Al-Maghrib and DGSSI in Morocco): expect them to ask for
  standardised algorithms and qualified or validated products.

---

## 10. Recommended plan

| When | Action | Output |
|---|---|---|
| Now (0–3 months) | Bank-specific one-pager and pilot SOW for **entry point A** (adapted from `PILOT_SOW_TEMPLATE.md`) | Sales collateral; first bank pilot target |
| Now | Remove or soften the claims listed in section 9.2 in any material shown to banks | Credibility |
| 0–3 months | Add a **FrodoKEM-976-SHAKE** option and measure its key and ciphertext cost | Removes the BSI objection |
| 0–3 months | **s390x build** of the Rust core plus KAT/cross-language tests under QEMU | Proof that NAPQES runs on IBM Z |
| 3–9 months | Find an ATM partner; get the protocol specification; build a LegacyShield **ATM adapter**; specify the ATM-side appliance (aligned with roadmap M3b) | Entry point B pilot |
| 3–9 months | Extend the next third-party review to the gateway, key exchange and adapters | Closes barrier 7 |
| With FIPS submission | z/OS C library + COBOL binding + ICSF HMAC routing prototype; integration note for "second-layer PQ key wrap" | Entry point C |
| Not planned | Card authorisation, TN3270, field-level encryption, bulk data | — |

**Decisions needed from you:**

1. Does the no-AES policy extend to *key custody* (NAPQES keys stored under
   ICSF's AES master keys)? This determines whether entry point C can use
   the bank's HSMs.
2. Is a FrodoKEM-976 option acceptable alongside 640 (larger messages,
   slower key exchange), or should 976 replace 640 for regulated markets?
3. Should banking be a named vertical (alongside `insurance` and
   `legacy_shield` under `verticals/`), or stay a LegacyShield sub-segment?
   I recommend a sub-segment until the first pilot is signed.

---

## 11. Facts to re-check before external use

This study relies on knowledge up to mid-2026. Verify these before quoting
them:

- Exact PQC support in z16/z17 Crypto Express and ICSF (ML-KEM / ML-DSA
  levels, and whether z/OS System SSL / AT-TLS now offers hybrid ML-KEM key
  exchange). If AT-TLS already does hybrid PQC, the case for any tunnel on
  mainframe-originated links weakens further.
- ICSF HMAC callable service names and their FIPS 140-3 certificate scope.
- BSI TR-02102-1 current FrodoKEM recommendations, and ANSSI's current
  position on FrodoKEM and on hybrid requirements.
- Article numbers in the DORA ICT risk RTS (encryption and key management;
  physical security), and the dates in the EU PQC roadmap.
- PCI DSS v4.0.1 wording of "strong cryptography" and req. 12.3.3.
- Rust's s390x target status and the tooling for z/OS Container Extensions.
- Real ATM message sizes and rates for the target partner's protocol (the
  sizing in 7.2 assumes ≤ 255 B messages).
