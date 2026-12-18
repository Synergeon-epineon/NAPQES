# NAPQES CBOM & Discovery

Status: v0.1, December 2026. Code in [`cbom/`](../cbom/), tests in `tests/test_cbom_*.py`.

## Purpose

Before an organisation deploys post-quantum cryptography, it needs to know
what cryptography it already runs, and which of it to migrate first. This
module answers both questions:

1. **Discovery.** Inventory algorithms, keys, certificates, protocol
   endpoints and crypto libraries across file systems, source code,
   configuration, dependency manifests, binaries, and live TLS/SSH endpoints.
2. **Prioritisation.** Score every asset for Harvest-Now-Decrypt-Later (HNDL)
   exposure using Mosca's inequality and the client's own data-retention and
   exposure context. Group assets into migration waves (P0-P3).
3. **Mapping.** Name a replacement for each at-risk asset: NAPQES products
   where they apply (LSK2, NAPQES v8), and the standards path otherwise.
4. **Evidence.** Emit a CycloneDX 1.6 CBOM that other tooling can import
   (e.g. Dependency-Track), plus a Markdown/HTML report and a local dashboard.

It supports the annual cryptographic inventory required by PCI DSS 4.0
requirement 12.3.3, and the inventory step of the EU PQC migration roadmap
(see [NAPQES_BANKING_MAINFRAME_STUDY.md](NAPQES_BANKING_MAINFRAME_STUDY.md)).

## Quick start

```bash
pip install -r requirements.txt      # cryptography, fastapi, uvicorn (already required)

# Inventory a source tree and two endpoints, with business context
python -m cbom scan --path /srv/app --path /etc \
    --tls www.bank.example:443 --ssh jump.bank.example:22 --tls-enum \
    --context context.json --crqc-year 2035 \
    --out cbom.cdx.json --report report.html

# Re-render a report, or browse the CBOM
python -m cbom report --in cbom.cdx.json --out report.md
python -m cbom serve  --in cbom.cdx.json          # http://127.0.0.1:8020

# CI gate: exit code 2 if anything is P0
python -m cbom scan --path . --out cbom.cdx.json --fail-on P0
```

Useful options: `--exclude GLOB` (repeatable; `.git`, `node_modules`, `.venv`,
`target` and similar are excluded by default), `--rules extra.json` (custom
code rules), `--max-mb` (file size cap, default 64), `--timeout` (network),
`-v` (list parse/probe notes).

> **Authorisation.** Network probes contact only the hosts named with
> `--tls` / `--ssh`. There is no range or port sweeping. Scan only systems
> covered by the engagement's written authorisation.

## What each scanner finds

| Scanner | Sources | Output |
|---|---|---|
| **files** | PEM (certificates, CSRs, public/private keys), DER certificates, PKCS#12, JKS/JCEKS, OpenSSH public and private keys, OpenPGP blocks | certificate and key assets; key algorithm and size; signature algorithm; validity; CA flag |
| **code** | Python, Java/Kotlin, C/C++ (OpenSSL, Windows CNG and CryptoAPI), C#/.NET, Go, JS/TS, Rust; PQ algorithm names in any of them | algorithm assets with file:line evidence |
| **code (configs)** | nginx / Apache TLS directives, `sshd_config` / `ssh_config`, `openssl.cnf`, Java `java.security` | legacy protocol versions, cipher suites, SSH kex/cipher/MAC lists, missing `jdk.tls.disabledAlgorithms` entries |
| **deps** | requirements*.txt, poetry/uv/Pipfile locks, Cargo.lock, package(-lock).json, pom.xml, build.gradle, go.mod, packages.config, *.csproj | library assets with purl and version; legacy-version flags; algorithms implemented by single-purpose packages |
| **deps (binaries)** | ELF / PE / Mach-O / static libraries | embedded OpenSSL/LibreSSL/mbed TLS/wolfSSL versions; constant tables (AES S-box, SHA-256/512 K, MD5 T, SHA-1 IV, Blowfish P, Keccak RC, P-256 prime, ChaCha constant); crypto API symbol names |
| **network** | TLS endpoints | negotiated version and suite, certificate chain, optional legacy enumeration (TLS 1.0/1.1, static RSA, 3DES, RC4, NULL, EXPORT, anonymous DH) |
| **network** | SSH endpoints | banner, offered kex / host-key / cipher / MAC lists, whether a PQ hybrid kex is offered |

**Private keys are never stored.** A private key is loaded only to derive
its public key. The inventory records algorithm, size and a SHA-256
fingerprint of the public key (OpenSSH-style `SHA256:` for SSH keys). A test
checks that no PEM armour or private-key bytes reach the CBOM.

### Suppressing findings

Add `cbom:ignore` to a source line to skip it, or `cbom:ignore-file` in the
first 4 KB of a file to skip the whole file (used by the scanner's own rule
table and its deliberate legacy TLS probes).

### Custom rules

Clients often wrap crypto in in-house libraries (for example COBOL `CALL`s
to an HSM module). Add rules without changing code:

```json
[{"id": "cobol-des", "ext": [".cbl", ".cob"], "hint": "DESENC",
  "regex": "CALL 'DESENC'", "algorithm": "DES"}]
```

`algorithm` may contain `{1}` for the first capture group; `param` (key size
or curve) is optional.

## Quantum status

Every algorithm resolves to one catalog entry ([`cbom/catalog.py`](../cbom/catalog.py)),
whatever its spelling (`DESede`, `des-ede3-cbc`, `CALG_3DES`, `3des-cbc` all
become 3DES).

| Status | Meaning | Examples |
|---|---|---|
| `classically-broken` | insecure today | MD5, SHA-1 signatures, DES, RC4, ECB mode, SSLv3, RSA < 1024 |
| `deprecated` | disallowed / end-of-life | 3DES, RSA/DH 1024-2047, DSA, TLS 1.0/1.1, HMAC-SHA1, EOL libraries |
| `shor-broken` | broken by a CRQC | RSA, DH, ECDH, ECDSA, EdDSA, X25519 |
| `grover-weakened` | security halved by Grover | AES-128, AES of unknown size |
| `pq-adequate` | believed quantum-safe | AES-256, ChaCha20-Poly1305, SHA-256+, HMAC-SHA256, FrodoKEM, ML-KEM, ML-DSA, SLH-DSA, hybrids |
| `unknown` | needs review | encrypted containers, unparseable keys |

Context changes the role: RSA inside a certificate or SSH key is recorded as
a **signature** key (forgery risk), while RSA in code or a bare key file is
treated as possible key transport (HNDL).

## HNDL scoring

Mosca: data is already at risk when **x + y > z**, where x = years the data
must remain confidential, y = migration time in years, and z = years until a
cryptographically relevant quantum computer (default CRQC year 2035,
`--crqc-year`).

| Situation | Score (before exposure weight) |
|---|---|
| classically broken | 95 (floor P0) |
| deprecated | 75 (floor P1) |
| Shor-vulnerable, confidentiality role (key exchange, key transport, TLS/SSH endpoint) | 50 + 5 × (x + y − z), clamped to 20-95, never below P3: **HNDL** |
| Shor-vulnerable, authentication role (signatures, certificates) | 40; +25 if valid beyond the CRQC year; +15 for CA certificates. Not HNDL: a signature cannot be forged retroactively |
| Grover-weakened | 25 (40 if x ≥ 20) |
| unknown | 45 (floor P2) |
| quantum-adequate / informational | 5 |

Exposure weights: internet 1.0, partner 0.9, unknown 0.85, internal 0.75.
Tiers: **P0** ≥ 80 act now, **P1** ≥ 60 within 12 months, **P2** ≥ 40
migration plan, **P3** ≥ 20 monitor, **OK** below.

**Hybrid rule.** A Shor-vulnerable key agreement seen only in files that also
use a PQ KEM (e.g. X25519 next to FrodoKEM) is most likely the classical half
of a hybrid. It is scored P3 with the advice "verify both secrets feed the
KDF", not HNDL.

### Context file

```json
{
  "defaults": {"secrecy_years": 10, "migration_years": 3, "exposure": "internal"},
  "rules": [
    {"match": "*/payments/*",           "secrecy_years": 25, "exposure": "partner",  "data_class": "cardholder"},
    {"match": "tls://*.bank.example:*", "secrecy_years": 7,  "exposure": "internet", "data_class": "customer-pii"}
  ]
}
```

`match` is a glob over the location (file path with forward slashes, or
`tls://host:port` / `ssh://host:port`). The first matching rule wins. An
asset seen in several places takes its worst context.

## Migration mapping

| Finding | Recommended replacement | Product |
|---|---|---|
| RSA key transport, DH, ECDH, X25519 | Hybrid key establishment **LSK2**: FrodoKEM-1344 + X25519 + PSK | NAPQES LegacyShield |
| TLS endpoint | Terminate behind LSK2, or enable a hybrid PQ TLS 1.3 group; drop TLS < 1.2 and static-RSA suites | LegacyShield / standards TLS |
| SSH endpoint | Offer and prefer `mlkem768x25519-sha256` or `sntrup761x25519-sha512`; remove legacy algorithms | OpenSSH configuration |
| 3DES, RC4, DES, Blowfish, AES-128 (messages / frames) | **NAPQES v8**; ChaCha20-Poly1305 for bulk data | NAPQES v8 |
| ECB mode | NAPQES v8 or ChaCha20-Poly1305 | NAPQES v8 |
| MD5, SHA-1 | SHA-256 / SHA-384 / SHA3-256 | standard |
| HMAC-MD5, HMAC-SHA1 | HMAC-SHA256 | standard |
| Signatures, certificates | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), hybrid chains during transition | standard PQC (not a NAPQES product) |
| Legacy protocol versions | TLS 1.2+ (prefer 1.3) | configuration |
| Legacy libraries | maintained release or replacement | dependency update |

AES is never proposed as a target. AES-256 findings are reported as
quantum-adequate and left alone. The rule is enforced in code
(`mapping.apply` raises if a target mentions AES) and by tests.

Each recommendation carries its caveats into the report, notably: NAPQES is
not FIPS 140-3 validated; LSK2 (Rust gateway) uses FrodoKEM-1344 while the
Python hybrid API still uses FrodoKEM-640; ML-KEM is a structured lattice
(see [NAPQES_STATEMENT_LATTICE_CRYPTANALYSIS_2026-12.md](NAPQES_STATEMENT_LATTICE_CRYPTANALYSIS_2026-12.md)).

## CycloneDX output

- Algorithms, certificates, keys and protocols are `cryptographic-asset`
  components with `cryptoProperties` (`algorithmProperties`,
  `certificateProperties`, `relatedCryptoMaterialProperties`,
  `protocolProperties`). Libraries are `library` components with a purl.
- Every sighting is an `evidence.occurrences` entry (location, line, context).
- `dependencies` link certificates and protocols to their algorithms
  (`dependsOn`) and libraries to the algorithms they implement (`provides`).
- Risk and mapping travel as `napqes:*` properties (`napqes:hndl:score`,
  `napqes:hndl:tier`, `napqes:migration:target`, ...), so `report` and
  `serve` work from a saved CBOM without rescanning.
- Output validates against the official `bom-1.6.schema.json`. The test
  runs when `CYCLONEDX_16_SCHEMA` points at the schema file, with
  `spdx.schema.json` and `jsf-0.82.schema.json` next to it.

## Limits

- **TLS 1.3 group.** Python's `ssl` module does not expose the negotiated key
  exchange group (where `SSLSocket.group()` exists it is used). Otherwise
  classical (EC)DHE is assumed and marked low confidence, so a server that
  already negotiates a hybrid PQ group may be over-reported. Confirm with
  `openssl s_client -groups X25519MLKEM768`.
- **Legacy enumeration depends on the local OpenSSL.** Options the local build
  cannot offer (e.g. RC4, EXPORT) are reported as `untestable`, not
  `refused`. A server that only speaks legacy suites is still inventoried,
  through a permissive retry flagged `legacy_client_required`.
- **Binary constants** prove an implementation is present, not that it is
  used (medium/low confidence). Compressed archives (JAR, ZIP) are not unpacked.
- **Encrypted PKCS#12 and Java keystores** are reported as containers for
  review. No password guessing.
- **Code rules are pattern-based.** They catch direct API use; crypto selected
  through runtime configuration or reflection needs the config scanners, a
  custom rule, or manual review.
- **Library advisories** are a curated list, not a vulnerability feed. Pair
  the CBOM with a CVE scanner for full coverage.

## Tests

```bash
pytest tests/test_cbom_*.py -v
CYCLONEDX_16_SCHEMA=/path/to/bom-1.6.schema.json pytest tests/test_cbom_network_bom.py -k schema
```

All key material in the tests is generated at run time, so nothing secret
is committed and the gitleaks CI job stays green. Network tests run only
against local servers started by the tests.
