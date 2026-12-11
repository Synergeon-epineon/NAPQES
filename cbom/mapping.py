"""Map each at-risk asset to a replacement.

Targets follow the NAPQES product line where one exists, and name the
standards path otherwise:

* Key establishment (RSA key transport, DH, ECDH, X25519, TLS/SSH key
  exchange): **LSK2 hybrid**, i.e. FrodoKEM-1344 + X25519 + PSK, as
  implemented in ``rust/src/kem_exchange.rs`` (LegacyShield gateway).
* Message / frame encryption with legacy ciphers: **NAPQES v8**.
* Bulk data: **ChaCha20-Poly1305** under a NAPQES-wrapped data key.
* Hashes: SHA-256 / SHA-3.  Signatures: ML-DSA or SLH-DSA (standard PQC; not a
  NAPQES product).

Project policy: AES is never proposed as a target.  An AES-256 finding is
reported as quantum-adequate and left alone.

Caveats are carried on every mapping so the report does not overclaim.
"""

from __future__ import annotations

from .model import CryptoAsset, Migration, ScanResult

FIPS_CAVEAT = "NAPQES is not FIPS 140-3 validated; check regulatory fit before deployment."
LSK2_CAVEAT = ("LSK2 (Rust gateway) uses FrodoKEM-1344; the Python hybrid API still uses "
               "FrodoKEM-640 without a suite id. " + FIPS_CAVEAT)

KEX = Migration(
    target="Hybrid PQ key establishment: LSK2 (FrodoKEM-1344 + X25519 + PSK)",
    product="NAPQES LegacyShield (LSK2)",
    rationale="Replaces Shor-vulnerable key agreement with a hybrid of an unstructured-lattice KEM "
              "and X25519, so recorded traffic stays confidential after a CRQC.",
    caveat=LSK2_CAVEAT)
TLS = Migration(
    target="Terminate behind LSK2 tunnel, or enable a hybrid PQ TLS 1.3 group (e.g. X25519MLKEM768) "
           "and disable TLS < 1.2 / static-RSA suites",
    product="NAPQES LegacyShield (LSK2) / standards TLS",
    rationale="TLS key exchange is the main HNDL surface: sessions captured today are decryptable later.",
    caveat=LSK2_CAVEAT + " ML-KEM is a structured lattice; see the NAPQES lattice statement (Dec 2026).")
SSH = Migration(
    target="Offer and prefer mlkem768x25519-sha256 or sntrup761x25519-sha512 kex; remove legacy "
           "kex/ciphers/MACs",
    product="OpenSSH configuration (standards path)",
    rationale="SSH sessions recorded today are exposed if only classical key exchange is negotiated.",
    caveat="Clients choose the kex order; verify client configurations too.")
MSG = Migration(
    target="NAPQES v8 (HMAC-SHA256 based AEAD) for messages / frames; ChaCha20-Poly1305 for bulk data",
    product="NAPQES v8",
    rationale="Replaces legacy or Grover-weakened symmetric encryption with 256-bit-key constructions.",
    caveat=FIPS_CAVEAT)
HASH = Migration(
    target="SHA-256 / SHA-384 or SHA3-256", product="standard",
    rationale="Collision-resistant hash with adequate quantum margin.")
MAC = Migration(
    target="HMAC-SHA256", product="standard (used inside NAPQES v8)",
    rationale="Removes the weak hash from the MAC construction.")
SIG = Migration(
    target="ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); hybrid certificates during transition",
    product="standard PQC (not a NAPQES product)",
    rationale="Classical signatures become forgeable once a CRQC exists; long-lived roots first.",
    caveat="PQ certificate support in client stacks is still uneven; plan a hybrid/dual-chain phase.")
PROTO = Migration(
    target="Disable SSLv3 / TLS 1.0 / TLS 1.1; require TLS 1.2+ (prefer 1.3)", product="configuration",
    rationale="Legacy protocol versions are deprecated (RFC 8996).")
ECB = Migration(
    target="Authenticated mode: NAPQES v8 or ChaCha20-Poly1305", product="NAPQES v8",
    rationale="ECB leaks plaintext patterns.", caveat=FIPS_CAVEAT)
LIB = Migration(
    target="Upgrade to a maintained release or replace the library", product="dependency update",
    rationale="Legacy crypto library version with known issues or no upstream support.")
HYBRID = Migration(
    target="No replacement if hybrid: confirm the classical and PQ shared secrets both feed the KDF",
    product="verification",
    rationale="A classical algorithm inside a correctly combined hybrid is acceptable.")
REVIEW = Migration(
    target="Manual review with the asset owner", product="-",
    rationale="Contents or algorithm could not be determined automatically.")

_SYMMETRIC_LEGACY = {"DES", "3DES", "RC4", "RC2", "Blowfish", "IDEA", "AES", "AES-128", "Camellia-128"}
_HASHES = {"MD4", "MD5", "SHA-1", "RIPEMD-160"}
_MACS = {"HMAC-MD5", "HMAC-SHA1", "UMAC-64"}
_PROTOS = {"SSLv2", "SSLv3", "TLS1.0", "TLS1.1"}
_SIGS = {"DSA", "ECDSA", "Ed25519", "Ed448"}
_KEX = {"DH", "ECDH", "X25519", "X448"}


def migration_for(asset: CryptoAsset) -> Migration | None:
    if asset.risk and asset.risk.tier == "OK":
        return None
    t, alg = asset.asset_type, asset.algorithm or ""
    if t == "library":
        return LIB if asset.status == "deprecated" else None
    if t == "protocol":
        return SSH if asset.metadata.get("protocol") == "ssh" else TLS
    if asset.status == "unknown":
        return REVIEW
    if asset.metadata.get("hybrid_locations") and asset.risk and not asset.risk.hndl:
        return HYBRID
    if t == "certificate":
        return SIG
    if alg in _PROTOS:
        return PROTO
    if alg == "ECB":
        return ECB
    if alg in _HASHES:
        return HASH
    if alg in _MACS:
        return MAC
    if alg in _SYMMETRIC_LEGACY:
        return MSG
    if alg in _KEX:
        return KEX
    if alg == "RSA":
        # keys and generic RSA usage may do key transport: offer both paths
        return Migration(target=KEX.target + "; signatures: ML-DSA / SLH-DSA",
                         product=KEX.product, rationale=KEX.rationale + " " + SIG.rationale,
                         caveat=KEX.caveat)
    if alg in _SIGS or asset.primitive == "signature" or "with" in alg:
        if any(h in alg for h in ("MD5", "SHA-1")):
            return Migration(target="Re-sign with SHA-256+ now; then " + SIG.target,
                             product=SIG.product, rationale="Weak hash in signature. " + SIG.rationale,
                             caveat=SIG.caveat)
        return SIG
    if asset.primitive in ("key-agree", "kem", "pke"):
        return KEX
    return None


def apply(result: ScanResult) -> None:
    for a in result.assets:
        m = migration_for(a)
        if m is not None and "AES" in m.target:
            raise AssertionError(f"policy violation: AES proposed as target for {a.name}")
        a.migration = m
