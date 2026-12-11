"""Certificates and keys on disk.

Detects PEM blocks (certificates, CSRs, public/private keys), DER
certificates, PKCS#12 bundles, Java keystores and OpenSSH keys.

Private keys are loaded only long enough to derive the public key, so the
inventory records algorithm, size and a public-key fingerprint.  No private
material is stored.  Encrypted keys are reported as such, without guessing
passwords.  For OpenSSH private keys the public half is read from the
unencrypted header, so even encrypted keys yield their algorithm.
"""

from __future__ import annotations

import base64
import binascii
import re
import struct
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import (
    dh,
    dsa,
    ec,
    ed448,
    ed25519,
    rsa,
    x448,
    x25519,
)
from cryptography.hazmat.primitives.serialization import pkcs12

from .. import catalog
from ..model import CryptoAsset, Location, ScanResult, public_key_fingerprint

SCANNER = "files"

_PEM_RE = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]{3,40})-----\r?\n(.*?)-----END \1-----", re.DOTALL)
_SSH_PUB_RE = re.compile(
    rb"(?:^|\s)((?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp(?:256|384|521)|"
    rb"sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+AAAA[0-9A-Za-z+/]+=*)")
_DER_EXT = {".der", ".cer", ".crt", ".cert"}
_P12_EXT = {".p12", ".pfx"}
_JKS_MAGIC = {b"\xfe\xed\xfe\xed": "JKS", b"\xce\xce\xce\xce": "JCEKS"}


def scan_file(path: Path, data: bytes, binary: bool, result: ScanResult) -> None:
    ext = path.suffix.lower()
    if data[:4] in _JKS_MAGIC:
        _keystore(path, _JKS_MAGIC[data[:4]], result)
        return
    if ext in _P12_EXT:
        _pkcs12(path, data, result)
        return
    if not binary and b"-----BEGIN " in data:
        for m in _PEM_RE.finditer(data):
            line = data.count(b"\n", 0, m.start()) + 1
            _pem_block(path, line, m.group(1).decode(), m.group(0), result)
    if ext in _DER_EXT and data[:1] == b"\x30":
        try:
            cert = x509.load_der_x509_certificate(data)
        except ValueError:
            pass
        else:
            _certificate(cert, Location(str(path), None, "DER certificate"), result)
    if not binary and b"AAAA" in data and len(data) < 1_000_000:
        for m in _SSH_PUB_RE.finditer(data):
            line = data.count(b"\n", 0, m.start()) + 1
            _ssh_public(path, line, m.group(1), result)


# ── PEM ──────────────────────────────────────────────────────────────────
def _pem_block(path: Path, line: int, label: str, block: bytes, result: ScanResult) -> None:
    loc = Location(str(path), line, f"PEM {label}")
    try:
        if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
            blk = block.replace(b"TRUSTED CERTIFICATE", b"CERTIFICATE")
            _certificate(x509.load_pem_x509_certificate(blk), loc, result)
        elif label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
            blk = block.replace(b"NEW CERTIFICATE REQUEST", b"CERTIFICATE REQUEST")
            _csr(x509.load_pem_x509_csr(blk), loc, result)
        elif label in ("PUBLIC KEY", "RSA PUBLIC KEY"):
            _public_key(serialization.load_pem_public_key(block), loc, result, private=False)
        elif label == "OPENSSH PRIVATE KEY":
            _openssh_private(block, loc, result)
        elif label == "ENCRYPTED PRIVATE KEY" or b"Proc-Type: 4,ENCRYPTED" in block:
            _encrypted_key(label, loc, result)
        elif label in ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"):
            key = serialization.load_pem_private_key(block, password=None)
            pub = key.public_key()
            del key
            _public_key(pub, loc, result, private=True)
        elif label.startswith("PGP "):
            result.add(CryptoAsset(asset_type="key", name=f"OpenPGP {label[4:].lower()}",
                                   scanner=SCANNER, locations=[loc], confidence="medium",
                                   metadata={"kind": "openpgp"}))
    except (ValueError, TypeError) as e:
        # Not a parseable object (truncated sample, doc example ...). Note, don't fail.
        result.errors.append(f"{loc}: could not parse PEM {label}: {type(e).__name__}")


# ── public keys ──────────────────────────────────────────────────────────
def describe_public_key(pub) -> tuple[str, str | None]:
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", str(pub.key_size)
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ECDSA", catalog.norm_curve(pub.curve.name)
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", None
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", None
    if isinstance(pub, x25519.X25519PublicKey):
        return "X25519", None
    if isinstance(pub, x448.X448PublicKey):
        return "X448", None
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", str(pub.key_size)
    if isinstance(pub, dh.DHPublicKey):
        return "DH", str(pub.key_size)
    return type(pub).__name__.replace("PublicKey", "") or "unknown", None


def _spki(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def _public_key(pub, loc: Location, result: ScanResult, private: bool) -> CryptoAsset:
    alg, param = describe_public_key(pub)
    fp = public_key_fingerprint(_spki(pub))
    ref = result.add_algorithm(alg, loc, SCANNER, param)
    res = catalog.lookup(alg, param)
    kind = "private-key" if private else "public-key"
    asset = CryptoAsset(
        asset_type="key", name=f"{alg} {param or ''} {kind}".replace("  ", " ").strip(),
        scanner=SCANNER, primitive=res.info.primitive if res else "unknown",
        status=res.status if res else "unknown", algorithm=alg, param=param,
        fingerprint=fp, locations=[loc], related=[ref] if ref else [],
        metadata={"kind": kind},
    )
    return result.add(asset, dedupe_key=f"{kind}:{fp}")


def _encrypted_key(label: str, loc: Location, result: ScanResult) -> None:
    result.add(CryptoAsset(
        asset_type="key", name="encrypted private key", scanner=SCANNER, status="unknown",
        locations=[loc], confidence="medium",
        metadata={"kind": "private-key", "encrypted": True, "pem_label": label,
                  "note": "Password-protected; algorithm not determined without the password."}))


# ── certificates ─────────────────────────────────────────────────────────
def _sig_role(alg: str) -> str | None:
    """Certificate and SSH keys authenticate: RSA/DSA there is a signature key."""
    return "signature" if alg in ("RSA", "DSA") else None



def _sig_name(cert) -> tuple[str, catalog.Resolved | None]:
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", None) or oid.dotted_string
    try:
        h = cert.signature_hash_algorithm
        hname = h.name if h else None
    except UnsupportedAlgorithm:
        hname = None
    pub_alg = None
    lname = name.lower()
    if "rsa" in lname:
        pub_alg = "rsa"
    elif "ecdsa" in lname:
        pub_alg = "ecdsa"
    elif "dsa" in lname:
        pub_alg = "dsa"
    if pub_alg and hname:
        return name, catalog.combined_signature(pub_alg, hname)
    return name, catalog.lookup(name)


def _certificate(cert: x509.Certificate, loc: Location, result: ScanResult) -> CryptoAsset:
    try:
        pub = cert.public_key()
        key_alg, key_param = describe_public_key(pub)
        fp = public_key_fingerprint(_spki(pub))
    except (UnsupportedAlgorithm, ValueError):  # unsupported key type (e.g. PQ OIDs unknown to this cryptography build)
        oid = cert.public_key_algorithm_oid.dotted_string
        info = catalog.from_oid(oid)
        key_alg, key_param, fp = (info.name if info else oid), None, None
    sig_name, sig_res = _sig_name(cert)
    key_ref = result.add_algorithm(key_alg, loc, SCANNER, key_param, primitive=_sig_role(key_alg))
    sig_ref = result.add_algorithm(sig_name, loc, SCANNER, resolved=sig_res) if sig_res else None
    key_res = catalog.lookup(key_alg, key_param)

    not_after = _utc(cert, "not_valid_after")
    not_before = _utc(cert, "not_valid_before")
    is_ca = False
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        pass
    subject = _rfc4514(cert.subject)
    status = catalog.worst(key_res.status if key_res else "unknown",
                           sig_res.status if sig_res else None)
    meta = {
        "kind": "x509",
        "subject": subject,
        "issuer": _rfc4514(cert.issuer),
        "serial": format(cert.serial_number, "x"),
        "not_valid_before": not_before.isoformat(),
        "not_valid_after": not_after.isoformat(),
        "expired": not_after < datetime.now(UTC),
        "is_ca": is_ca,
        "self_signed": cert.issuer == cert.subject,
        "signature_algorithm": sig_name,
        "public_key_algorithm": key_alg,
        "public_key_param": key_param,
        "signature_algorithm_ref": sig_ref,
        "public_key_ref": key_ref,
    }
    asset = CryptoAsset(
        asset_type="certificate", name=_cn(cert) or subject or "certificate", scanner=SCANNER,
        primitive="signature", status=status, algorithm=key_alg, param=key_param,
        fingerprint=fp, locations=[loc], related=[r for r in (key_ref, sig_ref) if r],
        metadata=meta,
    )
    return result.add(asset, dedupe_key="cert:" + _cert_id(cert))


def _sha256():
    from cryptography.hazmat.primitives import hashes
    return hashes.SHA256()


def _cert_id(cert: x509.Certificate) -> str:
    return cert.fingerprint(_sha256()).hex()


def _utc(cert, attr: str) -> datetime:
    v = getattr(cert, attr + "_utc", None)
    if v is None:
        v = getattr(cert, attr).replace(tzinfo=UTC)
    return v


def _rfc4514(name: x509.Name) -> str:
    try:
        return name.rfc4514_string()
    except (ValueError, TypeError):
        return ""


def _cn(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None


def _csr(csr: x509.CertificateSigningRequest, loc: Location, result: ScanResult) -> None:
    asset = _public_key(csr.public_key(), loc, result, private=False)
    asset.metadata["kind"] = "csr-public-key"
    asset.metadata["subject"] = _rfc4514(csr.subject)


# ── PKCS#12 / keystores ──────────────────────────────────────────────────
def _pkcs12(path: Path, data: bytes, result: ScanResult) -> None:
    loc = Location(str(path), None, "PKCS#12")
    for pw in (None, b""):
        try:
            key, cert, extra = pkcs12.load_key_and_certificates(data, pw)
        except (ValueError, TypeError):
            continue
        if key is not None:
            pub = key.public_key()
            del key
            _public_key(pub, loc, result, private=True)
        for c in [cert, *(extra or [])]:
            if c is not None:
                _certificate(c, loc, result)
        return
    result.add(CryptoAsset(
        asset_type="key", name=f"PKCS#12 container {path.name}", scanner=SCANNER,
        status="unknown", locations=[loc], confidence="medium",
        metadata={"kind": "pkcs12", "encrypted": True,
                  "note": "Password-protected; contents need review with the owner."}))


def _keystore(path: Path, kind: str, result: ScanResult) -> None:
    result.add(CryptoAsset(
        asset_type="key", name=f"{kind} keystore {path.name}", scanner=SCANNER,
        status="unknown", locations=[Location(str(path), None, kind)], confidence="medium",
        metadata={"kind": kind.lower(),
                  "note": "Java keystore found; list entries with `keytool -list -v`."}))


# ── OpenSSH ──────────────────────────────────────────────────────────────
def _read_str(buf: bytes, off: int) -> tuple[bytes, int]:
    (n,) = struct.unpack(">I", buf[off:off + 4])
    return buf[off + 4:off + 4 + n], off + 4 + n


def _ssh_key_blob_info(blob: bytes) -> tuple[str, str | None]:
    """Algorithm and size from an SSH public key blob (RFC 4253 encoding)."""
    ktype, off = _read_str(blob, 0)
    kt = ktype.decode(errors="replace")
    if kt == "ssh-rsa":
        _e, off = _read_str(blob, off)
        n, off = _read_str(blob, off)
        return "RSA", str(int.from_bytes(n, "big").bit_length())
    if kt == "ssh-dss":
        p, off = _read_str(blob, off)
        return "DSA", str(int.from_bytes(p, "big").bit_length())
    if kt.startswith(("ecdsa-sha2-", "sk-ecdsa-sha2-")):
        return "ECDSA", catalog.norm_curve(kt.split("-")[-1].split("@")[0])
    if "ed25519" in kt:
        return "Ed25519", None
    if "ed448" in kt:
        return "Ed448", None
    return kt, None


def _ssh_fingerprint(blob: bytes) -> str:
    import hashlib
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _ssh_asset(blob: bytes, loc: Location, kind: str, result: ScanResult,
               extra: dict | None = None) -> None:
    alg, param = _ssh_key_blob_info(blob)
    ref = result.add_algorithm(alg, loc, SCANNER, param, primitive=_sig_role(alg))
    res = catalog.lookup(alg, param)
    fp = _ssh_fingerprint(blob)
    meta = {"kind": kind, "format": "openssh"}
    meta.update(extra or {})
    result.add(CryptoAsset(
        asset_type="key", name=f"SSH {alg} {param or ''} {kind}".replace("  ", " ").strip(),
        scanner=SCANNER, primitive=res.info.primitive if res else "unknown",
        status=res.status if res else "unknown", algorithm=alg, param=param, fingerprint=fp,
        locations=[loc], related=[ref] if ref else [], metadata=meta),
        dedupe_key=f"{kind}:{fp}")


def _ssh_public(path: Path, line: int, text: bytes, result: ScanResult) -> None:
    try:
        b64 = text.split()[1]
        blob = base64.b64decode(b64)
        _ssh_key_blob_info(blob)
    except (ValueError, IndexError, struct.error, binascii.Error):
        return
    _ssh_asset(blob, Location(str(path), line, "OpenSSH public key"), "public-key", result)


def _openssh_private(block: bytes, loc: Location, result: ScanResult) -> None:
    body = b"".join(block.splitlines()[1:-1])
    raw = base64.b64decode(body)
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        raise ValueError("not openssh-key-v1")
    off = len(magic)
    cipher, off = _read_str(raw, off)
    _kdf, off = _read_str(raw, off)
    _kdfopts, off = _read_str(raw, off)
    (nkeys,) = struct.unpack(">I", raw[off:off + 4])
    off += 4
    for _ in range(nkeys):
        pub, off = _read_str(raw, off)
        _ssh_asset(pub, loc, "private-key", result,
                   {"encrypted": cipher != b"none", "cipher": cipher.decode(errors="replace")})
