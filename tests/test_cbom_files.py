"""CBOM file scanner: certificates, keys, containers. Private material must never leak."""

import base64
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.dirname(__file__))

from cbom_fixtures import (
    ec,
    ed25519,
    make_cert,
    openssh_private,
    openssh_public,
    p12,
    pem_cert,
    pem_private,
    pem_private_encrypted,
    rsa_key,
    sha1_cert_der,
)
from cryptography.hazmat.primitives import serialization

from cbom import cyclonedx
from cbom.cli import run_scan


def _by_type(result, t):
    return [a for a in result.assets if a.asset_type == t]


def _alg(result, name):
    return next((a for a in result.assets if a.asset_type == "algorithm" and a.algorithm == name), None)


class TestCertificates:
    def test_rsa_cert_and_sha1_signature(self, tmp_path):
        key = rsa_key(2048)
        (tmp_path / "server.cer").write_bytes(sha1_cert_der(key, "legacy.example"))
        r = run_scan([str(tmp_path)])
        certs = _by_type(r, "certificate")
        assert len(certs) == 1
        c = certs[0]
        assert c.name == "legacy.example"
        assert c.algorithm == "RSA" and c.param == "2048"
        assert c.metadata["signature_algorithm"].lower().startswith("sha1")
        # SHA-1 signature makes the whole certificate classically broken -> P0
        assert c.status == "classically-broken"
        assert c.risk.tier == "P0"
        rsa_alg = _alg(r, "RSA")
        assert rsa_alg.status == "shor-broken"
        # a certificate key authenticates: signature role, scored for forgery, never HNDL
        assert rsa_alg.primitive == "signature" and not rsa_alg.risk.hndl

    def test_ec_cert_long_lived_ca(self, tmp_path):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = make_cert(key, "Root CA", days=365 * 15, ca=True)
        (tmp_path / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.DER))
        r = run_scan([str(tmp_path)], crqc_year=2035)
        c = _by_type(r, "certificate")[0]
        assert c.algorithm == "ECDSA" and c.param == "P-256"
        assert c.metadata["is_ca"] is True
        assert c.risk.hndl is False  # signatures: forgery risk, not HNDL
        assert "beyond the assumed CRQC year" in c.risk.reason
        assert c.migration and "ML-DSA" in c.migration.target

    def test_same_cert_twice_is_deduplicated(self, tmp_path):
        pem = pem_cert(make_cert(rsa_key(), "dup.example"))
        (tmp_path / "a.pem").write_bytes(pem)
        (tmp_path / "b.pem").write_bytes(pem)
        r = run_scan([str(tmp_path)])
        certs = _by_type(r, "certificate")
        assert len(certs) == 1 and len(certs[0].locations) == 2


class TestKeys:
    def test_private_key_is_fingerprinted_not_stored(self, tmp_path):
        key = rsa_key(1024)
        pem = pem_private(key)
        (tmp_path / "id.key").write_bytes(pem)
        r = run_scan([str(tmp_path)])
        k = _by_type(r, "key")[0]
        assert k.metadata["kind"] == "private-key"
        assert k.param == "1024" and k.status == "deprecated"
        assert k.fingerprint.startswith("sha256:")
        bom = cyclonedx.dumps(r)
        body = b"".join(pem.splitlines()[1:-1]).decode()
        assert "-----BEGIN" not in bom
        assert body[:40] not in bom
        d = key.private_numbers().d
        assert str(d) not in bom and format(d, "x") not in bom

    def test_encrypted_key_reported_without_password(self, tmp_path):
        (tmp_path / "enc.pem").write_bytes(pem_private_encrypted(rsa_key()))
        r = run_scan([str(tmp_path)])
        k = _by_type(r, "key")[0]
        assert k.metadata.get("encrypted") is True
        assert k.status == "unknown" and k.risk.tier == "P2"

    def test_openssh_private_plain(self, tmp_path):
        key = ed25519.Ed25519PrivateKey.generate()
        (tmp_path / "id_ed25519").write_bytes(openssh_private(key))
        r = run_scan([str(tmp_path)])
        k = _by_type(r, "key")[0]
        assert k.algorithm == "Ed25519" and k.metadata["encrypted"] is False
        assert "-----BEGIN" not in cyclonedx.dumps(r)

    def test_openssh_private_encrypted_still_yields_algorithm(self, tmp_path):
        pytest.importorskip("bcrypt")  # needed only to *create* the encrypted fixture
        key = ed25519.Ed25519PrivateKey.generate()
        (tmp_path / "id_ed25519").write_bytes(openssh_private(key, pw=b"secret"))
        r = run_scan([str(tmp_path)])
        k = _by_type(r, "key")[0]
        assert k.algorithm == "Ed25519"
        assert k.metadata["encrypted"] is True
        assert k.fingerprint.startswith("SHA256:")

    def test_openssh_public_keys(self, tmp_path):
        rk = rsa_key(3072)
        line = openssh_public(rk) + b" user@host\n"
        (tmp_path / "authorized_keys").write_bytes(line + openssh_public(ec.generate_private_key(ec.SECP384R1())) + b"\n")
        r = run_scan([str(tmp_path)])
        keys = {(k.algorithm, k.param) for k in _by_type(r, "key")}
        assert ("RSA", "3072") in keys and ("ECDSA", "P-384") in keys

    def test_ssh_fingerprint_matches_openssh_format(self, tmp_path):
        import hashlib
        key = ed25519.Ed25519PrivateKey.generate()
        pub = openssh_public(key)
        (tmp_path / "k.pub").write_bytes(pub)
        r = run_scan([str(tmp_path)])
        blob = base64.b64decode(pub.split()[1])
        want = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        assert _by_type(r, "key")[0].fingerprint == want


class TestContainers:
    def test_pkcs12_unprotected(self, tmp_path):
        key = rsa_key()
        (tmp_path / "bundle.p12").write_bytes(p12(key, make_cert(key, "p12.example")))
        r = run_scan([str(tmp_path)])
        assert any(c.name == "p12.example" for c in _by_type(r, "certificate"))
        assert any(k.metadata.get("kind") == "private-key" for k in _by_type(r, "key"))

    def test_pkcs12_protected(self, tmp_path):
        key = rsa_key()
        (tmp_path / "bundle.pfx").write_bytes(p12(key, make_cert(key), pw=b"changeit"))
        r = run_scan([str(tmp_path)])
        k = _by_type(r, "key")[0]
        assert k.metadata["kind"] == "pkcs12" and k.metadata["encrypted"] is True

    def test_jks_magic(self, tmp_path):
        (tmp_path / "store.jks").write_bytes(b"\xfe\xed\xfe\xed" + b"\x00" * 64)
        r = run_scan([str(tmp_path)])
        assert _by_type(r, "key")[0].metadata["kind"] == "jks"

    def test_garbage_pem_does_not_crash(self, tmp_path):
        (tmp_path / "doc.md").write_text("-----BEGIN CERTIFICATE-----\nnotbase64!!\n-----END CERTIFICATE-----\n")
        r = run_scan([str(tmp_path)])
        assert not _by_type(r, "certificate")
        assert any("could not parse" in e for e in r.errors)
        json.loads(cyclonedx.dumps(r))
