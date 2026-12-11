"""CBOM catalog, HNDL scoring, migration mapping (incl. the no-AES rule)."""

import json
import os
import sys
from datetime import date

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from cbom import catalog, mapping, risk
from cbom.model import CryptoAsset, Location, ScanResult


class TestCatalog:
    @pytest.mark.parametrize("raw,name,param", [
        ("DESede", "3DES", None), ("des-ede3-cbc", "3DES", None), ("CALG_3DES", "3DES", None),
        ("aes-128-gcm", "AES-128", None), ("aes256-ctr", "AES-256", None), ("AES_128_GCM", "AES-128", None),
        ("HmacSHA1", "HMAC-SHA1", None), ("hmac-sha2-256-etm@openssh.com", "HMAC-SHA256", None),
        ("prime256v1", "ECDSA", "P-256"), ("ECDH_P384", "ECDH", "P-384"),
        ("arcfour", "RC4", None), ("Kyber768", "ML-KEM-768", None), ("frodokem1344shake", "FrodoKEM-1344", None),
        ("TLSv1.1", "TLS1.1", None), ("sha3_256", "SHA3-256", None),
    ])
    def test_aliases(self, raw, name, param):
        r = catalog.lookup(raw)
        assert r is not None and r.name == name and r.param == param

    def test_combined_signature_takes_worst(self):
        assert catalog.lookup("sha1WithRSAEncryption").status == "classically-broken"
        assert catalog.lookup("SHA256withECDSA").status == "shor-broken"

    def test_key_size_classification(self):
        assert catalog.lookup("RSA", "512").status == "classically-broken"
        assert catalog.lookup("RSA", "1024").status == "deprecated"
        assert catalog.lookup("RSA", "3072").status == "shor-broken"

    def test_unknown_returns_none(self):
        assert catalog.lookup("totally-made-up") is None

    @pytest.mark.parametrize("suite,kex,cipher,mac", [
        ("ECDHE-RSA-AES128-GCM-SHA256", "ECDH", "AES128-GCM", "AEAD"),
        ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RSA", "3DES-EDE-CBC", "HMAC-SHA1"),
        ("AES256-SHA", "RSA", "AES256", "HMAC-SHA1"),
        ("TLS_CHACHA20_POLY1305_SHA256", None, "CHACHA20-POLY1305", "AEAD"),
    ])
    def test_tls_suite_parsing(self, suite, kex, cipher, mac):
        p = catalog.parse_tls_cipher(suite)
        assert (p.kex, p.cipher, p.mac) == (kex, cipher, mac)
        assert catalog.lookup(p.cipher) is not None


def _asset(alg, where="src/a.py", **kw):
    r = ScanResult()
    r.add_algorithm(alg, Location(where, 1), "test", kw.pop("param", None))
    return r


class TestRisk:
    TODAY = date(2026, 12, 4)

    def test_mosca_margin_drives_hndl_score(self):
        r = _asset("ECDH")
        risk.assess(r, risk.Context(secrecy_years=25, exposure="internet"), 2035, self.TODAY)
        a = r.assets[0]
        assert a.risk.hndl and a.risk.tier == "P0"  # 25+3-9 = +19 years
        r2 = _asset("ECDH")
        risk.assess(r2, risk.Context(secrecy_years=1, migration_years=1, exposure="internal"), 2035, self.TODAY)
        assert r2.assets[0].risk.tier in ("P2", "P3")  # inside the window

    def test_signature_is_not_hndl(self):
        r = _asset("ECDSA")
        risk.assess(r, risk.Context(secrecy_years=50, exposure="internet"), 2035, self.TODAY)
        assert r.assets[0].risk.hndl is False and r.assets[0].risk.tier == "P2"

    def test_classically_broken_floor_ignores_exposure(self):
        r = _asset("MD5")
        risk.assess(r, risk.Context(exposure="internal"), 2035, self.TODAY)
        assert r.assets[0].risk.tier == "P0"

    def test_context_rules(self, tmp_path):
        ctx_file = tmp_path / "ctx.json"
        ctx_file.write_text(json.dumps({"defaults": {"secrecy_years": 2, "exposure": "internal"},
                                        "rules": [{"match": "*/payments/*", "secrecy_years": 30,
                                                   "exposure": "internet", "data_class": "cardholder"}]}))
        ctx = risk.Context.load(str(ctx_file))
        r = ScanResult()
        r.add_algorithm("X25519", Location("svc/web/a.py", 1), "t")
        r.add_algorithm("X25519", Location("svc/payments/b.py", 9), "t")
        risk.assess(r, ctx, 2035, self.TODAY)
        a = r.assets[0]
        assert a.risk.tier == "P0" and a.metadata["data_class"] == "cardholder"

    def test_hybrid_colocation_downgrades(self):
        r = ScanResult()
        r.add_algorithm("X25519", Location("src/kex.rs", 10), "t")
        r.add_algorithm("FrodoKEM-1344", Location("src/kex.rs", 11), "t")
        r.add_algorithm("X25519", Location("src/legacy.rs", 3), "t")
        risk.assess(r, risk.Context(), 2035, self.TODAY)
        x = next(a for a in r.assets if a.algorithm == "X25519")
        assert x.risk.hndl  # legacy.rs has no PQ partner
        r2 = ScanResult()
        r2.add_algorithm("X25519", Location("src/kex.rs", 10), "t")
        r2.add_algorithm("FrodoKEM-1344", Location("src/kex.rs", 11), "t")
        risk.assess(r2, risk.Context(), 2035, self.TODAY)
        mapping.apply(r2)
        x2 = next(a for a in r2.assets if a.algorithm == "X25519")
        assert x2.risk.tier == "P3" and not x2.risk.hndl
        assert "hybrid" in x2.migration.target


class TestMapping:
    ALL = ("DES", "3DES", "RC4", "AES", "AES-128", "AES-256", "MD5", "SHA-1", "HMAC-MD5", "RSA", "DH",
           "ECDH", "X25519", "ECDSA", "Ed25519", "DSA", "TLS1.0", "SSLv3", "ECB", "Blowfish")

    def _mapped(self, alg):
        r = _asset(alg)
        risk.assess(r, risk.Context(), 2035, date(2026, 12, 4))
        mapping.apply(r)
        return r.assets[0]

    @pytest.mark.parametrize("alg", ALL)
    def test_never_proposes_aes(self, alg):
        a = self._mapped(alg)
        if a.migration:
            assert "AES" not in a.migration.target

    def test_aes256_left_alone(self):
        assert self._mapped("AES-256").migration is None

    def test_targets(self):
        assert "LSK2" in self._mapped("ECDH").migration.target
        assert "NAPQES v8" in self._mapped("3DES").migration.target
        assert "SHA-256" in self._mapped("MD5").migration.target
        assert "ML-DSA" in self._mapped("ECDSA").migration.target
        assert "FIPS 140-3" in self._mapped("RC4").migration.caveat

    def test_policy_guard_raises(self, monkeypatch):
        from cbom.model import Migration
        monkeypatch.setattr(mapping, "migration_for", lambda a: Migration("AES-256-GCM", "x", "y"))
        r = ScanResult()
        r.add(CryptoAsset(asset_type="algorithm", name="x", scanner="t", locations=[Location("a")]))
        with pytest.raises(AssertionError):
            mapping.apply(r)
