"""CBOM network probes (local servers only), CycloneDX output, report, dashboard, CLI."""

import json
import os
import socket
import ssl
import struct
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.dirname(__file__))

from cbom_fixtures import make_cert, pem_cert, pem_private, rsa_key

from cbom import cyclonedx, report
from cbom.cli import main, run_scan
from cbom.scanners import network


# ── local servers ────────────────────────────────────────────────────────
def _tls_server(tmp_path, ciphers=None, max_version=None):
    key = rsa_key(2048)
    (tmp_path / "srv.crt").write_bytes(pem_cert(make_cert(key, "localhost")))
    (tmp_path / "srv.key").write_bytes(pem_private(key))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "srv.crt", tmp_path / "srv.key")
    if max_version:
        ctx.maximum_version = max_version
    if ciphers:
        ctx.set_ciphers(ciphers)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    sock.settimeout(10)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.settimeout(2)
                    try:
                        s.recv(1)
                    except OSError:
                        pass
            except (ssl.SSLError, OSError):
                pass

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return sock, stop


def _kexinit_payload(kex, hostkey, ciphers, macs):
    def nl(items):
        b = ",".join(items).encode()
        return struct.pack(">I", len(b)) + b
    return (bytes([20]) + b"\x11" * 16 + nl(kex) + nl(hostkey) + nl(ciphers) + nl(ciphers)
            + nl(macs) + nl(macs) + nl(["none"]) + nl(["none"]) + nl([]) + nl([]) + b"\x00" + b"\x00" * 4)


def _ssh_server(payload, preamble=b""):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    sock.settimeout(10)

    def run():
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        with conn:
            conn.sendall(preamble + b"SSH-2.0-TestSSH_1.0\r\n")
            pad = 4
            body = bytes([pad]) + payload + b"\x00" * pad
            conn.sendall(struct.pack(">I", len(body)) + body)
            try:
                conn.recv(100)
            except OSError:
                pass

    threading.Thread(target=run, daemon=True).start()
    return sock


class TestTls:
    def test_tls13_handshake_and_cert(self, tmp_path):
        sock, stop = _tls_server(tmp_path)
        try:
            port = sock.getsockname()[1]
            r = run_scan(tls=[f"127.0.0.1:{port}"])
        finally:
            stop.set()
            sock.close()
        proto = next(a for a in r.assets if a.asset_type == "protocol")
        assert proto.metadata["version"] in ("TLSv1.3", "TLSv1.2")
        assert proto.metadata["kex_status"] in ("shor-broken", "pq-adequate")
        cert = next(a for a in r.assets if a.asset_type == "certificate")
        assert cert.name == "localhost" and cert.algorithm == "RSA"
        assert cert.bom_ref in proto.related
        assert proto.migration is not None

    def test_tls12_static_rsa_suite_detected(self, tmp_path):
        try:
            sock, stop = _tls_server(tmp_path, ciphers="AES128-SHA:@SECLEVEL=0",
                                     max_version=ssl.TLSVersion.TLSv1_2)
        except ssl.SSLError:
            pytest.skip("local OpenSSL cannot offer a static-RSA suite")
        try:
            r = run_scan(tls=[f"127.0.0.1:{sock.getsockname()[1]}"], tls_enum=True)
        finally:
            stop.set()
            sock.close()
        if any("legacy retry" in e for e in r.errors):
            pytest.skip("local OpenSSL cannot negotiate static RSA at all: " + "; ".join(r.errors))
        proto = next(a for a in r.assets if a.asset_type == "protocol")
        assert proto.metadata["kex"] == "RSA"
        assert proto.metadata["legacy_client_required"] is True
        assert proto.risk.hndl
        assert proto.metadata["legacy_options"].get("static-RSA key exchange") in ("accepted", "untestable")

    def test_unreachable_target_is_an_error_not_a_crash(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = run_scan(tls=[f"127.0.0.1:{port}"], timeout=1)
        assert not [a for a in r.assets if a.asset_type == "protocol"]
        assert r.errors


class TestSsh:
    def test_parse_kexinit(self):
        kx = network.parse_kexinit(_kexinit_payload(["curve25519-sha256"], ["ssh-ed25519"],
                                                    ["aes256-gcm@openssh.com"], ["hmac-sha2-256"]))
        assert kx["kex"] == ["curve25519-sha256"] and kx["mac_s2c"] == ["hmac-sha2-256"]
        with pytest.raises(ValueError):
            network.parse_kexinit(b"\x15" + b"\x00" * 40)

    def test_live_probe_classical_and_legacy(self):
        payload = _kexinit_payload(["curve25519-sha256", "diffie-hellman-group1-sha1", "ext-info-s"],
                                   ["rsa-sha2-512", "ssh-dss"], ["aes128-ctr", "3des-cbc"],
                                   ["hmac-sha1", "umac-128-etm@openssh.com"])
        srv = _ssh_server(payload, preamble=b"Welcome banner line\r\n")
        try:
            r = run_scan(ssh=[f"127.0.0.1:{srv.getsockname()[1]}"])
        finally:
            srv.close()
        p = next(a for a in r.assets if a.asset_type == "protocol")
        assert p.metadata["banner"] == "SSH-2.0-TestSSH_1.0"
        assert p.metadata["pq_kex_offered"] == []
        assert "cipher:3des-cbc" in p.metadata["legacy_offered"]
        assert p.risk.tier in ("P0", "P1")
        assert "mlkem768x25519" in p.migration.target

    def test_live_probe_pq_kex(self):
        payload = _kexinit_payload(["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519"],
                                   ["chacha20-poly1305@openssh.com"], ["hmac-sha2-256-etm@openssh.com"])
        srv = _ssh_server(payload)
        try:
            r = run_scan(ssh=[f"127.0.0.1:{srv.getsockname()[1]}"])
        finally:
            srv.close()
        p = next(a for a in r.assets if a.asset_type == "protocol")
        assert p.metadata["kex_status"] == "pq-adequate"
        assert not p.risk.hndl


# ── CycloneDX / report / dashboard / CLI ─────────────────────────────────
@pytest.fixture
def sample(tmp_path):
    key = rsa_key(2048)
    (tmp_path / "c.pem").write_bytes(pem_cert(make_cert(key, "svc.example")))
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'')\nhashlib.sha256(b'')\n")
    (tmp_path / "requirements.txt").write_text("pycrypto==2.6.1\n")
    return tmp_path


class TestCycloneDX:
    def test_structure(self, sample):
        doc = cyclonedx.to_cyclonedx(run_scan([str(sample)]), crqc_year=2035)
        assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
        refs = [c["bom-ref"] for c in doc["components"]]
        assert len(refs) == len(set(refs))
        for c in doc["components"]:
            if c["type"] == "cryptographic-asset":
                cp = c["cryptoProperties"]
                assert cp["assetType"] in ("algorithm", "certificate", "protocol", "related-crypto-material")
                if cp["assetType"] == "algorithm":
                    assert cp["algorithmProperties"]["primitive"]
            assert c["evidence"]["occurrences"]
        for d in doc["dependencies"]:
            assert d["ref"] in refs
            for r in d.get("dependsOn", []) + d.get("provides", []):
                assert r in refs
        cert = next(c for c in doc["components"] if c.get("cryptoProperties", {}).get("assetType") == "certificate")
        assert cert["cryptoProperties"]["certificateProperties"]["subjectPublicKeyRef"] in refs

    def test_schema_if_available(self, sample):
        """Validate against the official schema when CYCLONEDX_16_SCHEMA points at bom-1.6.schema.json
        (spdx.schema.json and jsf-0.82.schema.json must sit next to it)."""
        jsonschema = pytest.importorskip("jsonschema")
        referencing = pytest.importorskip("referencing")
        schema_path = os.environ.get("CYCLONEDX_16_SCHEMA")
        if not schema_path:
            pytest.skip("set CYCLONEDX_16_SCHEMA to bom-1.6.schema.json to validate")
        folder = os.path.dirname(schema_path)
        resources = []
        for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                resources.append((name, referencing.Resource.from_contents(
                    json.load(f), default_specification=referencing.jsonschema.DRAFT7)))
        with open(schema_path, encoding="utf-8") as f:
            schema = json.load(f)
        registry = referencing.Registry().with_resources(resources)
        doc = cyclonedx.to_cyclonedx(run_scan([str(sample)]))
        validator = jsonschema.Draft7Validator(schema, registry=registry, format_checker=jsonschema.FormatChecker())
        errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
        assert not errors, "; ".join(f"{list(e.path)}: {e.message}" for e in errors[:10])

    def test_roundtrip(self, sample):
        r = run_scan([str(sample)])
        r2, info = cyclonedx.from_cyclonedx(json.loads(cyclonedx.dumps(r, crqc_year=2031)))
        assert info["crqc_year"] == 2031
        assert {(a.bom_ref, a.risk.tier) for a in r.assets} == {(a.bom_ref, a.risk.tier) for a in r2.assets}
        assert report.summary(r, 2031)["tiers"] == report.summary(r2, 2031)["tiers"]


class TestReportsAndCli:
    def test_markdown_and_html(self, sample):
        r = run_scan([str(sample)])
        md = report.to_markdown(r, 2035, ["path:x"])
        assert "## Risk-ranked assets" in md and "MD5" in md and "pycrypto" in md
        html = report.to_html(r, 2035)
        assert "<table>" in html and "MD5" in html

    def test_html_escapes(self, tmp_path):
        (tmp_path / "x.py").write_text("hashlib.md5(b'<script>alert(1)</script>')\n")
        html = report.to_html(run_scan([str(tmp_path)]))
        assert "<script>alert(1)" not in html

    def test_cli_scan_report_and_fail_on(self, sample, tmp_path):
        out = tmp_path / "bom.json"
        rep = tmp_path / "r.html"
        assert main(["scan", "--path", str(sample), "--out", str(out), "--report", str(rep)]) == 0
        assert json.loads(out.read_text(encoding="utf-8"))["specVersion"] == "1.6"
        assert rep.read_text(encoding="utf-8").startswith("<!doctype html>")
        assert main(["scan", "--path", str(sample), "--out", str(out), "--fail-on", "P0"]) == 2
        md = tmp_path / "again.md"
        assert main(["report", "--in", str(out), "--out", str(md)]) == 0
        assert "Risk-ranked" in md.read_text(encoding="utf-8")


class TestDashboard:
    def test_routes(self, sample):
        pytest.importorskip("httpx")
        from fastapi.testclient import TestClient

        from cbom.dashboard import create_app
        client = TestClient(create_app(run_scan([str(sample)]), {"crqc_year": 2035}))
        page = client.get("/")
        assert page.status_code == 200 and "Assets by primitive and tier" in page.text
        data = client.get("/api/assets").json()
        assert data["summary"]["total"] == len(data["assets"]) > 0
        assert data["assets"][0]["tier"] in ("P0", "P1")  # ranked
        assert client.get("/api/cbom").json()["specVersion"] == "1.6"
        assert client.get("/report.html").status_code == 200
