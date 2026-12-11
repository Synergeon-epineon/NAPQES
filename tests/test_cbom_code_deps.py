"""CBOM code/config scanner and dependency/binary scanner."""

import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from cbom.cli import run_scan


def _algs(result):
    return {a.algorithm: a for a in result.assets if a.asset_type == "algorithm"}


def _libs(result):
    return {a.name: a for a in result.assets if a.asset_type == "library"}


class TestCodeRules:
    def test_python(self, tmp_path):
        (tmp_path / "app.py").write_text(
            "import hashlib\n"
            "h = hashlib.md5(b'x')\n"
            "from Crypto.Cipher import DES3\n"
            "c = DES3.new(k, DES3.MODE_ECB)\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
            "ok = hashlib.sha256(b'x')\n"
            "skip = hashlib.sha1(b'x')  # cbom:ignore\n")
        a = _algs(run_scan([str(tmp_path)]))
        assert a["MD5"].status == "classically-broken"
        assert a["MD5"].locations[0].line == 2
        assert "3DES" in a and "ECB" in a
        rsa = next(x for x in a.values() if x.algorithm == "RSA")
        assert rsa.param == "1024" and rsa.status == "deprecated"
        assert a["SHA-256"].risk.tier == "OK"
        assert "SHA-1" not in a  # suppressed by cbom:ignore

    def test_java(self, tmp_path):
        (tmp_path / "Svc.java").write_text(
            'Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");\n'
            'Cipher d = Cipher.getInstance("AES");\n'
            'Signature s = Signature.getInstance("SHA1withRSA");\n'
            'KeyPairGenerator g = KeyPairGenerator.getInstance("EC");\n'
            'Mac m = Mac.getInstance("HmacSHA256");\n')
        a = _algs(run_scan([str(tmp_path)]))
        assert "3DES" in a
        assert "ECB" in a  # Java "AES" defaults to AES/ECB/PKCS5Padding
        assert a["SHA-1withRSA"].status == "classically-broken"
        assert "ECDSA" in a and a["HMAC-SHA256"].status == "pq-adequate"

    def test_c_openssl_and_cng(self, tmp_path):
        (tmp_path / "x.c").write_text(
            "EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, k, iv);\n"
            "RSA_generate_key_ex(r, 2048, e, NULL);\n"
            "EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);\n"
            "BCryptOpenAlgorithmProvider(&h, BCRYPT_RC4_ALGORITHM, NULL, 0);\n"
            "const SSL_METHOD *m = TLSv1_method();\n")
        a = _algs(run_scan([str(tmp_path)]))
        assert "3DES" in a and "RC4" in a and "TLS1.0" in a
        assert next(x for x in a.values() if x.algorithm == "RSA").param == "2048"
        assert a["ECDSA"].param == "P-256"

    def test_js_go_cs_rust(self, tmp_path):
        (tmp_path / "a.js").write_text("crypto.createCipheriv('des-ede3-cbc', k, iv); crypto.createHash('sha1');\n")
        (tmp_path / "b.go").write_text('import "crypto/rc4"\nk, _ := rsa.GenerateKey(rand.Reader, 4096)\n')
        (tmp_path / "c.cs").write_text("var m = MD5.Create();\nvar p = SslProtocols.Tls11;\n")
        (tmp_path / "d.rs").write_text("use md5;\nlet a = ring::agreement::X25519;\n")
        a = _algs(run_scan([str(tmp_path)]))
        for name in ("3DES", "SHA-1", "RC4", "MD5", "TLS1.1", "X25519"):
            assert name in a, name
        assert next(x for x in a.values() if x.algorithm == "RSA").param == "4096"

    def test_extra_rules_json(self, tmp_path):
        from cbom.scanners import code
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([{"id": "cobol-des", "ext": [".cbl"], "hint": "DES",
                                      "regex": r"CALL 'DESENC'", "algorithm": "DES"}]))
        n = len(code.RULES)
        try:
            code.load_extra_rules(str(rules))
            (tmp_path / "pay.cbl").write_text("       CALL 'DESENC' USING WS-KEY.\n")
            assert "DES" in _algs(run_scan([str(tmp_path / "pay.cbl")]))
        finally:
            del code.RULES[n:]


class TestConfigs:
    def test_nginx(self, tmp_path):
        (tmp_path / "nginx.conf").write_text(
            "server {\n  ssl_protocols TLSv1 TLSv1.2;\n"
            "  ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:!aNULL';\n}\n")
        a = _algs(run_scan([str(tmp_path)]))
        assert a["TLS1.0"].locations[0].line == 2
        assert "3DES" in a and "ECDH" in a and "AES-128" in a

    def test_sshd(self, tmp_path):
        (tmp_path / "sshd_config").write_text(
            "KexAlgorithms diffie-hellman-group1-sha1,sntrup761x25519-sha512@openssh.com\n"
            "Ciphers 3des-cbc,chacha20-poly1305@openssh.com\nMACs hmac-md5\n")
        a = _algs(run_scan([str(tmp_path)]))
        dh = next(x for x in a.values() if x.algorithm == "DH")
        assert dh.param == "1024" and dh.status == "deprecated"
        assert a["sntrup761x25519"].status == "pq-adequate"
        assert "3DES" in a and "HMAC-MD5" in a and "ChaCha20-Poly1305" in a

    def test_java_security_missing_disables(self, tmp_path):
        (tmp_path / "java.security").write_text(
            "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4, DES, MD5withRSA, \\\n    3DES_EDE_CBC\n")
        a = _algs(run_scan([str(tmp_path)]))
        assert "TLS1.1" in a  # not disabled
        assert "SSLv3" not in a and "RC4" not in a and "3DES" not in a and "DES" not in a


class TestDependencies:
    def test_requirements_and_cargo(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("pycrypto==2.6.1\ncryptography>=42.0\nrequests==2.0\n")
        (tmp_path / "Cargo.lock").write_text(
            'version = 3\n\n[[package]]\nname = "ed25519-dalek"\nversion = "1.0.1"\n\n'
            '[[package]]\nname = "pqcrypto-frodo"\nversion = "0.4.11"\n')
        r = run_scan([str(tmp_path)])
        libs = _libs(r)
        assert libs["pycrypto"].status == "deprecated" and libs["pycrypto"].risk.tier == "P1"
        assert libs["cryptography"].status == "informational"
        assert "requests" not in libs
        assert libs["ed25519-dalek"].metadata["legacy"] is True
        assert libs["pqcrypto-frodo"].metadata["purl"] == "pkg:cargo/pqcrypto-frodo@0.4.11"
        assert "FrodoKEM-1344" in _algs(r)

    def test_npm_maven_go_nuget(self, tmp_path):
        (tmp_path / "package-lock.json").write_text(json.dumps(
            {"packages": {"": {}, "node_modules/node-forge": {"version": "1.2.1"},
                          "node_modules/crypto-js": {"version": "4.2.0"}}}))
        (tmp_path / "pom.xml").write_text(
            '<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><bc.version>1.70</bc.version>'
            "</properties><dependencies><dependency><groupId>org.bouncycastle</groupId>"
            "<artifactId>bcprov-jdk15on</artifactId><version>${bc.version}</version></dependency>"
            "</dependencies></project>")
        (tmp_path / "go.mod").write_text("module x\n\nrequire (\n\tgolang.org/x/crypto v0.17.0\n)\n")
        (tmp_path / "app.csproj").write_text('<PackageReference Include="BouncyCastle" Version="1.8.9" />\n')
        libs = _libs(run_scan([str(tmp_path)]))
        assert libs["node-forge"].status == "deprecated"
        assert libs["crypto-js"].status == "deprecated"  # discontinued regardless of version
        bc = libs["org.bouncycastle:bcprov-jdk15on"]
        assert bc.metadata["version"] == "1.70" and bc.status == "deprecated"
        assert libs["golang.org/x/crypto"].status == "deprecated"
        assert libs["BouncyCastle"].status == "deprecated"


class TestBinaries:
    def test_constants_and_openssl_version(self, tmp_path):
        sha256_k = struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
        md5_t = struct.pack(">4I", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)
        blob = (b"\x7fELF" + b"\x00" * 60 + sha256_k + b"\x00" * 16 + md5_t
                + b"\x00OpenSSL 1.0.2k  26 Jan 2017\x00" + b"RSA_public_encrypt\x00")
        (tmp_path / "libfoo.so").write_bytes(blob)
        r = run_scan([str(tmp_path)])
        a = _algs(r)
        assert a["SHA-256"].confidence == "medium"
        assert "MD5" in a and "RSA" in a
        lib = _libs(r)["openssl"]
        assert lib.metadata["version"] == "1.0.2k" and lib.status == "deprecated"

    def test_text_files_not_binary_scanned(self, tmp_path):
        (tmp_path / "notes.txt").write_text("OpenSSL 1.0.2k is old\n")
        assert "openssl" not in _libs(run_scan([str(tmp_path)]))
