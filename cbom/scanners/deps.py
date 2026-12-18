"""Crypto libraries in dependency manifests, and crypto fingerprints in binaries.

Manifests: requirements*.txt, poetry.lock, uv.lock, Pipfile.lock, Cargo.lock,
package-lock.json, pom.xml, build.gradle(.kts), go.mod, packages.config and
*.csproj.  Each dependency is matched against ``LIBRARIES``.  A library is
flagged ``deprecated`` when its version is below a known-bad threshold or
the library is unmaintained.  Single-purpose crates/packages also record the
algorithm they implement.

Binaries (ELF / PE / Mach-O / static libs): embedded library version strings
(OpenSSL, LibreSSL, mbed TLS, ...), well-known constant tables (AES S-box,
SHA-256 K, MD5 T, SHA-1 IV, Blowfish P, Keccak RC, P-256 prime) and crypto
API symbol names.  Constant hits prove an implementation is *present*, not
that it is used, so they are reported at medium/low confidence.
"""

from __future__ import annotations

import json
import re
import struct
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

from ..model import CryptoAsset, Location, ScanResult

SCANNER = "deps"

# ecosystem -> lowercase name -> spec
#   legacy_below: versions strictly lower are flagged
#   legacy: always flagged (unmaintained / superseded)
#   implements: algorithm(s) the package exists to provide
LIBRARIES: dict[str, dict[str, dict]] = {
    "pypi": {
        "cryptography": {"legacy_below": "3.3", "reason": "pre-3.3 releases have multiple CVEs and bundle EOL OpenSSL"},
        "pycrypto": {"legacy": True, "reason": "unmaintained since 2013 (CVE-2013-7459); replace with pycryptodome or cryptography"},
        "pycryptodome": {}, "pycryptodomex": {},
        "pyopenssl": {"legacy_below": "22.0", "reason": "old pyOpenSSL pins EOL OpenSSL builds"},
        "m2crypto": {"reason": "thin OpenSSL wrapper; check linked OpenSSL version"},
        "rsa": {"implements": ["RSA"], "reason": "pure-Python RSA (python-rsa); not constant-time"},
        "ecdsa": {"implements": ["ECDSA"], "legacy": True,
                  "reason": "python-ecdsa states it is not side-channel safe (CVE-2024-23342, no fix)"},
        "paramiko": {"legacy_below": "3.4", "reason": "pre-3.4 vulnerable to Terrapin (CVE-2023-48795)"},
        "pynacl": {"implements": ["X25519", "Ed25519"]},
        "bcrypt": {"implements": ["bcrypt"]},
        "passlib": {"reason": "unmaintained; check hash schemes in use"},
        "pyjwt": {"legacy_below": "2.4", "reason": "pre-2.4 algorithm-confusion issue (CVE-2022-29217)"},
        "python-jose": {"legacy": True, "reason": "largely unmaintained; algorithm-confusion advisories"},
        "liboqs-python": {"implements": ["ML-KEM-768"], "pq": True},
        "oqs": {"pq": True},
        "tink": {},
    },
    "cargo": {
        "openssl": {"reason": "binds system OpenSSL; check the linked version"},
        "openssl-sys": {},
        "ring": {"legacy_below": "0.17", "reason": "ring < 0.17 is unmaintained"},
        "rustls": {"legacy_below": "0.21", "reason": "rustls < 0.21 is unmaintained"},
        "md5": {"implements": ["MD5"]}, "md-5": {"implements": ["MD5"]},
        "sha1": {"implements": ["SHA-1"]}, "sha-1": {"implements": ["SHA-1"], "legacy": True,
                                                       "reason": "crate renamed to sha1"},
        "des": {"implements": ["DES", "3DES"]}, "rc4": {"implements": ["RC4"]},
        "blowfish": {"implements": ["Blowfish"]},
        "rsa": {"implements": ["RSA"], "reason": "RUSTSEC-2023-0071 (Marvin timing side channel), no fixed release"},
        "p256": {"implements": ["ECDSA:P-256"]}, "p384": {"implements": ["ECDSA:P-384"]},
        "ed25519-dalek": {"implements": ["Ed25519"], "legacy_below": "2.0",
                          "reason": "pre-2.0 double-public-key signing oracle (RUSTSEC-2022-0093)"},
        "x25519-dalek": {"implements": ["X25519"]},
        "aes": {"implements": ["AES"]}, "aes-gcm": {"implements": ["AES"]},
        "chacha20poly1305": {"implements": ["ChaCha20-Poly1305"]},
        "hmac": {"implements": ["HMAC"]}, "sha2": {"implements": ["SHA-2"]},
        "sha3": {"implements": ["SHA3-256"]},
        "pqcrypto-frodo": {"implements": ["FrodoKEM-1344"], "pq": True},
        "pqcrypto-kyber": {"implements": ["ML-KEM-768"], "pq": True},
        "pqcrypto-mlkem": {"implements": ["ML-KEM-768"], "pq": True},
        "ml-kem": {"implements": ["ML-KEM-768"], "pq": True},
        "ml-dsa": {"implements": ["ML-DSA-65"], "pq": True},
        "oqs": {"pq": True}, "boring": {}, "native-tls": {"reason": "uses the OS TLS stack"},
    },
    "npm": {
        "node-forge": {"legacy_below": "1.3.0", "reason": "pre-1.3.0 RSA signature verification CVEs (CVE-2022-24771/24772)"},
        "jsrsasign": {"legacy_below": "11.0.0", "reason": "pre-11 signature / RSA advisories"},
        "crypto-js": {"legacy": True, "reason": "discontinued; <4.2.0 weak PBKDF2 defaults (CVE-2023-46233)"},
        "elliptic": {"implements": ["ECDSA"], "legacy_below": "6.6.1",
                     "reason": "several 2024 signature-verification advisories before 6.6.1"},
        "node-rsa": {"implements": ["RSA"]},
        "jsonwebtoken": {"legacy_below": "9.0.0", "reason": "pre-9 key-type confusion advisories"},
        "openpgp": {"legacy_below": "5.0.0", "reason": "OpenPGP.js < 5 is unsupported"},
        "tweetnacl": {"implements": ["X25519", "Ed25519"]},
        "@noble/curves": {}, "@noble/hashes": {},
        "@noble/post-quantum": {"implements": ["ML-KEM-768", "ML-DSA-65"], "pq": True},
        "bcrypt": {"implements": ["bcrypt"]}, "bcryptjs": {"implements": ["bcrypt"]},
    },
    "maven": {
        "org.bouncycastle:bcprov-jdk15on": {"legacy": True, "reason": "superseded by bcprov-jdk18on; no longer updated"},
        "org.bouncycastle:bcprov-jdk18on": {"legacy_below": "1.78", "reason": "pre-1.78 advisories (CVE-2024-29857 et al.)"},
        "org.bouncycastle:bcpkix-jdk15on": {"legacy": True, "reason": "superseded by bcpkix-jdk18on"},
        "org.bouncycastle:bcpkix-jdk18on": {},
        "com.google.crypto.tink:tink": {},
        "com.nimbusds:nimbus-jose-jwt": {"legacy_below": "9.37", "reason": "pre-9.37 DoS advisory"},
        "org.mindrot:jbcrypt": {"implements": ["bcrypt"]},
    },
    "golang": {
        "golang.org/x/crypto": {"legacy_below": "0.31.0", "reason": "pre-0.31.0 ssh auth bypass (CVE-2024-45337)"},
        "github.com/cloudflare/circl": {"pq": True},
    },
    "nuget": {
        "bouncycastle": {"legacy": True, "reason": "old package; replaced by BouncyCastle.Cryptography"},
        "portable.bouncycastle": {"legacy": True, "reason": "replaced by BouncyCastle.Cryptography"},
        "bouncycastle.cryptography": {},
        "bcrypt.net-next": {"implements": ["bcrypt"]},
    },
}


def _ver(v: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", v.split("+")[0].split("-")[0])
    return tuple(int(n) for n in nums[:4]) or (0,)


def _purl(eco: str, name: str, version: str | None) -> str:
    if eco == "maven" and ":" in name:
        g, a = name.split(":", 1)
        base = f"pkg:maven/{g}/{a}"
    else:
        base = f"pkg:{eco}/{name}"
    return f"{base}@{version}" if version else base


def _library(eco: str, name: str, version: str | None, loc: Location, result: ScanResult) -> None:
    spec = LIBRARIES.get(eco, {}).get(name.lower())
    if spec is None:
        return
    legacy = bool(spec.get("legacy"))
    if not legacy and version and spec.get("legacy_below"):
        legacy = _ver(version) < _ver(spec["legacy_below"])
    status = "deprecated" if legacy else ("pq-adequate" if spec.get("pq") else "informational")
    refs = []
    for impl in spec.get("implements", []):
        alg, _, param = impl.partition(":")
        r = result.add_algorithm(alg, loc, SCANNER, param or None, confidence="medium")
        if r:
            refs.append(r)
    meta = {"ecosystem": eco, "version": version, "purl": _purl(eco, name, version)}
    if spec.get("reason") and (legacy or "legacy" not in spec):
        meta["note"] = spec["reason"]
    if legacy:
        meta["legacy"] = True
    result.add(CryptoAsset(asset_type="library", name=name, scanner=SCANNER, status=status,
                           primitive="other", locations=[loc], related=refs, metadata=meta,
                           confidence="high" if version else "medium"),
               dedupe_key=meta["purl"])


# ── manifest parsers ─────────────────────────────────────────────────────
def scan_file(path: Path, data: bytes, binary: bool, result: ScanResult) -> None:
    if binary:
        if _looks_executable(path, data):
            _scan_binary(path, data, result)
        return
    name = path.name.lower()
    try:
        if name.startswith("requirements") and name.endswith(".txt"):
            _requirements(path, data.decode("utf-8", "replace"), result)
        elif name in ("poetry.lock", "uv.lock", "pdm.lock"):
            _toml_packages(path, data, "pypi", result)
        elif name == "cargo.lock":
            _toml_packages(path, data, "cargo", result)
        elif name == "pipfile.lock":
            _pipfile_lock(path, data, result)
        elif name in ("package-lock.json", "npm-shrinkwrap.json"):
            _package_lock(path, data, result)
        elif name == "package.json":
            _package_json(path, data, result)
        elif name == "pom.xml":
            _pom(path, data, result)
        elif name in ("build.gradle", "build.gradle.kts"):
            _gradle(path, data.decode("utf-8", "replace"), result)
        elif name == "go.mod":
            _gomod(path, data.decode("utf-8", "replace"), result)
        elif name == "packages.config" or path.suffix.lower() in (".csproj", ".fsproj", ".vbproj"):
            _nuget(path, data.decode("utf-8", "replace"), result)
    except (ValueError, KeyError, ET.ParseError, tomllib.TOMLDecodeError) as e:
        result.errors.append(f"{path}: manifest parse error: {type(e).__name__}: {e}")


def _line_of(text: str, needle: str) -> int | None:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else None


def _requirements(path: Path, text: str, result: ScanResult) -> None:
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:(==|>=|~=|<=|>)\s*([0-9][^\s;,#]*))?", line)
        if m and not line.lstrip().startswith(("#", "-")):
            _library("pypi", m.group(1), m.group(3), Location(str(path), i, line.strip()), result)


def _toml_packages(path: Path, data: bytes, eco: str, result: ScanResult) -> None:
    text = data.decode("utf-8", "replace")
    doc = tomllib.loads(text)
    for pkg in doc.get("package", []):
        n, v = pkg.get("name"), pkg.get("version")
        if n:
            _library(eco, n, v, Location(str(path), _line_of(text, f'name = "{n}"'), f"{n} {v}"), result)


def _pipfile_lock(path: Path, data: bytes, result: ScanResult) -> None:
    doc = json.loads(data)
    for section in ("default", "develop"):
        for n, spec in doc.get(section, {}).items():
            v = (spec.get("version") or "").lstrip("=") or None
            _library("pypi", n, v, Location(str(path), None, f"{n} {v}"), result)


def _package_lock(path: Path, data: bytes, result: ScanResult) -> None:
    doc = json.loads(data)
    pkgs = doc.get("packages")
    if pkgs:
        for key, spec in pkgs.items():
            if not key:
                continue
            n = key.split("node_modules/")[-1]
            _library("npm", n, spec.get("version"), Location(str(path), None, f"{n} {spec.get('version')}"), result)
    for n, spec in (doc.get("dependencies") or {}).items():
        if isinstance(spec, dict):
            _library("npm", n, spec.get("version"), Location(str(path), None, f"{n} {spec.get('version')}"), result)


def _package_json(path: Path, data: bytes, result: ScanResult) -> None:
    doc = json.loads(data)
    text = data.decode("utf-8", "replace")
    for section in ("dependencies", "devDependencies"):
        for n, v in (doc.get(section) or {}).items():
            ver = re.sub(r"^[\^~>=<\s]+", "", v) if isinstance(v, str) else None
            _library("npm", n, ver if ver and ver[:1].isdigit() else None,
                     Location(str(path), _line_of(text, f'"{n}"'), f"{n} {v}"), result)


def _pom(path: Path, data: bytes, result: ScanResult) -> None:
    root = ET.fromstring(data)
    for el in root.iter():
        el.tag = el.tag.split("}")[-1]
    props = {}
    pe = root.find("properties")
    if pe is not None:
        props = {c.tag: (c.text or "").strip() for c in pe}
    text = data.decode("utf-8", "replace")
    for dep in root.iter("dependency"):
        g = (dep.findtext("groupId") or "").strip()
        a = (dep.findtext("artifactId") or "").strip()
        v = (dep.findtext("version") or "").strip() or None
        if v and v.startswith("${"):
            v = props.get(v[2:-1], v)
        _library("maven", f"{g}:{a}", v, Location(str(path), _line_of(text, f"<artifactId>{a}<"), f"{g}:{a}:{v}"), result)


def _gradle(path: Path, text: str, result: ScanResult) -> None:
    for i, line in enumerate(text.splitlines(), 1):
        for m in re.finditer(r"['\"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['\"]", line):
            _library("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), Location(str(path), i, line.strip()), result)


def _gomod(path: Path, text: str, result: ScanResult) -> None:
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*(?:require\s+)?([\w./\-]+\.[\w./\-]+)\s+(v[\w.\-+]+)", line)
        if m:
            _library("golang", m.group(1), m.group(2).lstrip("v"), Location(str(path), i, line.strip()), result)


def _nuget(path: Path, text: str, result: ScanResult) -> None:
    for i, line in enumerate(text.splitlines(), 1):
        m = (re.search(r'<package\s+id="([^"]+)"\s+version="([^"]+)"', line, re.IGNORECASE)
             or re.search(r'<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', line, re.IGNORECASE))
        if m:
            _library("nuget", m.group(1), m.group(2), Location(str(path), i, line.strip()), result)


# ── binaries ─────────────────────────────────────────────────────────────
_EXEC_EXT = {".exe", ".dll", ".so", ".dylib", ".a", ".lib", ".o", ".obj", ".bin", ".elf", ".sys", ".node"}
_MAGICS = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"!<arch>")


def _looks_executable(path: Path, data: bytes) -> bool:
    return data.startswith(_MAGICS) or path.suffix.lower() in _EXEC_EXT or ".so." in path.name


def _u32s(*words: int) -> tuple[bytes, bytes]:
    return struct.pack(f"<{len(words)}I", *words), struct.pack(f">{len(words)}I", *words)


def _u64s(*words: int) -> tuple[bytes, bytes]:
    return struct.pack(f"<{len(words)}Q", *words), struct.pack(f">{len(words)}Q", *words)


_P256_P = bytes.fromhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")

# (algorithm, param, confidence, patterns)
CONSTANTS: list[tuple[str, str | None, str, tuple[bytes, ...]]] = [
    ("AES", None, "medium", (bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),)),
    ("SHA-256", None, "medium", _u32s(0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)),
    ("SHA-512", None, "medium", _u64s(0x428A2F98D728AE22, 0x7137449123EF65CD)),
    ("SHA-1", None, "low", _u32s(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)),
    ("MD5", None, "medium", _u32s(0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)),
    ("Blowfish", None, "low", _u32s(0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)),
    ("SHA3-256", None, "low", _u64s(0x0000000000000001, 0x0000000000008082, 0x800000000000808A)),
    ("ECDSA", "P-256", "low", (_P256_P, _P256_P[::-1])),
    ("ChaCha20", None, "low", (b"expand 32-byte k",)),
    ("DES", None, "low", (bytes([14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7]),)),
]

SYMBOLS: list[tuple[bytes, str]] = [
    (b"RSA_public_encrypt", "RSA"), (b"RSA_private_decrypt", "RSA"), (b"RSA_sign", "RSA"),
    (b"EVP_des_ede3_cbc", "3DES"), (b"EVP_des_cbc", "DES"), (b"EVP_rc4", "RC4"),
    (b"MD5_Init", "MD5"), (b"SHA1_Init", "SHA-1"), (b"DH_generate_key", "DH"),
    (b"ECDH_compute_key", "ECDH"), (b"DSA_sign", "DSA"), (b"EVP_PKEY_X25519", "X25519"),
    (b"BCRYPT_RSA_ALGORITHM", "RSA"), (b"BCRYPT_3DES_ALGORITHM", "3DES"),
    (b"CryptAcquireContext", None),
]

_VERSION_STRINGS = [
    (re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)(?:[ -]|\x00)"), "openssl"),
    (re.compile(rb"LibreSSL (\d+\.\d+\.\d+)"), "libressl"),
    (re.compile(rb"[Mm]bed ?TLS (\d+\.\d+\.\d+)"), "mbedtls"),
    (re.compile(rb"wolfSSL (\d+\.\d+\.\d+)"), "wolfssl"),
    (re.compile(rb"BoringSSL"), "boringssl"),
]


def openssl_status(version: str) -> tuple[str, str | None]:
    v = _ver(version)
    if v < (3, 0):
        return "deprecated", f"OpenSSL {version}: upstream support ended (1.1.1 in Sep 2023); check vendor backports"
    if v < (3, 5):
        return "deprecated", f"OpenSSL {version}: not an LTS line still supported upstream at end of 2026; check vendor backports"
    return "informational", None


def _scan_binary(path: Path, data: bytes, result: ScanResult) -> None:
    for alg, param, conf, pats in CONSTANTS:
        for p in pats:
            i = data.find(p)
            if i >= 0:
                result.add_algorithm(alg, Location(str(path), None, f"constant table at offset {i:#x}"),
                                     SCANNER, param, confidence=conf)
                break
    for sym, alg in SYMBOLS:
        if alg and sym in data:
            result.add_algorithm(alg, Location(str(path), None, f"symbol {sym.decode()}"),
                                 SCANNER, confidence="medium")
    seen = set()
    for rx, lib in _VERSION_STRINGS:
        for m in rx.finditer(data):
            ver = m.group(1).decode() if m.groups() else None
            if (lib, ver) in seen:
                continue
            seen.add((lib, ver))
            status, note = ("informational", None)
            if lib == "openssl" and ver:
                status, note = openssl_status(ver)
            meta = {"ecosystem": "native", "version": ver,
                    "purl": f"pkg:generic/{lib}@{ver}" if ver else f"pkg:generic/{lib}",
                    "embedded_in": str(path)}
            if note:
                meta["note"] = note
                meta["legacy"] = True
            result.add(CryptoAsset(asset_type="library", name=lib, scanner=SCANNER, status=status,
                                   primitive="other", confidence="medium",
                                   locations=[Location(str(path), None, f"version string at {m.start():#x}")],
                                   metadata=meta), dedupe_key=meta["purl"])
            break


