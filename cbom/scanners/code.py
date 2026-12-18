"""Crypto API usage in source code, and crypto settings in config files.

cbom:ignore-file - this module is the rule table; its patterns are not usage.

Code: one regex rule table per language (Python, Java/Kotlin, C/C++ incl.
OpenSSL and Windows CNG/CryptoAPI, C#/.NET, Go, JS/TS, Rust).  Each rule
names the algorithm it implies; ``{1}`` in a template is replaced with the
first capture group.  A line containing ``cbom:ignore`` is skipped; a file
with ``cbom:ignore-file`` in its first 4 KB is skipped entirely.

Configs: nginx / Apache TLS directives, sshd/ssh config, openssl.cnf and
Java ``java.security``.

Extra rules can be loaded from JSON (``--rules``), as a list of
``{"id", "ext": [...], "hint", "regex", "algorithm", "param"?}``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .. import catalog
from ..model import Location, ScanResult

SCANNER = "code"

PY = (".py", ".pyw")
JAVA = (".java", ".kt", ".kts", ".scala", ".groovy")
C = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm")
CS = (".cs", ".vb", ".fs")
GO = (".go",)
JS = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")
RS = (".rs",)
ALL_CODE = PY + JAVA + C + CS + GO + JS + RS


@dataclass
class Rule:
    id: str
    ext: tuple[str, ...]
    hint: str  # cheap substring prefilter
    regex: re.Pattern
    algorithm: str
    param: str | None = None


def _r(rid, ext, hint, pattern, algorithm, param=None, flags=0) -> Rule:
    return Rule(rid, ext, hint, re.compile(pattern, flags), algorithm, param)


I = re.IGNORECASE

RULES: list[Rule] = [
    # ── Python: hashlib / hmac / ssl ─────────────────────────────────────
    _r("py-hashlib", PY, "hashlib", r"hashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_512)\b", "{1}"),
    _r("py-hashlib-new", PY, "hashlib.new", r"hashlib\.new\(\s*['\"]([\w-]+)['\"]", "{1}"),
    _r("py-hmac", PY, "hmac.new", r"hmac\.new\([^)]*?(?:hashlib\.|['\"])(md5|sha1|sha256|sha384|sha512)", "HMAC-{1}"),
    _r("py-ssl-proto", PY, "PROTOCOL_", r"ssl\.PROTOCOL_(SSLv2|SSLv3|TLSv1_1|TLSv1)\b", "{1}"),
    _r("py-ssl-tlsver", PY, "TLSVersion", r"TLSVersion\.(TLSv1_1|TLSv1|SSLv3)\b", "{1}"),
    # pycryptodome / pycrypto
    _r("py-pcd-cipher", PY, ".new(", r"\b(DES3|DES|ARC4|ARC2|Blowfish|ChaCha20_Poly1305|ChaCha20)\.new\(", "{1}"),
    _r("py-pcd-aes", PY, "AES.new", r"\bAES\.new\(", "AES"),
    _r("py-pcd-ecb", PY, "MODE_ECB", r"\b(?:AES|DES3?|Blowfish)\.MODE_ECB\b", "ECB"),
    _r("py-pcd-rsa-gen", PY, "RSA.generate", r"\bRSA\.generate\(\s*(\d{3,5})", "RSA", "{1}"),
    _r("py-pcd-rsa", PY, "RSA.", r"\bRSA\.(?:import_key|importKey|construct)\(", "RSA"),
    _r("py-pcd-ecc", PY, "ECC.generate", r"ECC\.generate\(\s*curve\s*=\s*['\"]([\w-]+)['\"]", "ECDSA", "{1}"),
    _r("py-pcd-dsa", PY, "DSA.generate", r"\bDSA\.generate\(\s*(\d{3,5})", "DSA", "{1}"),
    _r("py-pcd-pkcs1", PY, "PKCS1_v1_5", r"\bPKCS1_v1_5\b", "RSA"),
    _r("py-pcd-hash", PY, "Crypto.Hash", r"from\s+Crypto(?:dome)?\.Hash\s+import\s+(MD5|SHA1|MD4)\b", "{1}"),
    # pyca/cryptography
    _r("py-ca-rsa-size", PY, "generate_private_key", r"rsa\.generate_private_key\([^)]*key_size\s*=\s*(\d{3,5})", "RSA", "{1}"),
    _r("py-ca-rsa", PY, "rsa.generate_private_key", r"rsa\.generate_private_key\((?![^)]*key_size)", "RSA"),
    _r("py-ca-ec", PY, "ec.", r"ec\.generate_private_key\(\s*ec\.(SECP\w+|BrainpoolP\w+)", "ECDSA", "{1}"),
    _r("py-ca-ecdh", PY, "ec.ECDH", r"\bec\.ECDH\(\)", "ECDH"),
    _r("py-ca-dsa", PY, "dsa.generate", r"dsa\.generate_private_key\(\s*(?:key_size\s*=\s*)?(\d{3,5})?", "DSA", "{1}"),
    _r("py-ca-dh", PY, "dh.generate", r"\bdh\.generate_parameters\(", "DH"),
    _r("py-ca-curve", PY, "PrivateKey", r"\b(X25519|X448|Ed25519|Ed448)PrivateKey\b", "{1}"),
    _r("py-ca-sym", PY, "algorithms.", r"algorithms\.(TripleDES|ARC4|Blowfish|IDEA|CAST5|ChaCha20|Camellia)\b", "{1}"),
    _r("py-ca-aes", PY, "algorithms.AES", r"algorithms\.AES(128|256)?\b", "AES-{1}"),
    _r("py-ca-ecb", PY, "modes.ECB", r"\bmodes\.ECB\(", "ECB"),
    _r("py-ca-hash", PY, "hashes.", r"\bhashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256)\(", "{1}"),
    _r("py-ca-aead", PY, "Poly1305", r"\b(ChaCha20Poly1305)\(", "{1}"),
    _r("py-ca-aesgcm", PY, "AESGCM", r"\bAES(?:GCM|CCM|SIV|OCB3)\(", "AES"),
    # ── Java / Kotlin (JCA) ──────────────────────────────────────────────
    _r("java-cipher", JAVA, "Cipher.getInstance", r"Cipher\.getInstance\(\s*\"([A-Za-z0-9]+)", "{1}"),
    _r("java-cipher-ecb", JAVA, "/ECB", r"Cipher\.getInstance\(\s*\"[A-Za-z0-9]+/ECB", "ECB"),
    _r("java-cipher-aes-default", JAVA, "Cipher.getInstance", r"Cipher\.getInstance\(\s*\"(?:AES|DES|DESede)\"\s*\)", "ECB"),
    _r("java-md", JAVA, "MessageDigest", r"MessageDigest\.getInstance\(\s*\"([\w-]+)\"", "{1}"),
    _r("java-kpg", JAVA, "KeyPairGenerator", r"KeyPairGenerator\.getInstance\(\s*\"(\w+)\"", "{1}"),
    _r("java-sig", JAVA, "Signature.getInstance", r"Signature\.getInstance\(\s*\"([\w-]+)\"", "{1}"),
    _r("java-ka", JAVA, "KeyAgreement", r"KeyAgreement\.getInstance\(\s*\"(\w+)\"", "{1}"),
    _r("java-mac", JAVA, "Mac.getInstance", r"Mac\.getInstance\(\s*\"(\w+)\"", "{1}"),
    _r("java-kg", JAVA, "KeyGenerator", r"KeyGenerator\.getInstance\(\s*\"(\w+)\"", "{1}"),
    _r("java-ssl", JAVA, "SSLContext", r"SSLContext\.getInstance\(\s*\"(SSLv3|TLSv1\.1|TLSv1)\"", "{1}"),
    _r("java-ecgen", JAVA, "ECGenParameterSpec", r"ECGenParameterSpec\(\s*\"([\w-]+)\"", "ECDSA", "{1}"),
    # ── C / C++: OpenSSL, CNG, CryptoAPI ─────────────────────────────────
    _r("c-evp-3des", C, "EVP_des", r"\bEVP_des_ede3\w*\b", "3DES"),
    _r("c-evp-des", C, "EVP_des", r"\bEVP_des_(?!ede)\w+\b", "DES"),
    _r("c-evp-rc4", C, "EVP_rc4", r"\bEVP_rc4\w*\b", "RC4"),
    _r("c-evp-bf", C, "EVP_bf", r"\bEVP_bf_\w+\b", "Blowfish"),
    _r("c-evp-aes", C, "EVP_aes", r"\bEVP_aes_(128|192|256)_\w+\b", "AES-{1}"),
    _r("c-evp-aes-ecb", C, "_ecb", r"\bEVP_aes_\d+_ecb\b", "ECB"),
    _r("c-evp-chacha", C, "EVP_chacha20", r"\bEVP_chacha20_poly1305\b", "ChaCha20-Poly1305"),
    _r("c-md5", C, "MD5", r"\b(?:EVP_md5|MD5_Init|MD5_Update)\b|\bMD5\s*\(", "MD5"),
    _r("c-sha1", C, "SHA1", r"\b(?:EVP_sha1|SHA1_Init|SHA1_Update)\b|\bSHA1\s*\(", "SHA-1"),
    _r("c-sha2", C, "EVP_sha", r"\bEVP_sha(224|256|384|512)\b", "SHA-{1}"),
    _r("c-rsa-gen", C, "RSA_generate_key", r"\bRSA_generate_key(?:_ex)?\s*\([^,]*,\s*(\d{3,5})", "RSA", "{1}"),
    _r("c-rsa", C, "RSA", r"\b(?:RSA_new|RSA_public_encrypt|RSA_private_decrypt|RSA_sign|EVP_PKEY_RSA)\b", "RSA"),
    _r("c-rsa-bits", C, "rsa_keygen_bits", r"EVP_PKEY_CTX_set_rsa_keygen_bits\([^,]+,\s*(\d{3,5})", "RSA", "{1}"),
    _r("c-ec-curve", C, "NID_", r"\bEC_KEY_new_by_curve_name\(\s*NID_(\w+)", "ECDSA", "{1}"),
    _r("c-dh", C, "DH_", r"\b(?:DH_new|DH_generate_parameters(?:_ex)?|DH_generate_key|EVP_PKEY_DH)\b", "DH"),
    _r("c-dsa", C, "DSA_", r"\b(?:DSA_new|DSA_generate_parameters(?:_ex)?|DSA_sign|EVP_PKEY_DSA)\b", "DSA"),
    _r("c-ecdh", C, "ECDH", r"\b(?:ECDH_compute_key|EVP_PKEY_derive)\b", "ECDH"),
    _r("c-x25519", C, "EVP_PKEY_", r"\bEVP_PKEY_(X25519|ED25519|X448|ED448)\b", "{1}"),
    _r("c-ssl-method", C, "_method", r"\b(SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method\b", "{1}"),
    _r("c-cng", C, "BCRYPT_", r"\bBCRYPT_(RSA|DSA|DH|3DES|DES|RC4|RC2|MD5|MD4|SHA1|AES|ECDH_P256|ECDH_P384|ECDSA_P256|ECDSA_P384)_ALGORITHM\b", "{1}"),
    _r("c-capi", C, "CALG_", r"\bCALG_(MD5|MD4|SHA1|SHA|3DES|DES|RC4|RC2|RSA_KEYX|RSA_SIGN|DSS_SIGN|DH_EPHEM|AES_128|AES_256|AES)\b", "{1}"),
    # ── C# / .NET ────────────────────────────────────────────────────────
    _r("cs-create", CS, ".Create(", r"\b(MD5|SHA1|TripleDES|DES|RC2|Rijndael|RSA|DSA|ECDsa|ECDiffieHellman)(?:CryptoServiceProvider|Cng|Managed|OpenSsl)?\.Create\(", "{1}"),
    _r("cs-new", CS, "new ", r"\bnew\s+(MD5|SHA1|TripleDES|DES|RC2|RSA|DSA|Rijndael)(?:CryptoServiceProvider|Managed|Cng)\(", "{1}"),
    _r("cs-rsa-size", CS, "RSACryptoServiceProvider", r"\bnew\s+RSACryptoServiceProvider\(\s*(\d{3,5})", "RSA", "{1}"),
    _r("cs-hmac", CS, "HMAC", r"\bnew\s+HMAC(MD5|SHA1|SHA256|SHA384|SHA512)\(", "HMAC-{1}"),
    _r("cs-ssl-ssl3", CS, "SslProtocols", r"SslProtocols\.(Ssl2|Ssl3)\b", "{1}"),
    _r("cs-ssl-tls", CS, "SslProtocols", r"SslProtocols\.Tls\b(?!1[23])", "TLS1.0"),
    _r("cs-ssl-tls11", CS, "SslProtocols", r"SslProtocols\.Tls11\b", "TLS1.1"),
    _r("cs-ecb", CS, "CipherMode.ECB", r"CipherMode\.ECB\b", "ECB"),
    # ── Go ───────────────────────────────────────────────────────────────
    _r("go-import", GO, "crypto/", r"\"crypto/(md5|sha1|des|rc4|dsa|rsa|ecdsa|ed25519|ecdh)\"", "{1}"),
    _r("go-3des", GO, "NewTripleDESCipher", r"\bdes\.NewTripleDESCipher\(", "3DES"),
    _r("go-rsa-gen", GO, "rsa.GenerateKey", r"\brsa\.GenerateKey\([^,]+,\s*(\d{3,5})", "RSA", "{1}"),
    _r("go-curve", GO, "elliptic.", r"\belliptic\.(P224|P256|P384|P521)\(", "ECDSA", "{1}"),
    _r("go-tlsver", GO, "tls.Version", r"\btls\.(VersionSSL30|VersionTLS10|VersionTLS11)\b", "{1}"),
    _r("go-mlkem", GO, "mlkem", r"\"crypto/mlkem\"", "ML-KEM-768"),
    # ── JavaScript / TypeScript ──────────────────────────────────────────
    _r("js-hash", JS, "createHash", r"createHash\(\s*['\"]([\w-]+)['\"]", "{1}"),
    _r("js-hmac", JS, "createHmac", r"createHmac\(\s*['\"](\w+)['\"]", "HMAC-{1}"),
    _r("js-cipher", JS, "createCipher", r"create(?:De)?[Cc]ipher(?:iv)?\(\s*['\"]([\w-]+)['\"]", "{1}"),
    _r("js-keypair", JS, "generateKeyPair", r"generateKeyPair(?:Sync)?\(\s*['\"](rsa|dsa|ec|ed25519|ed448|x25519|x448|dh)['\"]", "{1}"),
    _r("js-subtle", JS, "name", r"name\s*:\s*['\"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|AES-GCM|AES-CBC|AES-CTR|AES-KW|Ed25519|X25519)['\"]", "{1}"),
    _r("js-forge", JS, "forge.", r"\bforge\.(md5|sha1|des|rc2)\b", "{1}"),
    _r("js-cryptojs", JS, "CryptoJS.", r"\bCryptoJS\.(MD5|SHA1|TripleDES|DES|RC4|AES)\b", "{1}"),
    _r("js-tls-min", JS, "TLSv1", r"(?:minVersion|secureProtocol)\s*:\s*['\"](TLSv1|TLSv1\.1|SSLv3)(?:_method)?['\"]", "{1}"),
    # ── PQ algorithm names in any language (literals, constants, doc comments) ──
    # Medium confidence: also feeds the hybrid co-location rule in risk.assess.
    _r("pq-name", ALL_CODE, "", r"\b(FrodoKEM-(?:640|976|1344)(?:-SHAKE|-AES)?|ML-KEM-(?:512|768|1024)|"
       r"Kyber(?:512|768|1024)|ML-DSA-(?:44|65|87)|SLH-DSA|X25519MLKEM768|mlkem768x25519|sntrup761x25519)\b",
       "{1}"),
    # ── Rust ─────────────────────────────────────────────────────────────
    _r("rs-use", RS, "use ", r"\buse\s+(md5|md_5|sha1|sha_1|des|rc4|rsa|p256|p384|ed25519_dalek|x25519_dalek|chacha20poly1305|aes_gcm|aes|sha2|sha3|hmac)\b", "{1}"),
    _r("rs-ring-aead", RS, "aead::", r"\baead::(AES_128_GCM|AES_256_GCM|CHACHA20_POLY1305)\b", "{1}"),
    _r("rs-ring-agree", RS, "agreement::", r"\bagreement::(X25519|ECDH_P256|ECDH_P384)\b", "{1}"),
    _r("rs-ring-sig", RS, "signature::", r"\bsignature::(RSA_PKCS1_\w+|RSA_PSS_\w+|ECDSA_P256\w*|ECDSA_P384\w*|ED25519)\b", "{1}"),
    _r("rs-openssl-sym", RS, "Cipher::", r"\bCipher::(des_ede3\w*|des_\w+|rc4|bf_\w+|aes_128_\w+|aes_256_\w+|chacha20_poly1305)\(", "{1}"),
    _r("rs-frodo", RS, "frodo", r"\bpqcrypto_frodo::(frodokem(?:640|976|1344))\w*", "{1}"),
]

_RS_CRATE = {"md_5": "MD5", "sha_1": "SHA-1", "p256": "ECDSA", "p384": "ECDSA",
             "ed25519_dalek": "Ed25519", "x25519_dalek": "X25519", "aes_gcm": "AES"}
_RS_PARAM = {"p256": "P-256", "p384": "P-384"}
_CURVE_NAMES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521",
                "x9_62_prime256v1": "P-256", "p224": "P-224", "p256": "P-256",
                "p384": "P-384", "p521": "P-521", "secp224r1": "P-224", "secp192r1": "P-192"}


def load_extra_rules(path: str) -> None:
    for r in json.loads(Path(path).read_text(encoding="utf-8")):
        RULES.append(_r(r["id"], tuple(r["ext"]), r.get("hint", ""), r["regex"],
                        r["algorithm"], r.get("param"), I if r.get("ignore_case") else 0))


def _fill(tmpl: str | None, m: re.Match) -> str | None:
    if tmpl is None:
        return None
    if "{1}" in tmpl:
        g = m.group(1) if m.re.groups else None
        if not g:
            return tmpl.replace("-{1}", "").replace("{1}", "") or None
        return tmpl.replace("{1}", g)
    return tmpl


def scan_file(path: Path, data: bytes, binary: bool, result: ScanResult) -> None:
    if binary or len(data) > 4 * 1024 * 1024:
        return
    ext = path.suffix.lower()
    if ext in ALL_CODE or any(ext in r.ext for r in RULES):
        _scan_code(path, ext, data.decode("utf-8", errors="replace"), result)
    if _is_config(path):
        _scan_config(path, data.decode("utf-8", errors="replace"), result)


def _scan_code(path: Path, ext: str, text: str, result: ScanResult) -> None:
    if "cbom:ignore-file" in text[:4096]:
        return
    rules = [r for r in RULES if ext in r.ext and (not r.hint or r.hint in text)]
    if not rules:
        return
    for lineno, line in enumerate(text.splitlines(), 1):
        if "cbom:ignore" in line or len(line) > 2000:
            continue
        for rule in rules:
            if rule.hint and rule.hint not in line:
                continue
            for m in rule.regex.finditer(line):
                alg = _fill(rule.algorithm, m)
                param = _fill(rule.param, m)
                if not alg:
                    continue
                if ext in RS:
                    param = param or _RS_PARAM.get(alg)
                    alg = _RS_CRATE.get(alg, alg)
                if param and not param.isdigit():
                    param = _CURVE_NAMES.get(param.lower(), param)
                loc = Location(str(path), lineno, f"{rule.id}: {line.strip()[:160]}")
                result.add_algorithm(alg, loc, SCANNER, param or None,
                                     confidence="high" if "{1}" not in rule.algorithm else "medium")


# ── configs ──────────────────────────────────────────────────────────────
_CONFIG_NAMES = {"sshd_config", "ssh_config", "java.security", "openssl.cnf", "nginx.conf",
                 "httpd.conf", "ssl.conf", "apache2.conf"}
_CONFIG_EXT = {".conf", ".cnf", ".cfg", ".config", ".security", ".vhost"}


def _is_config(path: Path) -> bool:
    return path.name.lower() in _CONFIG_NAMES or path.suffix.lower() in _CONFIG_EXT


_LEGACY_PROTOCOLS = {"sslv2": "SSLv2", "sslv3": "SSLv3", "tlsv1": "TLS1.0", "tlsv1.0": "TLS1.0",
                     "tlsv1.1": "TLS1.1"}
_WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "EXP-", "IDEA", "SEED")


def _scan_config(path: Path, text: str, result: ScanResult) -> None:
    joined = re.sub(r"\\\r?\n\s*", " ", text)  # join backslash continuations
    lines = joined.splitlines()
    orig_lines = {}
    for i, ln in enumerate(text.splitlines(), 1):
        orig_lines.setdefault(ln.strip()[:60], i)

    def lineno(line: str) -> int | None:
        return orig_lines.get(line.strip()[:60])

    for line in lines:
        s = line.strip()
        if not s or s.startswith(("#", ";", "//")):
            continue
        here = lineno(line)

        def loc(why: str, here: int | None = here) -> Location:
            return Location(str(path), here, why)

        low = s.lower()

        # nginx ssl_protocols / Apache SSLProtocol / openssl MinProtocol
        m = re.match(r"(ssl_protocols|sslprotocol|minprotocol)\s*[= ]\s*(.+?);?$", low)
        if m:
            directive = m.group(1)
            for tok in re.split(r"[\s,]+", m.group(2)):
                if tok.startswith(("-", "!")):
                    continue
                tok = tok.lstrip("+")
                if directive == "minprotocol":
                    if tok in _LEGACY_PROTOCOLS:
                        result.add_algorithm(_LEGACY_PROTOCOLS[tok], loc(f"MinProtocol {tok}"), SCANNER)
                elif tok in _LEGACY_PROTOCOLS:
                    result.add_algorithm(_LEGACY_PROTOCOLS[tok], loc(f"{directive} enables {tok}"), SCANNER)
                elif tok == "all" and "-sslv3" not in m.group(2):
                    result.add_algorithm("SSLv3", loc("SSLProtocol all without -SSLv3"), SCANNER,
                                         confidence="medium")
            continue

        # nginx ssl_ciphers / Apache SSLCipherSuite / openssl CipherString
        m = re.match(r"(ssl_ciphers|sslciphersuite|cipherstring)\s*[= ]\s*['\"]?(.+?)['\"]?;?$", s, re.IGNORECASE)
        if m:
            spec = m.group(2)
            for tok in re.split(r"[:\s,]+", spec):
                if not tok or tok[0] in "!-+@":
                    continue
                up = tok.upper()
                if any(w in up for w in _WEAK_CIPHER_TOKENS):
                    _cipher_token(tok, loc(f"cipher list enables {tok}"), result)
                elif "-" in tok or tok.startswith("TLS_"):
                    _cipher_token(tok, loc(f"cipher suite {tok}"), result)
            sl = re.search(r"@SECLEVEL=(\d)", spec)
            if sl and int(sl.group(1)) <= 1:
                result.add_algorithm("SHA-1", loc(f"OpenSSL @SECLEVEL={sl.group(1)} permits SHA-1 / 1024-bit keys"),
                                     SCANNER, confidence="medium")
            continue

        # sshd_config / ssh_config
        m = re.match(r"(kexalgorithms|ciphers|macs|hostkeyalgorithms|pubkeyacceptedalgorithms|pubkeyacceptedkeytypes)\s+(.+)$", low)
        if m:
            for name in m.group(2).split(","):
                name = name.strip().lstrip("+^")
                if not name or name.startswith("-"):
                    continue
                res = catalog.lookup_ssh(name)
                if res:
                    result.add_algorithm(res.name, loc(f"{m.group(1)} {name}"), SCANNER, res.param, resolved=res)
            continue

        # openssl.cnf
        m = re.match(r"default_md\s*=\s*(\w+)", low)
        if m:
            result.add_algorithm(m.group(1), loc(f"default_md = {m.group(1)}"), SCANNER)
            continue
        m = re.match(r"default_bits\s*=\s*(\d+)", low)
        if m:
            result.add_algorithm("RSA", loc(f"default_bits = {m.group(1)}"), SCANNER, m.group(1))
            continue

        # java.security
        m = re.match(r"jdk\.tls\.disabledalgorithms\s*=\s*(.*)$", low)
        if m:
            tokens = {t.strip().split(" ")[0] for t in m.group(1).split(",") if t.strip()}
            for needle, alg in (("sslv3", "SSLv3"), ("tlsv1", "TLS1.0"), ("tlsv1.1", "TLS1.1"),
                                ("rc4", "RC4"), ("3des_ede_cbc", "3DES"), ("des", "DES"),
                                ("md5withrsa", "MD5")):
                if needle not in tokens:
                    result.add_algorithm(alg, loc(f"{alg} not in jdk.tls.disabledAlgorithms"),
                                         SCANNER, confidence="medium")


def _cipher_token(tok: str, loc: Location, result: ScanResult) -> None:
    up = tok.upper()
    direct = {"RC4": "RC4", "DES": "DES", "3DES": "3DES", "MD5": "MD5", "IDEA": "IDEA"}
    if up in direct:
        result.add_algorithm(direct[up], loc, SCANNER)
        return
    parts = catalog.parse_tls_cipher(tok)
    if parts.kex:
        result.add_algorithm(parts.kex, loc, SCANNER, confidence="medium")
    if parts.auth and parts.auth not in ("anon", "PSK"):
        result.add_algorithm(parts.auth, loc, SCANNER, confidence="medium")
    if parts.cipher:
        result.add_algorithm(parts.cipher, loc, SCANNER, confidence="medium")
    if parts.mac and parts.mac not in ("AEAD",):
        result.add_algorithm(parts.mac, loc, SCANNER, confidence="medium")
