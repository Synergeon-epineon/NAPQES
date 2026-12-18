"""Algorithm catalog: canonical names, aliases, OIDs and quantum status.

Every scanner reports what it saw in its own vocabulary ("DESede",
"des-ede3-cbc", "CALG_3DES", "3des-cbc" ...).  ``lookup`` maps all of them to
one canonical entry so the inventory deduplicates and the risk engine has one
place to read the quantum status from.

Quantum status values (worst first):

* ``classically-broken`` - insecure today, no quantum computer needed.
* ``deprecated``         - disallowed or end-of-life (NIST SP 800-131A etc.).
* ``shor-broken``        - secure today, broken by a CRQC running Shor.
* ``grover-weakened``    - security roughly halved by Grover; still usable
                           only at larger key sizes.
* ``pq-adequate``        - believed secure against quantum attack.
* ``informational``      - not an algorithm verdict (e.g. a current library).
* ``unknown``            - could not be determined; needs review.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

STATUS_ORDER = [
    "classically-broken",
    "deprecated",
    "shor-broken",
    "unknown",
    "grover-weakened",
    "pq-adequate",
    "informational",
]


def worst(*statuses: str | None) -> str:
    """Return the most severe status among ``statuses``."""
    present = [s for s in statuses if s]
    if not present:
        return "unknown"
    return min(present, key=STATUS_ORDER.index)


@dataclass(frozen=True)
class AlgInfo:
    name: str
    primitive: str  # CycloneDX 1.6 primitive enum
    status: str
    nist_level: int  # CycloneDX nistQuantumSecurityLevel (0 = quantum-vulnerable)
    functions: tuple[str, ...] = ()
    family: str = ""
    oids: tuple[str, ...] = ()
    note: str = ""
    aliases: tuple[str, ...] = field(default=(), compare=False)


def _a(name, primitive, status, level, functions=(), family="", oids=(), aliases=(), note=""):
    return AlgInfo(name, primitive, status, level, tuple(functions), family or name,
                   tuple(oids), note, tuple(aliases))


_SIG = ("sign", "verify")
_KA = ("keygen", "keyderive")
_ENC = ("encrypt", "decrypt")
_KEM = ("keygen", "encapsulate", "decapsulate")
_HASH = ("digest",)
_MAC = ("tag",)

CATALOG: list[AlgInfo] = [
    # ── Public key: Shor-vulnerable ──────────────────────────────────────
    _a("RSA", "pke", "shor-broken", 0, _ENC + _SIG, oids=("1.2.840.113549.1.1.1",),
       aliases=("rsaencryption", "rsakeyx", "rsasign", "rsa_keyx", "rsaoaep", "rsapss",
                "rsassapkcs1v15", "rsaesoaep", "pkcs1v15", "pkcs1_v1_5", "rsa1_5")),
    _a("DSA", "signature", "deprecated", 0, _SIG, oids=("1.2.840.10040.4.1",),
       aliases=("dsaencryption", "dss", "sshdss", "dsssign", "calgdsssign"),
       note="DSA signature generation is no longer approved (FIPS 186-5)."),
    _a("DH", "key-agree", "shor-broken", 0, _KA, oids=("1.2.840.113549.1.3.1",),
       aliases=("diffiehellman", "ffdh", "dhe", "edh", "dhkeyagreement", "dhephem", "calgdhephem")),
    _a("ECDH", "key-agree", "shor-broken", 0, _KA, oids=("1.3.132.1.12",),
       aliases=("ecdhe", "ecdiffiehellman")),
    _a("ECDSA", "signature", "shor-broken", 0, _SIG, oids=("1.2.840.10045.2.1",),
       aliases=("ec", "ecpublickey", "ecdsa_sign", "ecc")),
    _a("Ed25519", "signature", "shor-broken", 0, _SIG, family="EdDSA", oids=("1.3.101.112",),
       aliases=("sshed25519", "ed25519dalek", "eddsa")),
    _a("Ed448", "signature", "shor-broken", 0, _SIG, family="EdDSA", oids=("1.3.101.113",)),
    _a("X25519", "key-agree", "shor-broken", 0, _KA, oids=("1.3.101.110",),
       aliases=("curve25519", "x25519dalek", "curve25519sha256")),
    _a("X448", "key-agree", "shor-broken", 0, _KA, oids=("1.3.101.111",), aliases=("curve448",)),
    # ── Post-quantum ─────────────────────────────────────────────────────
    _a("ML-KEM-512", "kem", "pq-adequate", 1, _KEM, family="ML-KEM",
       oids=("2.16.840.1.101.3.4.4.1",), aliases=("kyber512", "mlkem512"),
       note="Structured (module) lattice; see the NAPQES lattice statement (Dec 2026)."),
    _a("ML-KEM-768", "kem", "pq-adequate", 3, _KEM, family="ML-KEM",
       oids=("2.16.840.1.101.3.4.4.2",), aliases=("kyber768", "mlkem768", "kyber"),
       note="Structured (module) lattice; see the NAPQES lattice statement (Dec 2026)."),
    _a("ML-KEM-1024", "kem", "pq-adequate", 5, _KEM, family="ML-KEM",
       oids=("2.16.840.1.101.3.4.4.3",), aliases=("kyber1024", "mlkem1024"),
       note="Structured (module) lattice; see the NAPQES lattice statement (Dec 2026)."),
    _a("FrodoKEM-640", "kem", "pq-adequate", 1, _KEM, family="FrodoKEM",
       aliases=("frodokem640shake", "frodo640", "frodokem640aes")),
    _a("FrodoKEM-976", "kem", "pq-adequate", 3, _KEM, family="FrodoKEM",
       aliases=("frodokem976shake", "frodo976")),
    _a("FrodoKEM-1344", "kem", "pq-adequate", 5, _KEM, family="FrodoKEM",
       aliases=("frodokem1344shake", "frodo1344", "frodokem", "pqcryptofrodo")),
    _a("X25519MLKEM768", "kem", "pq-adequate", 3, _KEM, family="Hybrid",
       aliases=("x25519kyber768", "x25519kyber768draft00", "mlkem768x25519",
                "mlkem768x25519sha256"),
       note="Hybrid: classical X25519 + ML-KEM-768."),
    _a("sntrup761x25519", "kem", "pq-adequate", 3, _KEM, family="Hybrid",
       aliases=("sntrup761x25519sha512",), note="Hybrid: Streamlined NTRU Prime + X25519."),
    _a("ML-DSA-44", "signature", "pq-adequate", 2, _SIG, family="ML-DSA",
       oids=("2.16.840.1.101.3.4.3.17",), aliases=("dilithium2", "mldsa44")),
    _a("ML-DSA-65", "signature", "pq-adequate", 3, _SIG, family="ML-DSA",
       oids=("2.16.840.1.101.3.4.3.18",), aliases=("dilithium3", "mldsa65", "dilithium")),
    _a("ML-DSA-87", "signature", "pq-adequate", 5, _SIG, family="ML-DSA",
       oids=("2.16.840.1.101.3.4.3.19",), aliases=("dilithium5", "mldsa87")),
    _a("SLH-DSA", "signature", "pq-adequate", 1, _SIG, aliases=("sphincs", "sphincsplus", "slhdsa")),
    _a("FN-DSA", "signature", "pq-adequate", 1, _SIG, aliases=("falcon", "falcon512", "fndsa")),
    _a("LMS", "signature", "pq-adequate", 3, _SIG, aliases=("hsslms",)),
    _a("XMSS", "signature", "pq-adequate", 3, _SIG),
    # ── Symmetric ciphers ────────────────────────────────────────────────
    _a("DES", "block-cipher", "classically-broken", 0, _ENC, oids=("1.3.14.3.2.7",),
       aliases=("singledes", "calgdes", "descbc")),
    _a("3DES", "block-cipher", "deprecated", 0, _ENC, oids=("1.2.840.113549.3.7",),
       aliases=("tripledes", "desede", "des3", "desede3", "desede3cbc", "tdea", "calg3des",
                "3desede", "3desedecbc", "des_ede3_cbc"),
       note="64-bit block (Sweet32); disallowed for encryption by NIST after 2023."),
    _a("RC4", "stream-cipher", "classically-broken", 0, _ENC,
       aliases=("arcfour", "arc4", "calgrc4", "arcfour128", "arcfour256", "rc4128")),
    _a("RC2", "block-cipher", "classically-broken", 0, _ENC, aliases=("calgrc2", "arc2")),
    _a("Blowfish", "block-cipher", "deprecated", 0, _ENC, aliases=("bf", "blowfishcbc"),
       note="64-bit block size."),
    _a("IDEA", "block-cipher", "deprecated", 0, _ENC, note="64-bit block size."),
    _a("ECB", "other", "classically-broken", 0, _ENC, family="Mode",
       note="ECB mode leaks plaintext structure regardless of the cipher."),
    _a("AES", "block-cipher", "grover-weakened", 1, _ENC,
       aliases=("rijndael", "calgaes", "aesgcm", "aescbc", "aesctr", "aes-gcm"),
       note="Key size not determined; AES-128 is Grover-weakened, AES-256 is quantum-adequate."),
    _a("AES-128", "block-cipher", "grover-weakened", 1, _ENC, family="AES",
       oids=("2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.6"), aliases=("calgaes128",)),
    _a("AES-192", "block-cipher", "pq-adequate", 3, _ENC, family="AES", aliases=("calgaes192",)),
    _a("AES-256", "block-cipher", "pq-adequate", 5, _ENC, family="AES",
       oids=("2.16.840.1.101.3.4.1.42", "2.16.840.1.101.3.4.1.46"), aliases=("calgaes256",)),
    _a("Camellia-128", "block-cipher", "grover-weakened", 1, _ENC, family="Camellia"),
    _a("Camellia-256", "block-cipher", "pq-adequate", 5, _ENC, family="Camellia"),
    _a("ChaCha20-Poly1305", "ae", "pq-adequate", 5, _ENC, family="ChaCha20",
       aliases=("chacha20poly1305", "xchacha20poly1305", "chacha20poly1305openssh")),
    _a("ChaCha20", "stream-cipher", "pq-adequate", 5, _ENC, aliases=("salsa20",)),
    _a("NAPQES-v8", "ae", "pq-adequate", 5, _ENC, family="NAPQES", aliases=("napqes",)),
    # ── Hashes ───────────────────────────────────────────────────────────
    _a("MD4", "hash", "classically-broken", 0, _HASH),
    _a("MD5", "hash", "classically-broken", 0, _HASH, oids=("1.2.840.113549.2.5",),
       aliases=("calgmd5", "md5sum")),
    _a("SHA-1", "hash", "classically-broken", 0, _HASH, oids=("1.3.14.3.2.26",),
       aliases=("sha", "sha1", "calgsha1", "calgsha", "sha160")),
    _a("SHA-224", "hash", "pq-adequate", 1, _HASH, family="SHA-2"),
    _a("SHA-256", "hash", "pq-adequate", 2, _HASH, family="SHA-2",
       oids=("2.16.840.1.101.3.4.2.1",), aliases=("calgsha256",)),
    _a("SHA-384", "hash", "pq-adequate", 4, _HASH, family="SHA-2", oids=("2.16.840.1.101.3.4.2.2",)),
    _a("SHA-512", "hash", "pq-adequate", 5, _HASH, family="SHA-2", oids=("2.16.840.1.101.3.4.2.3",)),
    _a("SHA-2", "hash", "pq-adequate", 2, _HASH, aliases=("sha2",)),
    _a("SHA3-256", "hash", "pq-adequate", 2, _HASH, family="SHA-3", aliases=("sha3",)),
    _a("SHA3-384", "hash", "pq-adequate", 4, _HASH, family="SHA-3"),
    _a("SHA3-512", "hash", "pq-adequate", 5, _HASH, family="SHA-3"),
    _a("SHAKE256", "xof", "pq-adequate", 5, ("digest",), family="SHA-3"),
    _a("RIPEMD-160", "hash", "deprecated", 0, _HASH, aliases=("ripemd160", "rmd160")),
    # ── MACs / KDFs ──────────────────────────────────────────────────────
    _a("HMAC-MD5", "mac", "deprecated", 0, _MAC, family="HMAC", aliases=("hmacmd5", "calghmacmd5")),
    _a("HMAC-SHA1", "mac", "deprecated", 1, _MAC, family="HMAC", aliases=("hmacsha", "hmacsha1")),
    _a("HMAC-SHA256", "mac", "pq-adequate", 5, _MAC, family="HMAC",
       aliases=("hmacsha256", "hmacsha2256", "hs256")),
    _a("HMAC-SHA384", "mac", "pq-adequate", 5, _MAC, family="HMAC", aliases=("hmacsha2384",)),
    _a("HMAC-SHA512", "mac", "pq-adequate", 5, _MAC, family="HMAC", aliases=("hmacsha2512",)),
    _a("HMAC", "mac", "pq-adequate", 2, _MAC, note="Hash not determined."),
    _a("UMAC-64", "mac", "deprecated", 0, _MAC, aliases=("umac64",), note="64-bit tag."),
    _a("UMAC-128", "mac", "pq-adequate", 1, _MAC, aliases=("umac128",)),
    _a("Poly1305", "mac", "pq-adequate", 5, _MAC),
    _a("PBKDF2", "kdf", "pq-adequate", 2, ("keyderive",)),
    _a("HKDF", "kdf", "pq-adequate", 2, ("keyderive",)),
    _a("scrypt", "kdf", "pq-adequate", 2, ("keyderive",)),
    _a("Argon2", "kdf", "pq-adequate", 2, ("keyderive",), aliases=("argon2id", "argon2i")),
    _a("bcrypt", "kdf", "pq-adequate", 2, ("keyderive",)),
    # ── Protocol versions (seen in code and configs) ─────────────────────
    _a("SSLv2", "other", "classically-broken", 0, family="TLS", aliases=("ssl2", "sslv20")),
    _a("SSLv3", "other", "classically-broken", 0, family="TLS", aliases=("ssl3", "sslv30", "versionssl30")),
    _a("TLS1.0", "other", "deprecated", 0, family="TLS",
       aliases=("tlsv1", "tls1", "tls10", "tlsv10", "versiontls10", "tlsv1method")),
    _a("TLS1.1", "other", "deprecated", 0, family="TLS",
       aliases=("tlsv11", "tls11", "versiontls11", "tlsv11method")),
]

# Normalised alias -> (canonical name, implied param)
_ALIASES: dict[str, tuple[str, str | None]] = {}
_BY_NAME: dict[str, AlgInfo] = {}
_BY_OID: dict[str, AlgInfo] = {}


def norm(s: str) -> str:
    """Normalise an algorithm spelling: lowercase, drop separators and vendor suffixes."""
    s = s.lower().strip()
    s = s.replace("@openssh.com", "").replace("@libssh.org", "")
    return re.sub(r"[^a-z0-9.]", "", s).replace(".", "")


for _info in CATALOG:
    _BY_NAME[_info.name] = _info
    _ALIASES[norm(_info.name)] = (_info.name, None)
    for _al in _info.aliases:
        _ALIASES[norm(_al)] = (_info.name, None)
    for _oid in _info.oids:
        _BY_OID[_oid] = _info

# Curve spellings -> canonical NIST / named curve
CURVES = {
    "secp256r1": "P-256", "prime256v1": "P-256", "p256": "P-256", "nistp256": "P-256",
    "x962p256v1": "P-256", "ecdsap256": "P-256", "ecdhp256": "P-256",
    "secp384r1": "P-384", "p384": "P-384", "nistp384": "P-384",
    "secp521r1": "P-521", "p521": "P-521", "nistp521": "P-521",
    "secp224r1": "P-224", "p224": "P-224", "nistp224": "P-224",
    "secp192r1": "P-192", "prime192v1": "P-192", "p192": "P-192",
    "secp256k1": "secp256k1",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1",
}
CURVE_BITS = {"P-192": 192, "P-224": 224, "P-256": 256, "P-384": 384, "P-521": 521,
              "secp256k1": 256, "brainpoolP256r1": 256, "brainpoolP384r1": 384,
              "brainpoolP512r1": 512}


def norm_curve(curve: str | None) -> str | None:
    if not curve:
        return None
    return CURVES.get(norm(curve), curve)


# Regex fallbacks for spellings with embedded sizes / modes.
_PATTERNS: list[tuple[re.Pattern, str, str | None]] = [
    (re.compile(r"^(?:calg)?aes[-_]?(128|192|256)"), "AES-{1}", None),
    (re.compile(r"^(?:des[-_]?ede3?|3des|tripledes|desede|des3|des[-_]cbc3)"), "3DES", None),
    (re.compile(r"^des([-_](cbc|ecb|cfb|ofb))?$"), "DES", None),
    (re.compile(r"^(rc4|arcfour)"), "RC4", None),
    (re.compile(r"^(bf|blowfish)[-_]"), "Blowfish", None),
    (re.compile(r"^camellia[-_]?(128|256)"), "Camellia-{1}", None),
    (re.compile(r"^x?chacha20[-_]?poly1305"), "ChaCha20-Poly1305", None),
    (re.compile(r"^aes[-_]"), "AES", None),
    (re.compile(r"^ecdsa[-_]?(?:sha2[-_])?(?:nist)?p[-_]?(256|384|521)"), "ECDSA", "P-{1}"),
    (re.compile(r"^ecdh[-_]?(?:sha2[-_])?(?:nist)?p[-_]?(256|384|521)"), "ECDH", "P-{1}"),
    (re.compile(r"^rsa[-_]?(\d{3,5})$"), "RSA", "{1}"),
    (re.compile(r"^(?:rsa[-_]sha2[-_](?:256|512)|ssh[-_]rsa|rsa[-_]pkcs1|rsa[-_]pss|rsassa)"), "RSA", None),
    (re.compile(r"^diffie[-_]hellman[-_]group1[-_]"), "DH", "1024"),
    (re.compile(r"^diffie[-_]hellman[-_]group14[-_]"), "DH", "2048"),
    (re.compile(r"^diffie[-_]hellman[-_]group15[-_]"), "DH", "3072"),
    (re.compile(r"^diffie[-_]hellman[-_]group16[-_]"), "DH", "4096"),
    (re.compile(r"^diffie[-_]hellman[-_]group18[-_]"), "DH", "8192"),
    (re.compile(r"^diffie[-_]hellman[-_]group[-_]exchange"), "DH", None),
    (re.compile(r"^hmac[-_]sha2[-_](256|512)"), "HMAC-SHA{1}", None),
    (re.compile(r"^hmac[-_]sha1"), "HMAC-SHA1", None),
    (re.compile(r"^hmac[-_]md5"), "HMAC-MD5", None),
    (re.compile(r"^umac[-_](64|128)"), "UMAC-{1}", None),
    (re.compile(r"^sha[-_]?(224|256|384|512)$"), "SHA-{1}", None),
    (re.compile(r"^sha3[-_](256|384|512)$"), "SHA3-{1}", None),
    (re.compile(r"^frodo(?:kem)?[-_]?(640|976|1344)"), "FrodoKEM-{1}", None),
    (re.compile(r"^(?:ml[-_]?kem|kyber)[-_]?(512|768|1024)"), "ML-KEM-{1}", None),
    (re.compile(r"^(?:ml[-_]?dsa)[-_]?(44|65|87)"), "ML-DSA-{1}", None),
]

_COMBINED_SIG = re.compile(
    r"^(md2|md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512|sha3-?256|sha3-?384|sha3-?512)"
    r"[-_ ]?with[-_ ]?(rsa|dsa|ecdsa|rsassa-?pss|rsaandmgf1)(?:encryption)?$",
    re.IGNORECASE)


@dataclass
class Resolved:
    info: AlgInfo
    param: str | None
    status: str
    name: str  # display name (may differ from info.name for combined signatures)


def get(name: str) -> AlgInfo | None:
    return _BY_NAME.get(name)


def from_oid(oid: str) -> AlgInfo | None:
    return _BY_OID.get(oid)


def classify(info: AlgInfo, param: str | None) -> str:
    """Status of ``info`` at ``param`` (key bits / curve)."""
    status = info.status
    bits = None
    if param:
        if param.isdigit():
            bits = int(param)
        elif param in CURVE_BITS:
            bits = CURVE_BITS[param]
    if info.name in ("RSA", "DH", "DSA") and bits:
        if bits < 1024:
            return "classically-broken"
        if bits < 2048:
            return "deprecated"
    if info.name in ("ECDSA", "ECDH") and bits and bits < 224:
        return "deprecated"
    return status


def lookup(raw: str, param: str | None = None) -> Resolved | None:
    """Map any spelling to a catalog entry. Returns ``None`` if unknown."""
    if not raw:
        return None
    m = _COMBINED_SIG.match(raw.strip())
    if m:
        return combined_signature(m.group(2), m.group(1), param)
    key = norm(raw)
    hit = _ALIASES.get(key)
    if hit is None:
        low = raw.lower().strip().replace("@openssh.com", "")
        for pat, tmpl, ptmpl in _PATTERNS:
            pm = pat.match(low)
            if pm:
                g = pm.groups()
                name = tmpl.replace("{1}", g[0]) if g and g[0] else tmpl
                p = ptmpl.replace("{1}", g[0]) if ptmpl and g and g[0] else ptmpl
                hit = (name, p)
                break
    if hit is None:
        if key in CURVES:  # bare curve name, e.g. "prime256v1"
            hit = ("ECDSA", CURVES[key])
        else:
            return None
    name, implied = hit
    info = _BY_NAME.get(name)
    if info is None:
        return None
    p = param or implied
    if info.name in ("ECDSA", "ECDH"):
        p = norm_curve(p)
    return Resolved(info, p, classify(info, p), info.name)


_HASH_NAMES = {"md2": "MD5", "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224",
               "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
               "sha3256": "SHA3-256", "sha3384": "SHA3-384", "sha3512": "SHA3-512"}


def combined_signature(scheme: str, hash_name: str | None, param: str | None = None) -> Resolved:
    """Resolve e.g. sha1WithRSAEncryption: status = worst(scheme, hash)."""
    s = norm(scheme)
    scheme_name = {"rsa": "RSA", "rsassapss": "RSA", "rsaandmgf1": "RSA",
                   "dsa": "DSA", "ecdsa": "ECDSA"}.get(s, scheme.upper())
    info = _BY_NAME.get(scheme_name, _BY_NAME["RSA"])
    h = _HASH_NAMES.get(norm(hash_name or ""), None)
    hinfo = _BY_NAME.get(h) if h else None
    status = worst(classify(info, param), hinfo.status if hinfo else None)
    display = f"{h or 'unknown-hash'}with{scheme_name}"
    sig_info = AlgInfo(display, "signature", status, 0, _SIG, family=scheme_name)
    return Resolved(sig_info, param, status, display)


# ── TLS cipher suites ────────────────────────────────────────────────────
@dataclass
class SuiteParts:
    name: str
    kex: str | None
    auth: str | None
    cipher: str | None
    mac: str | None
    tls13: bool = False


def parse_tls_cipher(name: str) -> SuiteParts:
    """Split an IANA (TLS_ECDHE_RSA_WITH_...) or OpenSSL (ECDHE-RSA-...) suite name."""
    n = name.strip().upper()
    if n.startswith("TLS_") and "_WITH_" not in n:
        # TLS 1.3: TLS_AES_128_GCM_SHA256 / TLS_CHACHA20_POLY1305_SHA256
        body = n[4:]
        cipher, mac = _split_cipher_mac(body.replace("_", "-"))
        return SuiteParts(name, None, None, cipher, mac, tls13=True)
    if "_WITH_" in n:
        left, right = n.split("_WITH_", 1)
        left = left.removeprefix("TLS_").removeprefix("SSL_")
        parts = left.split("_")
        kex, auth = _kex_auth(parts)
        cipher, mac = _split_cipher_mac(right.replace("_", "-"))
        return SuiteParts(name, kex, auth, cipher, mac)
    # OpenSSL style
    parts = n.split("-")
    lead = []
    while parts and parts[0] in ("ECDHE", "DHE", "EDH", "ECDH", "DH", "RSA", "ECDSA",
                                 "DSS", "PSK", "ADH", "AECDH", "SRP", "ANON", "EXP", "EXPORT"):
        lead.append(parts.pop(0))
    kex, auth = _kex_auth(lead) if lead else ("RSA", "RSA")
    cipher, mac = _split_cipher_mac("-".join(parts))
    return SuiteParts(name, kex, auth, cipher, mac)


def _kex_auth(parts: list[str]) -> tuple[str | None, str | None]:
    p = [x for x in parts if x not in ("EXP", "EXPORT")]
    if not p:
        return None, None
    kex_map = {"ECDHE": "ECDH", "ECDH": "ECDH", "DHE": "DH", "EDH": "DH", "DH": "DH",
               "RSA": "RSA", "PSK": "PSK", "ADH": "DH", "AECDH": "ECDH", "SRP": "SRP"}
    kex = kex_map.get(p[0], p[0])
    auth = None
    if len(p) > 1:
        auth = {"RSA": "RSA", "ECDSA": "ECDSA", "DSS": "DSA", "ANON": "anon",
                "PSK": "PSK"}.get(p[1], p[1])
    elif p[0] == "RSA":
        auth = "RSA"
    elif p[0] in ("ADH", "AECDH"):
        auth = "anon"
    return kex, auth


def _split_cipher_mac(s: str) -> tuple[str | None, str | None]:
    s = s.strip("-")
    m = re.match(r"^(.*?)-?(SHA384|SHA256|SHA512|SHA|MD5|NULL)?$", s)
    cipher, mac = (m.group(1), m.group(2)) if m else (s, None)
    if cipher and cipher.endswith(("GCM", "CCM", "POLY1305", "CCM-8", "CCM8")):
        mac = "AEAD"
    # TLS suite MACs are HMACs: "SHA" is HMAC-SHA1 (deprecated), not raw SHA-1.
    mac = {"SHA": "HMAC-SHA1", "SHA256": "HMAC-SHA256", "SHA384": "HMAC-SHA384",
           "SHA512": "HMAC-SHA512", "MD5": "HMAC-MD5"}.get(mac, mac)
    return cipher or None, mac


# ── SSH algorithm names ──────────────────────────────────────────────────
SSH_IGNORE = ("ext-info-", "kex-strict-", "none")


def lookup_ssh(name: str) -> Resolved | None:
    n = name.lower().replace("@openssh.com", "").replace("@libssh.org", "")
    if n.startswith(SSH_IGNORE) or n in ("zlib",):
        return None
    n = n.removesuffix("-etm")
    if n.startswith("ssh-rsa-cert") or n == "ssh-rsa":
        # ssh-rsa = RSA keys with SHA-1 signatures
        return combined_signature("rsa", "sha1")
    n = n.removeprefix("sk-")
    if n.startswith("ecdh-sha2-"):
        return lookup("ECDH", norm_curve(n.split("-")[-1]))
    if n.startswith("ecdsa-sha2-"):
        return lookup("ECDSA", norm_curve(n.split("-")[2]))
    if n in ("curve25519-sha256",):
        return lookup("X25519")
    return lookup(n)
