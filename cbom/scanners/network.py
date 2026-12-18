"""Live TLS and SSH endpoint probing.

cbom:ignore-file - legacy TLS versions here are deliberate probes, not usage.

Only the targets named on the command line are contacted.  There is no
range or port sweeping.  Scan only systems you are authorised to assess.

TLS: one normal handshake (negotiated version, cipher suite, peer certificate
chain).  With ``enum=True``, a few extra handshakes restricted to TLS 1.0 /
1.1 and to legacy cipher families (static-RSA key exchange, 3DES, RC4, NULL,
EXPORT) show which legacy options the server still accepts.  An option the
local OpenSSL build cannot offer is reported as "untestable", not "refused".

Limit: Python's ``ssl`` module does not expose the TLS 1.3 key-exchange group
(where available, ``SSLSocket.group()`` is used).  When it is unknown,
classical (EC)DHE is assumed and marked low confidence.

SSH: exchange identification strings, read the server's KEXINIT and record
the offered kex, host-key, cipher and MAC lists.  No authentication is
attempted.
"""

from __future__ import annotations

import socket
import ssl
import struct
from dataclasses import dataclass

from cryptography import x509

from .. import catalog
from ..model import CryptoAsset, Location, ScanResult
from . import files

SCANNER = "network"
CLIENT_BANNER = b"SSH-2.0-napqes_cbom_0.1\r\n"


def parse_target(target: str, default_port: int) -> tuple[str, int]:
    t = target.strip()
    for prefix in ("tls://", "ssh://", "https://"):
        t = t.removeprefix(prefix)
    t = t.rstrip("/")
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        return host, int(rest.lstrip(":") or default_port)
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    return t, default_port


def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return True
    except OSError:
        return False


# ── TLS ──────────────────────────────────────────────────────────────────
def _ctx(minv=None, maxv=None, ciphers: str | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if minv is not None:
        ctx.minimum_version = minv
    if maxv is not None:
        ctx.maximum_version = maxv
    if ciphers:
        ctx.set_ciphers(ciphers)
    return ctx


@dataclass
class TlsSession:
    version: str | None
    cipher: str | None
    bits: int | None
    group: str | None
    chain_der: list[bytes]


def _handshake(host: str, port: int, ctx: ssl.SSLContext, timeout: float) -> TlsSession:
    sni = None if _is_ip(host) else host
    with socket.create_connection((host, port), timeout=timeout) as raw,             ctx.wrap_socket(raw, server_hostname=sni) as s:
            name, _proto, bits = s.cipher() or (None, None, None)
            group = None
            if hasattr(s, "group"):
                try:
                    group = s.group()
                except (ssl.SSLError, ValueError, AttributeError):
                    group = None
            chain: list[bytes] = []
            getter = getattr(s, "get_unverified_chain", None)
            if getter:
                try:
                    for c in getter() or []:
                        chain.append(c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER))
                except (ssl.SSLError, ValueError, AttributeError):
                    chain = []
            if not chain:
                der = s.getpeercert(binary_form=True)
                if der:
                    chain = [der]
            return TlsSession(s.version(), name, bits, group, chain)


_VERSION_ALG = {"SSLv3": "SSLv3", "TLSv1": "TLS1.0", "TLSv1.1": "TLS1.1"}

LEGACY_PROBES = [
    ("static-RSA key exchange", "kRSA:@SECLEVEL=0"),
    ("3DES", "3DES:@SECLEVEL=0"),
    ("RC4", "RC4:@SECLEVEL=0"),
    ("NULL cipher", "eNULL:@SECLEVEL=0"),
    ("EXPORT", "EXP:@SECLEVEL=0"),
    ("anonymous DH", "aNULL:@SECLEVEL=0"),
]


def scan_tls(target: str, result: ScanResult, timeout: float = 5.0, enum: bool = False) -> None:
    host, port = parse_target(target, 443)
    where = f"tls://{host}:{port}"
    result.scanned_targets += 1
    legacy_only = False
    try:
        sess = _handshake(host, port, _ctx(), timeout)
    except ssl.SSLError as first:
        # A modern client profile was refused; the server may speak only legacy
        # suites (static RSA, 3DES, TLS 1.0).  Exactly what the inventory needs.
        try:
            sess = _handshake(host, port, _ctx(ssl.TLSVersion.MINIMUM_SUPPORTED, None, "ALL:@SECLEVEL=0"),
                              timeout)
            legacy_only = True
        except (OSError, ssl.SSLError, ValueError) as e:
            result.errors.append(f"{where}: TLS handshake failed: {first}; legacy retry: {e}")
            return
    except OSError as e:
        result.errors.append(f"{where}: TLS handshake failed: {e}")
        return

    refs: list[str] = []
    statuses: list[str] = []

    def alg(raw: str | None, why: str, param: str | None = None, conf: str = "high") -> str | None:
        if not raw:
            return None
        res = catalog.lookup(raw, param)
        ref = result.add_algorithm(raw, Location(where, None, why), SCANNER, param, conf, resolved=res)
        if ref:
            refs.append(ref)
            statuses.append(res.status)
        return ref

    alg(_VERSION_ALG.get(sess.version or ""), f"negotiated {sess.version}")
    parts = catalog.parse_tls_cipher(sess.cipher or "")
    kex_status = "unknown"
    if parts.tls13:
        if sess.group:
            alg(sess.group, f"TLS 1.3 group {sess.group}")
            r = catalog.lookup(sess.group)
            kex_status = r.status if r else "unknown"
        else:
            alg("ECDH", "TLS 1.3 key exchange assumed (EC)DHE; group not observable via Python ssl",
                conf="low")
            kex_status = "shor-broken"
    elif parts.kex:
        alg(parts.kex, f"key exchange of {sess.cipher}")
        r = catalog.lookup(parts.kex)
        kex_status = r.status if r else "unknown"
    alg(parts.cipher, f"cipher of {sess.cipher}")
    if parts.mac and parts.mac != "AEAD":
        alg(parts.mac, f"MAC of {sess.cipher}")

    cert_refs = []
    for i, der in enumerate(sess.chain_der):
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError:
            continue
        ca = files._certificate(cert, Location(where, None, "peer certificate" if i == 0 else f"chain[{i}]"), result)
        cert_refs.append(ca.bom_ref)
        if i == 0:
            statuses.append(ca.status)

    accepted: dict[str, str] = {}
    if enum:
        accepted = _enumerate_legacy(host, port, timeout, where, result, refs, statuses)
        if accepted.get("static-RSA key exchange") == "accepted":
            kex_status = catalog.worst(kex_status, "shor-broken")

    result.add(CryptoAsset(
        asset_type="protocol", name=f"TLS {host}:{port}", scanner=SCANNER,
        primitive="key-agree", status=catalog.worst(*statuses, kex_status),
        locations=[Location(where, None, f"{sess.version} {sess.cipher}")],
        related=list(dict.fromkeys(refs + cert_refs)),
        metadata={"protocol": "tls", "host": host, "port": port, "version": sess.version,
                  "cipher_suite": sess.cipher, "cipher_bits": sess.bits, "group": sess.group,
                  "kex": parts.kex or ("(EC)DHE?" if parts.tls13 else None),
                  "kex_status": kex_status, "legacy_options": accepted,
                  "legacy_client_required": legacy_only,
                  "certificate_refs": cert_refs}),
        dedupe_key=where)


def _enumerate_legacy(host, port, timeout, where, result, refs, statuses) -> dict[str, str]:
    out: dict[str, str] = {}
    versions = [("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)]
    for label, v in versions:
        try:
            ctx = _ctx(v, v, "ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            out[label] = "untestable"
            continue
        out[label] = _try(host, port, ctx, timeout)
        if out[label] == "accepted":
            name = "TLS1.0" if v == ssl.TLSVersion.TLSv1 else "TLS1.1"
            ref = result.add_algorithm(name, Location(where, None, f"server accepts {label}"), SCANNER)
            refs.append(ref)
            statuses.append(catalog.get(name).status)
    for label, spec in LEGACY_PROBES:
        try:
            ctx = _ctx(None, ssl.TLSVersion.TLSv1_2, spec)
        except (ValueError, ssl.SSLError):
            out[label] = "untestable"
            continue
        status = _try(host, port, ctx, timeout, want_cipher=True)
        if status.startswith("accepted"):
            negotiated = status.split(":", 1)[1] if ":" in status else ""
            out[label] = "accepted"
            parts = catalog.parse_tls_cipher(negotiated) if negotiated else None
            for raw in (parts.kex, parts.cipher) if parts else ():
                res = catalog.lookup(raw) if raw else None
                if res:
                    ref = result.add_algorithm(raw, Location(where, None, f"server accepts {label}: {negotiated}"),
                                               SCANNER, resolved=res)
                    refs.append(ref)
                    statuses.append(res.status)
        else:
            out[label] = status
    return out


def _try(host, port, ctx, timeout, want_cipher=False) -> str:
    try:
        s = _handshake(host, port, ctx, timeout)
    except ssl.SSLError:
        return "refused"
    except OSError as e:
        return f"error: {e}"
    return f"accepted:{s.cipher}" if want_cipher else "accepted"


# ── SSH ──────────────────────────────────────────────────────────────────
KEXINIT_FIELDS = ("kex", "host_key", "cipher_c2s", "cipher_s2c", "mac_c2s", "mac_s2c",
                  "compression_c2s", "compression_s2c", "lang_c2s", "lang_s2c")


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    """Parse an SSH_MSG_KEXINIT payload (RFC 4253 section 7.1)."""
    if not payload or payload[0] != 20:
        raise ValueError("not a KEXINIT message")
    off = 17  # msg byte + 16-byte cookie
    out: dict[str, list[str]] = {}
    for f in KEXINIT_FIELDS:
        (n,) = struct.unpack(">I", payload[off:off + 4])
        raw = payload[off + 4:off + 4 + n]
        if len(raw) != n:
            raise ValueError("truncated KEXINIT")
        out[f] = [x for x in raw.decode("ascii", "replace").split(",") if x]
        off += 4 + n
    return out


class _Reader:
    def __init__(self, sock: socket.socket):
        self.sock, self.buf = sock, b""

    def _fill(self, n: int) -> None:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("connection closed")
            self.buf += chunk

    def line(self) -> bytes:
        while b"\n" not in self.buf:
            if len(self.buf) > 8192:
                raise ValueError("no SSH identification string")
            self._fill(len(self.buf) + 1)
        ln, _, self.buf = self.buf.partition(b"\n")
        return ln.rstrip(b"\r")

    def take(self, n: int) -> bytes:
        self._fill(n)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def fetch_ssh_kexinit(host: str, port: int, timeout: float = 5.0) -> tuple[str, dict[str, list[str]]]:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(CLIENT_BANNER)
        r = _Reader(s)
        banner = b""
        for _ in range(50):
            banner = r.line()
            if banner.startswith(b"SSH-"):
                break
        else:
            raise ValueError("no SSH identification string")
        (plen,) = struct.unpack(">I", r.take(4))
        if plen > 256 * 1024:
            raise ValueError("implausible packet length")
        packet = r.take(plen)
        pad = packet[0]
        payload = packet[1:plen - pad]
        return banner.decode("ascii", "replace"), parse_kexinit(payload)


def scan_ssh(target: str, result: ScanResult, timeout: float = 5.0) -> None:
    host, port = parse_target(target, 22)
    where = f"ssh://{host}:{port}"
    result.scanned_targets += 1
    try:
        banner, kx = fetch_ssh_kexinit(host, port, timeout)
    except (OSError, ValueError, struct.error) as e:
        result.errors.append(f"{where}: SSH probe failed: {e}")
        return
    record_ssh(where, host, port, banner, kx, result)


def record_ssh(where: str, host: str, port: int, banner: str, kx: dict[str, list[str]],
               result: ScanResult) -> CryptoAsset:
    refs: list[str] = []
    kex_statuses: list[str] = []
    legacy: list[str] = []
    pq_kex: list[str] = []
    groups = (("kex", kx.get("kex", [])), ("host_key", kx.get("host_key", [])),
              ("cipher", sorted(set(kx.get("cipher_c2s", []) + kx.get("cipher_s2c", [])))),
              ("mac", sorted(set(kx.get("mac_c2s", []) + kx.get("mac_s2c", [])))))
    for field, names in groups:
        for name in names:
            res = catalog.lookup_ssh(name)
            if res is None:
                continue
            ref = result.add_algorithm(res.name, Location(where, None, f"offers {field} {name}"),
                                       SCANNER, res.param, resolved=res,
                                       primitive="signature" if field == "host_key" else None)
            if ref:
                refs.append(ref)
            if field == "kex":
                kex_statuses.append(res.status)
                if res.status == "pq-adequate":
                    pq_kex.append(name)
            if res.status in ("classically-broken", "deprecated"):
                legacy.append(f"{field}:{name}")
    kex_status = "pq-adequate" if pq_kex else catalog.worst(*kex_statuses)
    legacy_status = "deprecated" if legacy else None
    if any(catalog.lookup_ssh(n.split(":", 1)[1]).status == "classically-broken" for n in legacy):
        legacy_status = "classically-broken"
    return result.add(CryptoAsset(
        asset_type="protocol", name=f"SSH {host}:{port}", scanner=SCANNER, primitive="key-agree",
        status=catalog.worst(kex_status, legacy_status), locations=[Location(where, None, banner)],
        related=list(dict.fromkeys(refs)),
        metadata={"protocol": "ssh", "host": host, "port": port, "banner": banner,
                  "kex": kx.get("kex", []), "host_key": kx.get("host_key", []),
                  "ciphers": kx.get("cipher_s2c", []), "macs": kx.get("mac_s2c", []),
                  "pq_kex_offered": pq_kex, "legacy_offered": legacy, "kex_status": kex_status}),
        dedupe_key=where)
