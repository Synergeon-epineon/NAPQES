"""Runtime-generated crypto fixtures for the CBOM tests.

Nothing here is committed key material: every key and certificate is
generated fresh into a temporary directory, so secret scanners stay green.
"""

import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID


def rsa_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def make_cert(key, cn="test.example", hash_alg=None, days=365, ca=False, issuer_key=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(days=1))
               .not_valid_after(now + dt.timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    signer = issuer_key or key
    if isinstance(signer, ed25519.Ed25519PrivateKey):
        return builder.sign(signer, None)
    return builder.sign(signer, hash_alg or hashes.SHA256())


def sha1_cert_der(key, cn="legacy.example"):
    """A certificate labelled sha1WithRSAEncryption.

    Recent cryptography releases refuse to sign with SHA-1, so sign with SHA-256 and
    rewrite the signature-algorithm OID (same length, so the DER stays valid).
    The signature no longer verifies; parsing does not check it, and that
    mirrors what a scanner meets in the field.
    """
    der = make_cert(key, cn).public_bytes(serialization.Encoding.DER)
    sha256_rsa = bytes.fromhex("06092a864886f70d01010b")
    sha1_rsa = bytes.fromhex("06092a864886f70d010105")
    assert der.count(sha256_rsa) == 2
    return der.replace(sha256_rsa, sha1_rsa)


def pem_cert(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def pem_private(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def pem_private_encrypted(key, pw=b"pw"):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(pw))


def openssh_private(key, pw=None):
    enc = serialization.BestAvailableEncryption(pw) if pw else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, enc)


def openssh_public(key):
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)


def p12(key, cert, pw=None):
    enc = serialization.BestAvailableEncryption(pw) if pw else serialization.NoEncryption()
    return pkcs12.serialize_key_and_certificates(b"t", key, cert, None, enc)


__all__ = [
    "ec",
    "ed25519",
    "hashes",
    "make_cert",
    "openssh_private",
    "openssh_public",
    "p12",
    "pem_cert",
    "pem_private",
    "pem_private_encrypted",
    "rsa_key",
]
