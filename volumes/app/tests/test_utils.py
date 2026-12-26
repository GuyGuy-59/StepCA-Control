"""Certificate parsing helpers."""
import datetime as dt

import pytest
import services
import utils
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _cert(key, cn="host.example.com", sans=("host.example.com",), signer=None):
    signer = signer or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]) if cn else x509.Name([])
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(0xABC).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30)))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return b.sign(signer, hashes.SHA256())


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.mark.parametrize("name,expected", [
    ("ec384", "EC-384"), ("rsa4096", "RSA-4096"), ("ed25519", "Ed25519"),
    ("mldsa44", "ML-DSA-44"), ("mldsa65", "ML-DSA-65"), ("mldsa87", "ML-DSA-87"),
])
def test_key_type_labels(name, expected):
    info = utils.parse_certificate(_pem(_cert(services.KEY_TYPES[name]())))
    assert info["key_type"] == expected


def test_basic_fields():
    info = utils.parse_certificate(_pem(_cert(services.KEY_TYPES["ec384"]())))
    assert info["subject_cn"] == "host.example.com" and info["sans"] == ["host.example.com"]
    assert info["serial"] == "abc"


def test_certificate_without_cn_falls_back_to_san():
    info = utils.parse_certificate(_pem(_cert(services.KEY_TYPES["ec384"](), cn=None)))
    assert info["subject_cn"] == "host.example.com"


def test_garbage_is_not_a_certificate():
    assert utils.parse_certificate(b"not a certificate") is None
