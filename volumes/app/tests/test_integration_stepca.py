"""
Live test against a real step-ca; skipped unless STEPCA_IT_URL is set.

  STEPCA_IT_URL=https://localhost:9443  STEPCA_IT_JWK=/path/revoke_jwk.json \\
  [STEPCA_IT_PQC=1]  pytest tests/test_integration_stepca.py

Set STEPCA_IT_PQC=1 only if that step-ca can sign ML-DSA (master build, Go>=1.27).
"""
import json
import os

import pytest
import services
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa

URL = os.environ.get("STEPCA_IT_URL")
pytestmark = pytest.mark.skipif(not URL, reason="STEPCA_IT_URL not set")

EXPECT = {
    "ec384": ec.EllipticCurvePublicKey,
    "ec521": ec.EllipticCurvePublicKey, "ed25519": ed25519.Ed25519PublicKey,
    "rsa4096": rsa.RSAPublicKey, "rsa8192": rsa.RSAPublicKey,
    "mldsa44": mldsa.MLDSA44PublicKey, "mldsa65": mldsa.MLDSA65PublicKey,
    "mldsa87": mldsa.MLDSA87PublicKey,
}
PQC = os.environ.get("STEPCA_IT_PQC") == "1"


@pytest.fixture(autouse=True)
def live_config():
    data = json.load(open(os.environ["STEPCA_IT_JWK"]))
    c = services.config
    c.CA_URL, c.CA_VERIFY = URL, False
    c.CA_AUDIENCE = URL
    c.JWK_PROVISIONER_NAME, c.JWK_PROVISIONER_KID = "jwk", data["kid"]
    c.JWK_PROVISIONER_JWK = data["jwk"]


@pytest.mark.parametrize("name", sorted(EXPECT))
def test_issue_real_certificate(name):
    if name.startswith("mldsa") and not PQC:
        pytest.skip("STEPCA_IT_PQC not set")
    ok, res = services.issue_certificate(f"{name}.example.com", [], name, "server", "pw")
    assert ok, res
    cert = x509.load_pem_x509_certificate(res["cert_pem"].encode())
    assert isinstance(cert.public_key(), EXPECT[name])
    assert cert.subject.rfc4514_string() == f"CN={name}.example.com"
    assert (res["p12_b64"] is None) == name.startswith("mldsa")


@pytest.mark.parametrize("validity", sorted(services.VALIDITY))
def test_real_validity_period(validity):
    ok, res = services.issue_certificate(f"v{validity}.example.com", [], validity=validity)
    assert ok, res
    cert = x509.load_pem_x509_certificate(res["cert_pem"].encode())
    hours = (cert.not_valid_after_utc - cert.not_valid_before_utc).total_seconds() / 3600
    assert hours == pytest.approx(int(services.VALIDITY[validity][:-1]), abs=0.1)   # backdate: 1 minute


@pytest.mark.parametrize("reason", sorted(services.REVOCATION_REASONS))
def test_real_revocation_with_reason(reason):
    ok, res = services.issue_certificate(f"r{reason}.example.com", [])
    assert ok, res
    serial = format(x509.load_pem_x509_certificate(res["cert_pem"].encode()).serial_number, "x")
    ok, message = services.revoke_via_api(serial, reason)
    assert ok, message
