"""Key-type policy: RSA below 4096 bits and EC P-256 must not be offered or accepted."""
from pathlib import Path
from unittest import mock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

APP = Path(__file__).resolve().parents[1]

import routes  # noqa: E402
import services  # noqa: E402  (config/models are stubbed in conftest.py)

ALLOWED = {"ec384", "ec521", "rsa4096", "rsa8192", "ed25519"}
PQC = {"mldsa44", "mldsa65", "mldsa87"}
REJECTED = ["ec256", "rsa2048", "rsa3072", "rsa1024", "rsa", "dsa"]


def test_key_type_set_is_exact():
    assert set(services.KEY_TYPES) == ALLOWED | PQC
    assert services.PQC_KEY_TYPES == PQC


@pytest.mark.parametrize("name", sorted(ALLOWED))
def test_generated_key_is_expected_algorithm(name):
    key = services.KEY_TYPES[name]()
    if name.startswith("rsa"):
        assert isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 4096
    elif name == "ed25519":
        assert isinstance(key, ed25519.Ed25519PrivateKey)
    else:
        assert isinstance(key, ec.EllipticCurvePrivateKey)


def test_rsa_sizes_match_names():
    for name, factory in services.KEY_TYPES.items():
        if name.startswith("rsa"):
            assert factory().key_size == int(name[3:]) >= 4096


@pytest.fixture
def client():
    from flask import Flask
    app = Flask(__name__)
    app.secret_key = "test"
    app.register_blueprint(routes.bp)
    c = app.test_client()
    with mock.patch.object(routes.models, "get_password_hash", return_value="hash"):
        with c.session_transaction() as s:
            s["user"] = "tester"
            s["pw"] = routes._password_stamp("tester")
        with mock.patch.object(routes.config, "ISSUE_ENABLED", True):
            yield c


def _post(client, key_type):
    return client.post("/api/issue", json={"cn": "host.example.com", "key_type": key_type})


@pytest.mark.parametrize("name", REJECTED)
def test_api_rejects_weak_key_types(client, name):
    with mock.patch.object(services, "issue_certificate") as issue:
        r = _post(client, name)
    assert r.status_code == 400
    issue.assert_not_called()


@pytest.mark.parametrize("name", sorted(ALLOWED))
def test_api_accepts_allowed_key_types(client, name):
    with mock.patch.object(services, "issue_certificate", return_value=(True, {})) as issue:
        r = _post(client, name)
    assert r.status_code == 200
    assert issue.call_args.args[2] == name


def test_ui_and_readme_do_not_offer_weak_rsa():
    html = (APP / "templates" / "index.html").read_text()
    readme = (APP.parents[1] / "README.md").read_text()
    for weak in ("rsa2048", "rsa3072", "RSA 2048", "RSA 3072", "ec256", "EC P-256"):
        assert weak not in html and weak not in readme
    assert "rsa4096" in html and "rsa8192" in html


# --- post-quantum (ML-DSA) ---------------------------------------------------

@pytest.mark.parametrize("name", sorted(PQC))
def test_pqc_csr_is_valid_and_signed_with_mldsa(name):
    from cryptography import x509
    key = services.KEY_TYPES[name]()
    csr = x509.load_pem_x509_csr(services._build_csr(key, "a.example.com", ["a.example.com"], "server"))
    assert csr.is_signature_valid
    assert csr.signature_algorithm_oid.dotted_string.startswith("2.16.840.1.101.3.4.3.")


@pytest.mark.parametrize("name", sorted(PQC))
def test_api_rejects_pqc_when_disabled(client, name):
    with mock.patch.object(routes.config, "PQC_ENABLED", False), \
         mock.patch.object(services, "issue_certificate") as issue:
        r = _post(client, name)
    assert r.status_code == 400
    issue.assert_not_called()


@pytest.mark.parametrize("name", sorted(PQC))
def test_api_accepts_pqc_when_enabled(client, name):
    with mock.patch.object(routes.config, "PQC_ENABLED", True), \
         mock.patch.object(services, "issue_certificate", return_value=(True, {})) as issue:
        r = _post(client, name)
    assert r.status_code == 200
    assert issue.call_args.args[2] == name


def test_pqc_issuance_skips_pkcs12():
    """PKCS#12 cannot hold ML-DSA keys: issuance must succeed with p12_b64=None."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    ca_key = services.KEY_TYPES["ec384"]()

    def fake_post(url, json, **kw):
        csr = x509.load_pem_x509_csr(json["csr"].encode())
        import datetime as dt
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(csr.subject)
                .public_key(csr.public_key()).serial_number(1)
                .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
                .sign(ca_key, services.hashes.SHA256()))
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        return mock.Mock(status_code=201, json=lambda: {"crt": pem, "ca": pem})

    with mock.patch.object(services, "_build_provisioner_token", return_value="t"), \
         mock.patch.object(services.requests, "post", side_effect=fake_post):
        ok, res = services.issue_certificate("a.example.com", [], "mldsa65", "server", "pw")
        assert ok and res["p12_b64"] is None and "BEGIN PRIVATE KEY" in res["key_pem"]
        ok, res = services.issue_certificate("a.example.com", [], "ec384", "server", "pw")
        assert ok and res["p12_b64"]


@pytest.mark.parametrize("curve,alg", [("P-256", "ES256"), ("P-384", "ES384"), ("P-521", "ES512")])
def test_provisioner_token_is_a_valid_jwt(curve, alg):
    """The provisioner JWT must verify with the matching public key (init-ca.sh uses P-521)."""
    import json

    import jwt
    from jwt.algorithms import ECAlgorithm

    key = ec.generate_private_key({"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}[curve]())
    jwk = json.loads(ECAlgorithm(ECAlgorithm.SHA256).to_jwk(key))
    cfg = services.config
    cfg.JWK_PROVISIONER_JWK, cfg.JWK_PROVISIONER_KID = jwk, "kid1"
    cfg.JWK_PROVISIONER_NAME, cfg.CA_AUDIENCE = "jwk", "https://ca.example.com:443"
    token = services._build_provisioner_token("sub", "/1.0/sign", {"sans": ["a.example.com"]})
    claims = jwt.decode(token, key.public_key(), algorithms=[alg], audience="https://ca.example.com:443/1.0/sign")
    assert claims["sub"] == "sub" and claims["sans"] == ["a.example.com"]
    assert jwt.get_unverified_header(token)["kid"] == "kid1"
