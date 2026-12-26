"""Password change, validity periods, revocation reasons and certificate download."""
import base64
import datetime as dt
import io
import zipfile
from unittest import mock

import pytest
import routes
import services
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from test_routes import _login, anon, app, client, csrf, users  # noqa: F401  (fixtures)
from werkzeug.security import check_password_hash

NEW = "a-much-longer-password"


def _certificate(cn, issuer_cn):
    key = ec.generate_private_key(ec.SECP256R1())
    name = lambda v: x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, v)])  # noqa: E731
    now = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(issuer_cn))
            .public_key(key.public_key()).serial_number(255)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))


# --- password -------------------------------------------------------------------

def _change(c, current="secret", new=NEW, confirm=None, **extra):
    data = {"csrf": csrf(c), "current": current, "new": new, "confirm": new if confirm is None else confirm, **extra}
    return c.post("/account/password", data=data)


def test_password_change_keeps_this_session_and_ends_the_others(app, users):  # noqa: F811
    mine, other = app.test_client(), app.test_client()
    _login(mine)
    _login(other)
    assert _change(mine).status_code == 302
    assert check_password_hash(users.hashes["alice"], NEW)
    with mock.patch.object(routes.models, "load_certs", return_value=[]):
        assert mine.get("/api/certs").status_code == 200
        assert other.get("/api/certs").status_code == 401
    assert _login(app.test_client(), pw=NEW).status_code == 302


@pytest.mark.parametrize("kwargs", [
    {"current": "wrong"}, {"new": "short"}, {"confirm": "something-else-entirely"}, {"new": "x" * 257},
])
def test_password_change_refused(anon, users, kwargs):  # noqa: F811
    _login(anon)
    before = users.hashes["alice"]
    _change(anon, **kwargs)
    assert users.hashes["alice"] == before


def test_password_change_is_throttled(anon, users):  # noqa: F811
    _login(anon)
    for _ in range(routes._MAX_FAILURES):
        _change(anon, current="wrong")
    before = users.hashes["alice"]
    _change(anon)
    assert users.hashes["alice"] == before


def test_password_change_needs_the_second_factor(anon, users):  # noqa: F811
    _login(anon)
    users.mfa["alice"] = {"enabled": True, "secret": "JBSWY3DPEHPK3PXP", "last": 0, "recovery": []}
    before = users.hashes["alice"]
    _change(anon, code="000000x")
    assert users.hashes["alice"] == before


def test_password_change_needs_the_form_token(anon, users):  # noqa: F811
    _login(anon)
    assert anon.post("/account/password", data={"current": "secret", "new": NEW, "confirm": NEW}).status_code == 400


# --- validity and revocation reason ---------------------------------------------------

@pytest.mark.parametrize("validity", ["", "30d", "90d", "1y", "2y"])
def test_issue_passes_the_validity(client, validity):  # noqa: F811
    with mock.patch.object(services, "issue_certificate", return_value=(True, {})) as issue:
        r = client.post("/api/issue", json={"cn": "a.example.com", "validity": validity})
    assert r.status_code == 200 and issue.call_args.args[5] == (validity or "2y")


@pytest.mark.parametrize("validity", ["10y", "720h", 30, ["1y"]])
def test_issue_rejects_other_validities(client, validity):  # noqa: F811
    with mock.patch.object(services, "issue_certificate") as issue:
        assert client.post("/api/issue", json={"cn": "a.example.com", "validity": validity}).status_code == 400
    issue.assert_not_called()


def test_issue_sends_not_after_and_returns_a_zip():
    cert = _certificate("a.example.com", "ca").public_bytes(serialization.Encoding.PEM).decode()
    answer = mock.Mock(status_code=201, json=lambda: {"crt": cert, "ca": cert})
    with mock.patch.object(services, "_build_provisioner_token", return_value="t"), \
         mock.patch.object(services.requests, "post", return_value=answer) as post:
        ok, res = services.issue_certificate("a.example.com", [], validity="90d")
    assert ok and post.call_args.kwargs["json"]["notAfter"] == "2160h"
    names = zipfile.ZipFile(io.BytesIO(base64.b64decode(res["zip_b64"]))).namelist()
    assert {"a.example.com.crt", "a.example.com-chain.crt", "a.example.com.key"} <= set(names)


def test_revoke_passes_the_reason(client):  # noqa: F811
    with mock.patch.object(services, "revoke_via_api", return_value=(True, "ok")) as rev:
        assert client.post("/api/revoke", json={"serial": "ff", "reason": 4}).status_code == 200
    rev.assert_called_once_with("ff", 4)


@pytest.mark.parametrize("reason", [2, 6, 99, "1", True, None, 1.0])
def test_revoke_rejects_other_reasons(client, reason):  # noqa: F811
    with mock.patch.object(services, "revoke_via_api") as rev:
        assert client.post("/api/revoke", json={"serial": "ff", "reason": reason}).status_code == 400
    rev.assert_not_called()


# --- download -------------------------------------------------------------------

def test_download_certificate_and_chain(client, tmp_path):  # noqa: F811
    leaf, ca = _certificate("a.example.com", "Intermediate"), _certificate("Intermediate", "Root")
    ca_file = tmp_path / "ca.crt"
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    der = leaf.public_bytes(serialization.Encoding.DER)
    with mock.patch.object(routes.models, "get_certificate_der", return_value=der), \
         mock.patch.object(routes, "INTERMEDIATE_CA_CRT_PATH", str(ca_file)):
        alone = client.get("/api/certs/ff/download")
        chain = client.get("/api/certs/ff/download?chain=1")
    assert len(x509.load_pem_x509_certificates(alone.data)) == 1
    assert len(x509.load_pem_x509_certificates(chain.data)) == 2
    assert chain.headers["Content-Disposition"] == "attachment; filename=ff-chain.crt"


def test_download_unknown_or_invalid_serial(client, anon):  # noqa: F811
    with mock.patch.object(routes.models, "get_certificate_der", return_value=None):
        assert client.get("/api/certs/ff/download").status_code == 404
        assert client.get("/api/certs/zz/download").status_code == 400


def test_download_requires_login(anon):  # noqa: F811
    assert anon.get("/api/certs/ff/download").status_code == 401
