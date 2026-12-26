"""Login, input validation, error format and security headers."""
from pathlib import Path
from unittest import mock

import pytest
import routes
import services
from werkzeug.security import generate_password_hash


@pytest.fixture
def app():
    from flask import Flask
    a = Flask(__name__, template_folder=str(Path(routes.__file__).parent / "templates"))
    a.secret_key = "test"
    a.register_blueprint(routes.bp)
    routes._FAILURES.clear()
    return a


@pytest.fixture
def anon(app):
    return app.test_client()


@pytest.fixture
def client(app, users):
    c = app.test_client()
    with c.session_transaction() as s:
        s["user"] = "tester"
        s["pw"] = routes._password_stamp("tester")
    with mock.patch.object(routes.config, "ISSUE_ENABLED", True), \
         mock.patch.object(routes.config, "REVOKE_ENABLED", True), \
         mock.patch.object(routes.config, "PQC_ENABLED", True):
        yield c


class FakeUsers:
    """In-memory stand-in for the user/MFA functions of models.py."""

    def __init__(self):
        self.hashes = {"alice": generate_password_hash("secret")}
        self.mfa = {}

    def get_password_hash(self, username):
        return self.hashes.get(username)

    def set_password(self, username, password_hash):
        self.hashes[username] = password_hash

    def mfa_state(self, username):
        return dict(self.mfa.get(username) or {"enabled": False, "secret": "", "last": 0, "recovery": []})

    def _st(self, u):
        return self.mfa.setdefault(u, {"enabled": False, "secret": "", "last": 0, "recovery": []})

    def begin_totp(self, u, secret):
        self.mfa[u] = {"enabled": False, "secret": secret, "last": 0, "recovery": []}

    def enable_totp(self, u, step, hashes):
        self._st(u).update(enabled=True, last=step, recovery=hashes)

    def set_recovery(self, u, hashes):
        self._st(u)["recovery"] = hashes

    def disable_totp(self, u):
        self.mfa[u] = {"enabled": False, "secret": "", "last": 0, "recovery": []}

    def use_totp_step(self, u, step):
        st = self._st(u)
        if st["last"] >= step:
            return False
        st["last"] = step
        return True


def csrf(c):
    """The session's form token (created if the session has none yet)."""
    with c.session_transaction() as s:
        return s.setdefault("csrf", "test-token")


def _login(c, user="alice", pw="secret", next_url=""):
    return c.post(f"/login?next={next_url}", data={"username": user, "password": pw, "csrf": csrf(c)})


@pytest.fixture
def users():
    fake = FakeUsers()
    with mock.patch.multiple(
        routes.models, get_password_hash=fake.get_password_hash, set_password=fake.set_password,
        mfa_state=fake.mfa_state,
        begin_totp=fake.begin_totp, enable_totp=fake.enable_totp, set_recovery=fake.set_recovery,
        disable_totp=fake.disable_totp, use_totp_step=fake.use_totp_step,
    ):
        yield fake


# --- login ---------------------------------------------------------------------

def test_login_success_and_failure(app, users):
    assert _login(app.test_client()).status_code == 302
    assert _login(app.test_client(), pw="wrong").status_code == 200
    assert _login(app.test_client(), user="nobody").status_code == 200


@pytest.mark.parametrize("target", ["//evil.com", "/\\evil.com", "https://evil.com", "http:evil.com", "evil.com"])
def test_login_rejects_open_redirects(anon, users, target):
    r = _login(anon, next_url=target)
    assert r.status_code == 302 and r.headers["Location"] == "/"


def test_login_keeps_local_next(anon, users):
    assert _login(anon, next_url="/api/certs").headers["Location"] == "/api/certs"


def test_login_is_throttled_after_repeated_failures(anon, users):
    for _ in range(routes._MAX_FAILURES):
        assert _login(anon, pw="bad").status_code == 200
    assert _login(anon, pw="secret").status_code == 429     # even the right password


def test_unknown_user_still_verifies_a_hash(anon, users):
    with mock.patch.object(routes, "check_password_hash", wraps=routes.check_password_hash) as chk:
        _login(anon, user="nobody")
    chk.assert_called_once()


# --- API: auth, errors, headers ------------------------------------------------------

def test_api_requires_login_and_answers_json(anon):
    r = anon.get("/api/certs")
    assert r.status_code == 401 and r.is_json and r.get_json()["ok"] is False


@pytest.mark.parametrize("body", ["[]", '"x"', "null", "not json"])
def test_issue_rejects_non_object_bodies(client, body):
    r = client.post("/api/issue", data=body, content_type="application/json")
    assert r.status_code == 400 and r.is_json


@pytest.mark.parametrize("payload", [
    {"cn": "a.example.com", "sans": "a.example.com"},
    {"cn": "a.example.com", "sans": [1]},
    {"cn": "a.example.com", "sans": ["b.example.com"] * (routes.MAX_SANS + 1)},
    {"cn": "a.example.com", "p12_password": "x" * (routes.MAX_P12_PASSWORD + 1)},
    {"cn": 5},
    {"cn": "no-dot"},
])
def test_issue_validates_input(client, payload):
    with mock.patch.object(services, "issue_certificate") as issue:
        assert client.post("/api/issue", json=payload).status_code == 400
    issue.assert_not_called()


@pytest.mark.parametrize("serial", [5, None, "", "xyz", "f" * (routes.MAX_SERIAL + 1)])
def test_revoke_validates_serial(client, serial):
    with mock.patch.object(services, "revoke_via_api") as rev:
        assert client.post("/api/revoke", json={"serial": serial}).status_code == 400
    rev.assert_not_called()


def test_certs_error_does_not_leak_details(client):
    with mock.patch.object(routes.models, "load_certs", side_effect=RuntimeError("secret dsn")):
        r = client.get("/api/certs")
    assert r.status_code == 500 and "secret" not in r.get_data(as_text=True)


def test_security_headers_and_no_store(client):
    with mock.patch.object(routes.models, "load_certs", return_value=[]):
        r = client.get("/api/certs")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["Cache-Control"] == "no-store"
