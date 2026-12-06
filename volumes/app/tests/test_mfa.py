"""Two-factor authentication: TOTP primitives, recovery codes, enrolment and sign-in flow."""
import time

import mfa
import pytest
import routes
from test_routes import app, csrf, users  # noqa: F401  (shared fixtures)

# RFC 6238 appendix B, SHA-1, secret "12345678901234567890" (the RFC lists 8 digits; we use the last 6).
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


@pytest.mark.parametrize("when,code", [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"),
                                       (20000000000, "353130")])
def test_rfc6238_vectors(when, code):
    assert mfa.verify(RFC_SECRET, code, now=when) == when // 30


def test_code_is_single_use_and_window_is_one_step():
    now = 1_700_000_000
    step = now // 30
    code = mfa._code(RFC_SECRET, step)
    assert mfa.verify(RFC_SECRET, code, now=now) == step
    assert mfa.verify(RFC_SECRET, code, last_step=step, now=now) is None      # replay
    assert mfa.verify(RFC_SECRET, mfa._code(RFC_SECRET, step - 1), now=now) == step - 1
    assert mfa.verify(RFC_SECRET, mfa._code(RFC_SECRET, step - 2), now=now) is None


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", "١٢٣٤٥٦"])
def test_rejects_malformed_codes(bad):
    assert mfa.verify(RFC_SECRET, bad, now=59) is None


def test_recovery_codes():
    codes = mfa.new_recovery_codes()
    assert len(codes) == mfa.RECOVERY_COUNT and len(set(codes)) == len(codes)
    hashes = [mfa.hash_code(c) for c in codes]
    assert mfa.match_recovery(codes[0].upper().replace("-", " "), hashes) == hashes[0]
    assert mfa.match_recovery("zzzzz-zzzzz", hashes) is None
    assert mfa.match_recovery("", hashes) is None


def test_uri_and_qr():
    link = mfa.uri("ABCD", "alice")
    assert link.startswith("otpauth://totp/StepCA-Control%3Aalice?secret=ABCD") and "period=30" in link
    svg = mfa.qr_svg(link)
    assert svg is None or svg.startswith("<svg")


def test_policy(monkeypatch):
    monkeypatch.delenv("MFA_REQUIRED", raising=False)
    assert mfa.required_for() is False
    monkeypatch.setenv("MFA_REQUIRED", "all")
    assert mfa.required_for() is True


# --- flow -------------------------------------------------------------------------------

def current_code(secret):
    return mfa._code(secret, int(time.time() // 30))


def post_account(c, **data):
    return c.post("/account/mfa", data={**data, "csrf": csrf(c)})


def enrol(c, users):  # noqa: F811
    """Run the enrolment through the HTTP routes; return (secret, recovery codes shown once)."""
    post_account(c, action="begin")
    secret = users.mfa["alice"]["secret"]
    r = post_account(c, action="confirm", code=current_code(secret))
    html = r.get_data(as_text=True)
    codes = [w for w in html.replace("<li>", " ").replace("</li>", " ").split() if len(w) == 11 and w[5] == "-"]
    return secret, codes


@pytest.fixture
def alice(app, users):  # noqa: F811
    c = app.test_client()
    assert c.post("/login", data={"username": "alice", "password": "secret", "csrf": csrf(c)}).status_code == 302
    return c


def test_enrolment_and_login_with_second_factor(app, alice, users):  # noqa: F811
    secret, codes = enrol(alice, users)
    assert users.mfa["alice"]["enabled"] and len(codes) == mfa.RECOVERY_COUNT
    assert len(users.mfa["alice"]["recovery"]) == mfa.RECOVERY_COUNT

    other = app.test_client()
    r = other.post("/login", data={"username": "alice", "password": "secret", "csrf": csrf(other)})
    assert r.status_code == 302 and r.headers["Location"].endswith("/login/mfa")
    with other.session_transaction() as s:
        assert "user" not in s                      # not signed in after the password alone
    assert other.get("/api/certs").status_code == 401

    wrong = other.post("/login/mfa", data={"code": "000000", "csrf": csrf(other)})
    assert wrong.status_code == 200
    users.mfa["alice"]["last"] = 0
    ok = other.post("/login/mfa", data={"code": current_code(secret), "csrf": csrf(other)})
    assert ok.status_code == 302
    with other.session_transaction() as s:
        assert s["user"] == "alice"


def test_recovery_code_works_once(app, alice, users):  # noqa: F811
    _, codes = enrol(alice, users)

    def sign_in_with(code):
        c = app.test_client()
        c.post("/login", data={"username": "alice", "password": "secret", "csrf": csrf(c)})
        return c.post("/login/mfa", data={"code": code, "csrf": csrf(c)}).status_code

    assert sign_in_with(codes[0]) == 302
    assert sign_in_with(codes[0]) == 200            # already used
    assert len(users.mfa["alice"]["recovery"]) == mfa.RECOVERY_COUNT - 1


def test_replayed_totp_is_refused(app, alice, users):  # noqa: F811
    secret, _ = enrol(alice, users)
    code = current_code(secret)
    users.mfa["alice"]["last"] = int(time.time() // 30)         # this step was just used
    c = app.test_client()
    c.post("/login", data={"username": "alice", "password": "secret", "csrf": csrf(c)})
    token = csrf(c)
    assert c.post("/login/mfa", data={"code": code, "csrf": token}).status_code == 200


def test_mfa_step_is_throttled(app, alice, users):  # noqa: F811
    enrol(alice, users)
    c = app.test_client()
    c.post("/login", data={"username": "alice", "password": "secret", "csrf": csrf(c)})
    token = csrf(c)
    statuses = [c.post("/login/mfa", data={"code": "000000", "csrf": token}).status_code
                for _ in range(routes._MAX_FAILURES + 1)]
    assert statuses[-1] == 429


def test_disable_needs_password_and_code(alice, users):  # noqa: F811
    secret, _ = enrol(alice, users)
    post_account(alice, action="disable", current="wrong", code=current_code(secret))
    assert users.mfa["alice"]["enabled"]
    users.mfa["alice"]["last"] = 0
    post_account(alice, action="disable", current="secret", code=current_code(secret))
    assert not users.mfa["alice"]["enabled"]


def test_cannot_disable_when_required(alice, users, monkeypatch):  # noqa: F811
    secret, _ = enrol(alice, users)
    monkeypatch.setenv("MFA_REQUIRED", "all")
    users.mfa["alice"]["last"] = 0
    post_account(alice, action="disable", current="secret", code=current_code(secret))
    assert users.mfa["alice"]["enabled"]


def test_required_policy_confines_unenrolled_users(alice, users, monkeypatch):  # noqa: F811
    monkeypatch.setenv("MFA_REQUIRED", "all")
    assert alice.get("/").status_code == 302 and alice.get("/").headers["Location"].endswith("/account")
    assert alice.get("/api/certs").status_code == 403
    assert alice.get("/account").status_code == 200
    enrol(alice, users)
    with pytest.MonkeyPatch.context() as m:
        m.setattr(routes.models, "load_certs", lambda: [])
        assert alice.get("/api/certs").status_code == 200


def test_forms_need_a_csrf_token(alice):
    assert alice.post("/account/mfa", data={"action": "begin"}).status_code == 400
    assert alice.post("/account/mfa", data={"action": "begin", "csrf": "nope"}).status_code == 400
    anon = alice.application.test_client()
    assert anon.post("/login", data={"username": "alice", "password": "secret"}).status_code == 400
