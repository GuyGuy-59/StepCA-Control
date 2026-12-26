import hashlib
import logging
import re
import secrets
import time
from collections import defaultdict
from dataclasses import asdict
from functools import wraps
from pathlib import Path
from urllib.parse import urlparse

import config
import mfa
import models
import services
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import (
    Blueprint,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

bp = Blueprint("main", __name__)
log = logging.getLogger("pki-dashboard")

# Bounds on user input (API and form).
MAX_SANS = 50
MAX_P12_PASSWORD = 256
MAX_SERIAL = 64
MFA_WAIT = 300          # seconds to type the second factor after the password
MIN_PASSWORD = 12
MAX_PASSWORD = 256
# Pages a signed-in user may reach while MFA_REQUIRED forces the enrolment.
_ALLOWED_DURING_SETUP = frozenset({"main.account", "main.account_mfa", "main.account_password", "main.logout"})

INTERMEDIATE_CA_CRT_PATH = "/secrets/intermediate_ca.crt"

# Requires an actual domain shape (at least two dot-separated labels, no
# leading/trailing hyphen per label) — plain words like "hgfulk" are rejected.
_HOSTNAME_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


def _valid_hostname(name: str) -> bool:
    return bool(name) and len(name) <= 253 and bool(_HOSTNAME_RE.match(name))


# --- Login throttling ---------------------------------------------------------
# Per (client IP, username), in memory and per worker process (uvicorn runs 4, so
# the effective limit is up to 4x): a speed bump against online guessing, not a
# replacement for a reverse-proxy limit_req or MFA.
_FAILURES: dict = defaultdict(list)
_MAX_FAILURES = 5
_WINDOW_SECONDS = 300
# Verified when the user does not exist, so both paths cost one hash check.
_DUMMY_HASH = generate_password_hash("not-a-real-password")


def _throttle_key(username: str) -> tuple:
    return (request.remote_addr or "?", username.lower())


def _is_throttled(key: tuple) -> bool:
    cutoff = time.monotonic() - _WINDOW_SECONDS
    _FAILURES[key] = [t for t in _FAILURES[key] if t > cutoff]
    return len(_FAILURES[key]) >= _MAX_FAILURES


def _safe_next(target: str) -> str:
    """Only same-site absolute paths: no scheme, host or backslash tricks (/\\evil.com)."""
    parsed = urlparse(target)
    if (target.startswith("/") and not target.startswith("//") and "\\" not in target
            and not parsed.scheme and not parsed.netloc):
        return target
    return url_for("main.index")


def _valid_serial(serial: str) -> bool:
    return 0 < len(serial) <= MAX_SERIAL and all(c in "0123456789abcdefABCDEF" for c in serial)


def _json_body() -> dict:
    """The request body as an object, or a 400."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "Expected a JSON object.")
    return data


def _csrf_token() -> str:
    """Per-session token for the HTML forms (the JSON API relies on its content type + SameSite)."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def _check_csrf():
    sent = request.form.get("csrf", "")
    if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
        abort(400, "Invalid or missing form token, reload the page.")


@bp.app_context_processor
def _template_globals():
    return {"csrf_token": _csrf_token}


def _password_stamp(username: str) -> str:
    """Ties a session to the current password: changing it signs out the other sessions."""
    return hashlib.sha256((models.get_password_hash(username) or "").encode()).hexdigest()[:32]


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user") or session.get("pw") != _password_stamp(session["user"]):
            session.pop("user", None)
            if request.path.startswith("/api/"):
                abort(401)
            return redirect(url_for("main.login", next=request.path))
        if (mfa.required_for() and request.endpoint not in _ALLOWED_DURING_SETUP
                and not models.mfa_state(session["user"])["enabled"]):
            if request.path.startswith("/api/"):
                abort(403, "Two-factor authentication is required: enrol it on the Account page.")
            return redirect(url_for("main.account"))
        return view(*args, **kwargs)
    return wrapped


def _sign_in(username: str, key: tuple, next_url: str, via: str = ""):
    """Open the session (after the password, and the second factor when enabled)."""
    session.clear()
    session.permanent = True
    session["user"] = username
    session["pw"] = _password_stamp(username)
    _FAILURES.pop(key, None)
    log.info("login ok user=%s ip=%s%s", username, key[0], f" ({via})" if via else "")
    return redirect(_safe_next(next_url))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user"):
        return redirect(url_for("main.index"))

    error = None
    if request.method == "POST":
        _check_csrf()
        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")
        key = _throttle_key(username)
        if _is_throttled(key):
            log.warning("login throttled user=%s ip=%s", username, key[0])
            return render_template("login.html", error="Too many attempts, try again later."), 429
        password_hash = models.get_password_hash(username)
        valid = check_password_hash(password_hash or _DUMMY_HASH, password) and bool(password_hash)
        if valid:
            if models.mfa_state(username)["enabled"]:       # second step: authenticator code
                session.clear()
                session["mfa"] = {"user": username, "until": time.time() + MFA_WAIT,
                                  "next": request.args.get("next") or ""}
                return redirect(url_for("main.login_mfa"))
            return _sign_in(username, key, request.args.get("next") or "")
        _FAILURES[key].append(time.monotonic())
        log.warning("login failed user=%s ip=%s", username, key[0])
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@bp.route("/login/mfa", methods=["GET", "POST"])
def login_mfa():
    """Second step of the sign-in: a TOTP code or a recovery code (throttled like the password)."""
    pending = session.get("mfa")
    if session.get("user") or not pending or pending.get("until", 0) < time.time():
        session.pop("mfa", None)
        return redirect(url_for("main.login"))
    username = pending["user"]
    if request.method == "POST":
        _check_csrf()
        key = _throttle_key(username)
        if _is_throttled(key):
            log.warning("mfa throttled user=%s ip=%s", username, key[0])
            flash("Too many attempts, try again later.", "error")
            return render_template("login_mfa.html"), 429
        code, state = request.form.get("code", ""), models.mfa_state(username)
        step = mfa.verify(state["secret"], code, state["last"]) if state["secret"] else None
        recovery = None if step is not None else mfa.match_recovery(code, state["recovery"])
        if (step is not None and models.use_totp_step(username, step)) or recovery:
            if recovery:
                left = [h for h in state["recovery"] if h != recovery]
                models.set_recovery(username, left)
                log.warning("recovery code used user=%s (%d left)", username, len(left))
            return _sign_in(username, key, pending.get("next") or "", via="MFA")
        _FAILURES[key].append(time.monotonic())
        log.warning("mfa failed user=%s ip=%s", username, key[0])
        flash("Invalid code.", "error")
    return render_template("login_mfa.html")


@bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("main.login"))


@bp.route("/")
@login_required
def index():
    return render_template(
        "index.html",
        revoke_enabled=config.REVOKE_ENABLED,
        issue_enabled=config.ISSUE_ENABLED,
        pqc_enabled=config.PQC_ENABLED,
        reasons=services.REVOCATION_REASONS,
        user=session.get("user"),
        ca_name=config.CA_DISPLAY_NAME,
    )


@bp.route("/api/certs")
@login_required
def api_certs():
    try:
        certs = models.load_certs()
    except Exception:
        log.exception("could not load certificates")
        return jsonify({"error": "Could not read the certificate database."}), 500
    data = [asdict(c) for c in certs]
    summary = {
        "total": len(data),
        "valid": sum(1 for c in data if c["status"] == "valid"),
        "expiring": sum(1 for c in data if c["status"] == "expiring"),
        "expired": sum(1 for c in data if c["status"] == "expired"),
        "revoked": sum(1 for c in data if c["status"] == "revoked"),
    }
    return jsonify({"summary": summary, "certs": data})


@bp.route("/api/certs/<serial>/download")
@login_required
def api_cert_download(serial):
    """An issued certificate (public part only, the key is never stored), alone or with its chain."""
    if not _valid_serial(serial):
        abort(400, "Invalid serial.")
    der = models.get_certificate_der(serial)
    if der is None:
        abort(404, "Certificate not found.")
    cert = x509.load_der_x509_certificate(der)
    body = cert.public_bytes(serialization.Encoding.PEM)
    name = serial
    if request.args.get("chain"):
        f = Path(INTERMEDIATE_CA_CRT_PATH)
        if not f.is_file():
            abort(404, "Intermediate CA certificate not found.")
        intermediate = f.read_bytes()
        if x509.load_pem_x509_certificate(intermediate).subject != cert.issuer:
            abort(409, "This certificate was not issued by the current intermediate CA.")
        body += intermediate
        name += "-chain"
    # The serial is validated above: the file name cannot inject anything into the header.
    return Response(body, mimetype="application/x-pem-file",
                    headers={"Content-Disposition": f"attachment; filename={name}.crt"})


@bp.route("/api/revoke", methods=["POST"])
@login_required
def api_revoke():
    if not config.REVOKE_ENABLED:
        abort(403, "Revocation is disabled (no JWK provisioner key, see init-ca.sh).")
    data = _json_body()
    serial = data.get("serial")
    serial = serial.strip() if isinstance(serial, str) else ""
    if not _valid_serial(serial):
        abort(400, "Invalid serial.")
    reason = data.get("reason", 0)
    if type(reason) is not int or reason not in services.REVOCATION_REASONS:
        abort(400, "Invalid revocation reason.")
    ok, message = services.revoke_via_api(serial, reason)
    log.info("revoke user=%s serial=%s reason=%d ok=%s", session.get("user"), serial, reason, ok)
    if ok:
        return jsonify({"ok": True, "message": message})
    return jsonify({"ok": False, "error": message}), 500


@bp.route("/api/issue", methods=["POST"])
@login_required
def api_issue():
    if not config.ISSUE_ENABLED:
        abort(403, "Issuance is disabled (no JWK provisioner key, see init-ca.sh).")
    data = _json_body()
    cn = data.get("cn")
    cn = cn.strip() if isinstance(cn, str) else ""
    raw_sans = data.get("sans") or []
    key_type = data.get("key_type") or services.DEFAULT_KEY_TYPE
    cert_type = data.get("cert_type") or "server"
    p12_password = data.get("p12_password") or ""
    validity = data.get("validity") or services.DEFAULT_VALIDITY
    if (not isinstance(raw_sans, list) or len(raw_sans) > MAX_SANS
            or not all(isinstance(s, str) for s in raw_sans)
            or not isinstance(key_type, str) or not isinstance(cert_type, str)
            or not isinstance(p12_password, str) or len(p12_password) > MAX_P12_PASSWORD
            or not isinstance(validity, str)):
        abort(400, "Invalid request.")
    sans = [s.strip() for s in raw_sans if s.strip()]

    if not _valid_hostname(cn):
        abort(400, "Invalid Common Name.")
    for s in sans:
        if not _valid_hostname(s):
            abort(400, f"Invalid SAN: {s}")
    if key_type not in services.KEY_TYPES:
        abort(400, "Invalid key type.")
    if key_type in services.PQC_KEY_TYPES and not config.PQC_ENABLED:
        abort(400, "Post-quantum key types are disabled (PQC_ENABLED=false in .env).")
    if cert_type not in ("server", "client"):
        abort(400, "Invalid certificate type.")

    if validity not in services.VALIDITY:
        abort(400, "Invalid validity period.")

    ok, result = services.issue_certificate(cn, sans, key_type, cert_type, p12_password, validity)
    log.info("issue user=%s cn=%s key=%s type=%s validity=%s ok=%s",
             session.get("user"), cn, key_type, cert_type, validity, ok)
    if ok:
        return jsonify({"ok": True, **result})
    return jsonify({"ok": False, "error": result}), 500


@bp.route("/api/ca-cert")
@login_required
def api_ca_cert():
    # Same file nginx already serves unauthenticated at /intermediate_ca.crt —
    # this just centralizes a copy in the dashboard for convenience.
    f = Path(INTERMEDIATE_CA_CRT_PATH)
    if not f.is_file():
        abort(404, "Intermediate CA certificate not found.")
    return Response(
        f.read_bytes(),
        mimetype="application/x-pem-file",
        headers={"Content-Disposition": "attachment; filename=intermediate_ca.crt"},
    )


@bp.app_errorhandler(HTTPException)
def _http_error(err):
    """JSON errors for /api/*, so the front end never tries to parse an HTML page."""
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": err.description}), err.code
    return err


@bp.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
    )
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"   # /api/issue returns a private key
    return resp


# --- Account: two-factor authentication ---------------------------------------------------

def _account_page(**extra):
    state = models.mfa_state(session["user"])
    context = {"mfa_setup": None, "recovery_codes": None, **extra}
    return render_template(
        "account.html", user=session["user"], mfa_enabled=state["enabled"], mfa_left=len(state["recovery"]),
        mfa_required=mfa.required_for(), min_password=MIN_PASSWORD, **context,
    )


@bp.route("/account")
@login_required
def account():
    return _account_page()


def _second_factor_ok(username: str, code: str) -> bool:
    """Check a TOTP or recovery code of the signed-in user (throttled). Consumes what it accepts."""
    key = ("mfa", username.lower())
    if _is_throttled(key):
        return False
    state = models.mfa_state(username)
    step = mfa.verify(state["secret"], code, state["last"]) if state["secret"] else None
    if step is not None and models.use_totp_step(username, step):
        _FAILURES.pop(key, None)
        return True
    recovery = mfa.match_recovery(code, state["recovery"]) if state["enabled"] else None
    if recovery:
        models.set_recovery(username, [h for h in state["recovery"] if h != recovery])
        log.warning("recovery code used user=%s (confirming a security change)", username)
        _FAILURES.pop(key, None)
        return True
    _FAILURES[key].append(time.monotonic())
    return False


@bp.route("/account/password", methods=["POST"])
@login_required
def account_password():
    """Change one's own password: current password, plus a code when two-factor authentication is on."""
    _check_csrf()
    user = session["user"]
    current = request.form.get("current", "")
    new, confirm = request.form.get("new", ""), request.form.get("confirm", "")
    key = ("password", user.lower())
    if not MIN_PASSWORD <= len(new) <= MAX_PASSWORD:
        flash(f"The new password needs {MIN_PASSWORD} to {MAX_PASSWORD} characters.", "error")
    elif new != confirm:
        flash("The two new passwords differ.", "error")
    elif _is_throttled(key):
        flash("Too many attempts, try again later.", "error")
    elif not check_password_hash(models.get_password_hash(user) or _DUMMY_HASH, current):
        _FAILURES[key].append(time.monotonic())
        log.warning("password change refused user=%s ip=%s", user, request.remote_addr)
        flash("Current password or code is wrong.", "error")
    elif models.mfa_state(user)["enabled"] and not _second_factor_ok(user, request.form.get("code", "")):
        flash("Current password or code is wrong.", "error")
    else:
        models.set_password(user, generate_password_hash(new))
        session["pw"] = _password_stamp(user)
        _FAILURES.pop(key, None)
        log.info("password changed user=%s ip=%s", user, request.remote_addr)
        flash("Password changed. Your other sessions are signed out.", "ok")
    return redirect(url_for("main.account"))


@bp.route("/account/mfa", methods=["POST"])
@login_required
def account_mfa():
    """Set up, confirm, regenerate the recovery codes of, or turn off the two-factor authentication."""
    _check_csrf()
    user = session["user"]
    action, code = request.form.get("action", ""), request.form.get("code", "")
    state = models.mfa_state(user)

    def setup_page(secret):
        link = mfa.uri(secret, user)
        return _account_page(mfa_setup={"secret": mfa.spaced(secret), "uri": link, "svg": mfa.qr_svg(link)})

    if action == "begin" and not state["enabled"]:
        secret = mfa.new_secret()
        models.begin_totp(user, secret)
        return setup_page(secret)
    if action == "confirm" and not state["enabled"] and state["secret"]:
        step = mfa.verify(state["secret"], code)
        if step is None:
            flash("That code is not right: check the clock of your phone and try again.", "error")
            return setup_page(state["secret"])
        codes = mfa.new_recovery_codes()
        models.enable_totp(user, step, [mfa.hash_code(c) for c in codes])
        log.info("mfa enabled user=%s", user)
        flash("Two-factor authentication is on.", "ok")
        return _account_page(recovery_codes=codes)
    if action in ("regenerate", "disable") and state["enabled"]:
        current = request.form.get("current", "")
        password_ok = check_password_hash(models.get_password_hash(user) or _DUMMY_HASH, current)
        if not password_ok or not _second_factor_ok(user, code):
            flash("Password or code is wrong.", "error")
        elif action == "disable":
            if mfa.required_for():
                flash("Two-factor authentication is required by the policy of this server.", "error")
            else:
                models.disable_totp(user)
                log.warning("mfa disabled user=%s", user)
                flash("Two-factor authentication is off.", "ok")
        else:
            codes = mfa.new_recovery_codes()
            models.set_recovery(user, [mfa.hash_code(c) for c in codes])
            log.info("mfa recovery codes regenerated user=%s", user)
            return _account_page(recovery_codes=codes)
    elif action == "cancel" and not state["enabled"]:
        models.disable_totp(user)       # drops an unconfirmed secret
    return redirect(url_for("main.account"))
