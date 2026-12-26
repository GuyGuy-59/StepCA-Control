"""
Data layer: PostgreSQL access.

step-ca's postgres backend is a plain key/value store (no cn/san/provisioner
columns) — this module is what turns its raw rows into the structured
CertInfo objects the rest of the app works with (X.509 parsing itself lives
in utils.py), plus the dashboard's own `dashboard_users` / `dashboard_settings`
tables.
"""

import base64
import datetime as dt
import hashlib
import json
import logging
import secrets
from dataclasses import dataclass
from typing import Optional

import config
import psycopg2
import utils
from cryptography.fernet import Fernet, InvalidToken
from psycopg2 import sql
from werkzeug.security import generate_password_hash

log = logging.getLogger("pki-dashboard")


@dataclass
class CertInfo:
    serial: str
    subject_cn: str
    subject_dn: str
    issuer_dn: str
    sans: list
    not_before: str
    not_after: str
    days_left: int
    status: str          # valid | expiring | expired | revoked
    is_ca: bool
    fingerprint_sha256: str
    key_type: str
    revoked_at: Optional[str] = None
    provisioner: Optional[str] = None
    cert_type: Optional[str] = None
    revocation_reason: Optional[int] = None


def db_connect():
    return psycopg2.connect(config.DB_DSN)


def migrate():
    """Create the dashboard_users table and seed a default admin if empty."""
    # Shares config.MIGRATION_LOCK_KEY with config._get_or_create_secret_key() so
    # the two migrations (which run concurrently across the 4 uvicorn workers)
    # are fully serialized against each other too — see the comment there.
    with config.connect_with_retry() as conn, conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_lock(%s)", (config.MIGRATION_LOCK_KEY,))
        try:
            cur.execute(
                "CREATE TABLE IF NOT EXISTS dashboard_users ("
                "  id            serial PRIMARY KEY,"
                "  username      text UNIQUE NOT NULL,"
                "  password_hash text NOT NULL,"
                "  created_at    timestamptz NOT NULL DEFAULT now())"
            )
            # Two-factor authentication (mfa.py). Secret and recovery hashes are stored encrypted.
            for column in ("totp_secret text", "totp_enabled boolean NOT NULL DEFAULT false",
                           "totp_last bigint NOT NULL DEFAULT 0", "recovery text"):
                cur.execute(f"ALTER TABLE dashboard_users ADD COLUMN IF NOT EXISTS {column}")
            # ON CONFLICT DO NOTHING + RETURNING makes seeding idempotent and lets
            # only the worker that actually inserted the row log its password.
            default_password = secrets.token_urlsafe(18)
            cur.execute(
                "INSERT INTO dashboard_users (username, password_hash) VALUES (%s, %s) "
                "ON CONFLICT (username) DO NOTHING RETURNING id",
                ("admin", generate_password_hash(default_password)),
            )
            if cur.fetchone():
                # nosemgrep: python-logger-credential-disclosure -- one-time bootstrap password
                log.warning(
                    "Created default dashboard user 'admin' with password: %s "
                    "(log in and create a named user, see README)",
                    default_password,
                )
            # Commit BEFORE releasing the lock — see config._get_or_create_secret_key.
            conn.commit()
        finally:
            conn.rollback()
            cur.execute("SELECT pg_advisory_unlock(%s)", (config.MIGRATION_LOCK_KEY,))
            conn.commit()


def get_password_hash(username: str) -> Optional[str]:
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT password_hash FROM dashboard_users WHERE username = %s",
            (username,),
        )
        row = cur.fetchone()
    return row[0] if row else None


def set_password(username: str, password_hash: str):
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute("UPDATE dashboard_users SET password_hash = %s WHERE username = %s", (password_hash, username))


def upsert_user(username: str, password_hash: str):
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO dashboard_users (username, password_hash) VALUES (%s, %s) "
            "ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash",
            (username, password_hash),
        )


# --- Two-factor authentication ----------------------------------------------------------
# The TOTP secret and the recovery code hashes are encrypted with a key derived from the
# PostgreSQL password, which lives in a Docker secret and not in the database: a database
# dump alone does not reveal them.

def _fernet() -> Fernet:
    key = hashlib.sha256(b"stepca-control-mfa:" + config.DB_PASSWORD.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def _seal(text: str) -> str:
    return _fernet().encrypt(text.encode()).decode()


def _unseal(token: Optional[str]) -> str:
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        return ""


def mfa_state(username: str) -> dict:
    """{'enabled', 'secret', 'last', 'recovery'} of a user (empty values for an unknown user)."""
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT totp_enabled, totp_secret, totp_last, recovery FROM dashboard_users WHERE username = %s",
            (username,),
        )
        row = cur.fetchone()
    if not row:
        return {"enabled": False, "secret": "", "last": 0, "recovery": []}  # nosec B105
    recovery = _unseal(row[3])
    return {"enabled": bool(row[0]), "secret": _unseal(row[1]), "last": int(row[2] or 0),
            "recovery": json.loads(recovery) if recovery else []}


_USER_COLUMNS = frozenset({"totp_secret", "totp_enabled", "totp_last", "recovery"})


def _update_user(username: str, **fields):
    if not set(fields) <= _USER_COLUMNS:
        raise ValueError("unexpected dashboard_users column")
    cols = sql.SQL(", ").join(sql.SQL("{} = %s").format(sql.Identifier(k)) for k in fields)
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(sql.SQL("UPDATE dashboard_users SET {} WHERE username = %s").format(cols),
                    (*fields.values(), username))


def begin_totp(username: str, secret: str):
    """Store an unconfirmed secret (replaces any previous one)."""
    _update_user(username, totp_secret=_seal(secret), totp_enabled=False, totp_last=0, recovery=None)


def enable_totp(username: str, step: int, recovery_hashes: list):
    _update_user(username, totp_enabled=True, totp_last=step, recovery=_seal(json.dumps(recovery_hashes)))


def set_recovery(username: str, recovery_hashes: list):
    _update_user(username, recovery=_seal(json.dumps(recovery_hashes)))


def disable_totp(username: str):
    _update_user(username, totp_secret=None, totp_enabled=False, totp_last=0, recovery=None)


def use_totp_step(username: str, step: int) -> bool:
    """Accept a time step once (replay protection); atomic across the worker processes."""
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE dashboard_users SET totp_last = %s WHERE username = %s AND totp_last < %s RETURNING id",
            (step, username, step),
        )
        return cur.fetchone() is not None


def _parse_pem(pem_bytes: bytes, revoked_serials: dict) -> Optional[CertInfo]:
    """Turn a raw PEM/DER blob into a CertInfo, combining utils.parse_certificate's
    fields with DB-derived state (status, revoked_at). Returns None if unreadable."""
    parsed = utils.parse_certificate(pem_bytes)
    if parsed is None:
        return None

    serial = parsed["serial"]
    not_before, not_after = parsed["not_before"], parsed["not_after"]
    now = dt.datetime.now(dt.timezone.utc)
    days_left = (not_after - now).days

    revocation = revoked_serials.get(serial.lower()) or {}

    if serial.lower() in revoked_serials:
        status = "revoked"
    elif not_after < now:
        status = "expired"
    elif days_left <= 30:
        status = "expiring"
    else:
        status = "valid"

    return CertInfo(
        serial=serial,
        subject_cn=parsed["subject_cn"],
        subject_dn=parsed["subject_dn"],
        issuer_dn=parsed["issuer_dn"],
        sans=parsed["sans"],
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        days_left=days_left,
        status=status,
        is_ca=parsed["is_ca"],
        fingerprint_sha256=parsed["fingerprint_sha256"],
        key_type=parsed["key_type"],
        cert_type=parsed["cert_type"],
        revoked_at=revocation.get("at"),
        revocation_reason=revocation.get("reason"),
        provisioner=parsed["provisioner"],
    )


def _serial_from_nkey(raw) -> str:
    # step-ca's postgres backend is a key/value store: "nkey" holds the
    # serial number as its base-10 ASCII string, while CertInfo.serial is
    # hex (see `format(cert.serial_number, "x")` above) — convert to match.
    if isinstance(raw, memoryview):
        raw = raw.tobytes()
    if isinstance(raw, bytes):
        raw = raw.decode(errors="ignore")
    raw = str(raw).strip()
    try:
        return format(int(raw), "x")
    except ValueError:
        return raw.lower().removeprefix("0x")


def _load_revoked() -> dict:
    revoked = {}
    try:
        with db_connect() as conn, conn.cursor() as cur:
            for table in ("revoked_x509_certs", "x509_certs_revoked"):
                try:
                    cur.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))
                    rows = cur.fetchall()
                    cols = [d[0] for d in cur.description]
                    for row in rows:
                        rec = dict(zip(cols, row))
                        serial = None
                        for k in ("nkey", "serial", "serial_number", "nano_id", "id"):
                            if k in rec and rec[k]:
                                serial = (
                                    _serial_from_nkey(rec[k]) if k == "nkey"
                                    else str(rec[k]).lower().removeprefix("0x")
                                )
                                break
                        when, reason = None, None
                        if "nvalue" in rec and rec["nvalue"]:
                            # nvalue is a JSON blob: {"RevokedAt": "...", "ReasonCode": 1, ...}
                            v = rec["nvalue"]
                            if isinstance(v, memoryview):
                                v = v.tobytes()
                            if isinstance(v, bytes):
                                v = v.decode(errors="ignore")
                            try:
                                info = json.loads(v)
                                when, reason = info.get("RevokedAt"), info.get("ReasonCode")
                            except (ValueError, AttributeError):
                                pass
                        if when is None:
                            for k in ("revoked_at", "created_at", "expire_at"):
                                if k in rec and rec[k]:
                                    when = str(rec[k])
                                    break
                        if serial:
                            revoked[serial] = {"at": when, "reason": reason}
                    break
                except psycopg2.errors.UndefinedTable:
                    conn.rollback()   # try the next known table name
                    continue
    except psycopg2.OperationalError:
        # Database unreachable: surface it rather than show revoked certificates as valid.
        raise
    return revoked


def get_certificate_der(serial: str) -> Optional[bytes]:
    """The stored (public) certificate of a hex serial, as step-ca wrote it, or None."""
    nkey = str(int(serial, 16)).encode()
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT nvalue FROM x509_certs WHERE nkey = %s", (psycopg2.Binary(nkey),))
        row = cur.fetchone()
    return bytes(row[0]) if row else None


def load_certs() -> list:
    revoked = _load_revoked()
    certs, seen = [], set()
    with db_connect() as conn, conn.cursor() as cur:
        for table in ("x509_certs", "ssh_certs"):
            try:
                cur.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))
            except psycopg2.Error:
                conn.rollback()
                continue
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description]
            for row in rows:
                rec = dict(zip(cols, row))
                blob = None
                for k in ("nvalue", "value", "pem", "certificate", "data"):
                    if k in rec and rec[k]:
                        blob = rec[k]
                        break
                if blob is None:
                    continue
                if isinstance(blob, memoryview):
                    blob = blob.tobytes()
                if isinstance(blob, str):
                    blob = blob.encode()
                info = _parse_pem(blob, revoked)
                if info and info.serial not in seen:
                    seen.add(info.serial)
                    certs.append(info)
    order = {"revoked": 0, "expired": 1, "expiring": 2, "valid": 3}
    certs.sort(key=lambda c: (order.get(c.status, 9), c.days_left))
    return certs
