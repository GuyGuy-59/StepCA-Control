"""
Service layer: talks to step-ca's own HTTP API (no subprocess, no docker
socket) to revoke and issue certificates, both via the "jwk" provisioner.
"""

import base64
import io
import json
import time
import uuid
import zipfile

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

try:    # ML-DSA needs a recent `cryptography`; keep the app working without it.
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:     # pragma: no cover
    mldsa = None
import config
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

# Carries the requested cert type (server/client) into the leaf template via a
# private, non-critical CSR extension — see leaf.tpl.tmpl for the other half.
# Made-up private-use OID: never validated by anyone but our own template,
# and never copied into the issued certificate, so it just needs to not
# collide with a *real* extension in a CSR we generate ourselves.
CERT_TYPE_OID = x509.ObjectIdentifier("1.3.6.1.4.1.99999.1.1")

# Key types offered for issuance. RSA below 4096 bits and EC P-256 are deliberately excluded.
DEFAULT_KEY_TYPE = "ec384"
KEY_TYPES = {
    "ec384": lambda: ec.generate_private_key(ec.SECP384R1()),
    "ec521": lambda: ec.generate_private_key(ec.SECP521R1()),
    "rsa4096": lambda: rsa.generate_private_key(public_exponent=65537, key_size=4096),
    "rsa8192": lambda: rsa.generate_private_key(public_exponent=65537, key_size=8192),
    "ed25519": lambda: ed25519.Ed25519PrivateKey.generate(),
    # Post-quantum: only accepted when config.PQC_ENABLED (see routes.py).
}
PQC_KEY_TYPES = frozenset({"mldsa44", "mldsa65", "mldsa87"})
_MLDSA_PRIVATE: tuple = ()
if mldsa is not None:
    KEY_TYPES.update({
        "mldsa44": lambda: mldsa.MLDSA44PrivateKey.generate(),
        "mldsa65": lambda: mldsa.MLDSA65PrivateKey.generate(),
        "mldsa87": lambda: mldsa.MLDSA87PrivateKey.generate(),
    })
    _MLDSA_PRIVATE = (mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey)


# Lifetimes offered by the dashboard, as step-ca durations. All fit the claims init-ca.sh writes
# for the "jwk" provisioner (24h to 43800h).
VALIDITY = {"30d": "720h", "90d": "2160h", "1y": "8760h", "2y": "17520h"}
DEFAULT_VALIDITY = "2y"

# RFC 5280 reason codes offered at revocation ("certificateHold" is left out: step-ca cannot lift it).
REVOCATION_REASONS = {
    0: "Unspecified",
    1: "Key compromise",
    3: "Affiliation changed",
    4: "Superseded",
    5: "Cessation of operation",
    9: "Privilege withdrawn",
}


def _jwk_alg(jwk: dict) -> str:
    if jwk.get("kty") == "EC":
        ec_algs = {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}
        return ec_algs.get(jwk.get("crv"), "ES256")
    raise ValueError(f"Unsupported provisioner key type: {jwk.get('kty')!r} (EC expected).")


def _build_provisioner_token(sub: str, audience_path: str, extra_claims: dict = None) -> str:
    """
    Builds a JWT signed with the "jwk" provisioner's key, for whichever
    step-ca endpoint expects it (/1.0/revoke, /1.0/sign, ...).
    Requires config.JWK_PROVISIONER_JWK (decrypted private key).
    """
    import jwt  # PyJWT; only imported if the feature is enabled
    from jwt.algorithms import ECAlgorithm

    jwk = config.JWK_PROVISIONER_JWK
    if not jwk:
        raise RuntimeError("JWK_PROVISIONER_JWK is not configured.")

    now = int(time.time())
    claims = {
        "aud": f"{config.CA_AUDIENCE}{audience_path}",
        "sub": sub,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": uuid.uuid4().hex,
        "iss": config.JWK_PROVISIONER_NAME,
        **(extra_claims or {}),
    }
    headers = {"kid": config.JWK_PROVISIONER_KID}
    key = ECAlgorithm.from_jwk(json.dumps(jwk))
    return jwt.encode(claims, key, algorithm=_jwk_alg(jwk), headers=headers)


def revoke_via_api(serial: str, reason_code: int = 0) -> tuple:
    """Calls step-ca's POST /revoke. Returns (ok, message)."""
    # step-ca's /revoke wants a base-10 or "0x"-prefixed base-16 serial; our
    # serials are plain hex (see `format(cert.serial_number, "x")` in models.py).
    # The JWT "sub" claim must match the "serial" field's *normalized* form
    # (base-10), not the raw input, so convert here rather than send hex.
    ca_serial = str(int(serial, 16))
    try:
        token = _build_provisioner_token(ca_serial, "/1.0/revoke")
    except Exception as e:
        return False, f"Could not generate token: {e}"

    url = f"{config.CA_URL}/1.0/revoke"
    # This deployment only supports passive revocation (no live OCSP responder):
    # the serial is added to the CRL, and the cert stays valid until clients
    # next refresh it — see ca.json's crl.renewPeriod.
    payload = {"serial": ca_serial, "ott": token, "reasonCode": reason_code,
               "reason": REVOCATION_REASONS.get(reason_code, ""), "passive": True}
    try:
        r = requests.post(url, json=payload, verify=config.CA_VERIFY, timeout=15)
    except requests.RequestException as e:
        return False, f"Could not reach the CA: {e}"

    if r.status_code in (200, 201):
        return True, f"Certificate {serial} revoked."
    return False, f"CA responded {r.status_code}: {r.text[:200]}"


def _build_csr(key, cn: str, sans: list, cert_type: str) -> bytes:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False,
        )
    builder = builder.add_extension(
        x509.UnrecognizedExtension(CERT_TYPE_OID, cert_type.encode()),
        critical=False,
    )
    # Ed25519/Ed448 and ML-DSA sign with their own built-in hash — cryptography
    # requires algorithm=None for those, unlike EC/RSA which need an explicit hash.
    algorithm = None if isinstance(key, (ed25519.Ed25519PrivateKey, *_MLDSA_PRIVATE)) else hashes.SHA256()
    csr = builder.sign(key, algorithm)
    return csr.public_bytes(serialization.Encoding.PEM)


def _build_pkcs12(key, cert_pem: str, ca_pem: str, cn: str, password: str) -> bytes:
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    ca_certs = [x509.load_pem_x509_certificate(ca_pem.encode())] if ca_pem else None
    encryption = (
        serialization.BestAvailableEncryption(password.encode())
        if password else serialization.NoEncryption()
    )
    return pkcs12.serialize_key_and_certificates(
        cn.encode(), key, cert, ca_certs, encryption,
    )


def _build_zip(cn: str, files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for suffix, content in files.items():
            z.writestr(f"{cn}{suffix}", content)
    return buf.getvalue()


def issue_certificate(cn: str, sans: list, key_type: str = DEFAULT_KEY_TYPE, cert_type: str = "server",
                       p12_password: str = "",  # nosec B107 - empty = "no .p12 requested"
                       validity: str = DEFAULT_VALIDITY) -> tuple:
    """
    Generates a keypair + CSR and has step-ca sign it via the "jwk"
    provisioner's HTTP /1.0/sign endpoint (the same flow `step ca certificate`
    uses under the hood). `cert_type` ("server" or "client") steers the leaf
    template's extKeyUsage — see CERT_TYPE_OID above. Returns (ok, result)
    where result is either
    {"cert_pem": ..., "chain_pem": ..., "key_pem": ..., "p12_b64": ..., "zip_b64": ...}
    or an error string. `p12_password` protects the bundled PKCS#12 private
    key; an empty string produces an unencrypted (but still valid) bundle.
    """
    sans = sans or [cn]
    if cn not in sans:
        sans = [cn, *sans]

    key = KEY_TYPES.get(key_type, KEY_TYPES[DEFAULT_KEY_TYPE])()
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    csr_pem = _build_csr(key, cn, sans, cert_type).decode()

    try:
        # step-ca's JWK provisioner authorizes the CSR's SANs against this
        # token's own "sans" claim (defaulting to just [[sub]] if omitted) —
        # so the claim must list everything the CSR asks for, not just the CN.
        token = _build_provisioner_token(cn, "/1.0/sign", {"sans": sans})
    except Exception as e:
        return False, f"Could not generate token: {e}"

    url = f"{config.CA_URL}/1.0/sign"
    payload = {"csr": csr_pem, "ott": token, "notAfter": VALIDITY[validity]}
    try:
        r = requests.post(url, json=payload, verify=config.CA_VERIFY, timeout=15)
    except requests.RequestException as e:
        return False, f"Could not reach the CA: {e}"

    if r.status_code not in (200, 201):
        return False, f"CA responded {r.status_code}: {r.text[:200]}"

    try:
        data = r.json()
    except ValueError:
        return False, "The CA returned an invalid response."
    cert_pem = data.get("crt")
    ca_pem = data.get("ca")
    if not cert_pem:
        return False, "CA response did not include a certificate."

    # PKCS#12 cannot carry ML-DSA keys (no standard encoding yet).
    # The certificate is already issued at this point: a failure here must not lose it.
    p12_bytes = None
    if key_type not in PQC_KEY_TYPES:
        try:
            p12_bytes = _build_pkcs12(key, cert_pem, ca_pem, cn, p12_password)
        except Exception:
            p12_bytes = None

    chain_pem = cert_pem + (ca_pem or "")
    files = {".crt": cert_pem, "-chain.crt": chain_pem, ".key": key_pem}
    if p12_bytes:
        files[".p12"] = p12_bytes

    return True, {
        "cert_pem": cert_pem,
        "chain_pem": chain_pem,
        "key_pem": key_pem,
        "p12_b64": base64.b64encode(p12_bytes).decode() if p12_bytes else None,
        "zip_b64": base64.b64encode(_build_zip(cn, files)).decode(),
    }
