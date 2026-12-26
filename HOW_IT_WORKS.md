# How StepCA-Control works and how to read the results

This document explains **what the platform does**, **how a certificate gets from a request to the inventory** and
**how to read what the dashboard shows**. It is written for administrators and security officers who run or audit the
PKI. Installation and options are in the [README](README.md); day-to-day commands are in
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## 1. Overview

StepCA-Control generates a private **two-tier PKI** (Root CA, Intermediate CA), runs it with `step-ca`, publishes the
revocation list, and adds a **dashboard** to issue, inspect and revoke certificates.

```
Setup (once)                  Run (docker compose)                         Use
─────────────────────        ─────────────────────────────────────        ─────────────────────────
.env (CA_DNS, key type) ─┐    step-ca    JWK + ACME provisioners   ◀───    step CLI / ACME clients
init-ca.sh             ──┴──▶ PostgreSQL certificates, revocations         (HTTPS :443)
  Root CA (offline)           nginx      AIA + CRL, reverse proxy   ◀───    Browsers, validators
  Intermediate CA             Dashboard  inventory, issue, revoke   ◀───    Administrators (HTTPS :8443)
  provisioners, template
```

The four services (`docker-compose.yml`):

| Service | Role |
|---------|------|
| `pki` | `step-ca` (official image, ≥ 0.31.0 for ML-DSA). Signs, revokes, publishes the CRL. Stores everything in PostgreSQL. |
| `pki-db` | PostgreSQL: the certificates and revocations of `step-ca`, plus the dashboard's own tables (users, session key). |
| `pki-http` | nginx. Port 80: `/intermediate_ca.crt` (AIA), `/intermediate_ca.crl` (CRL, proxied from `step-ca`), the ACME challenge, and a redirect to HTTPS. Port 8443 (`DASHBOARD_HTTPS_PORT`): the dashboard, with a certificate **issued by this PKI** (see section 9). |
| `pki-dashboard` | The Flask application in [`volumes/app/`](volumes/app/). It never touches the CA keys: it talks to `step-ca` over its HTTP API. |

## 2. Setting up: what `init-ca.sh` does

`init-ca.sh` reads `.env`, then uses throw-away containers of the `step-ca` image (no long-running service):

1. **Passwords**: random passwords for the root key, the intermediate key, the provisioner and PostgreSQL.
2. **Root CA** (about 20 years), key type from `CA_KEY_TYPE`, protected by **its own password**.
3. **Intermediate CA** (about 10 years), signed by the root, protected by a **different** password (the one `step-ca` uses).
4. **The root key moves to `root-ca-offline/`** with its password. The running CA does not need it.
5. **Provisioners**: `jwk` (scripts and the dashboard) and `acme`. The JWK key is always EC: JOSE has no ML-DSA yet.
6. **Leaf template** and **`ca.json`** (PostgreSQL, CRL, TLS settings), then the AIA copy of the intermediate for nginx.

Re-running it is safe: it refuses to overwrite an existing CA. `--force` destroys the keys and asks for confirmation.

| Key type (`CA_KEY_TYPE`) | Chain | Who can verify it |
|--------------------------|-------|-------------------|
| `EC-P521` (default), `EC-P384` | Classical | Every client |
| `ML-DSA-44` / `65` / `87` | Post-quantum (FIPS 204) | OpenSSL ≥ 3.5, Go ≥ 1.27. Not browsers, certbot, older stacks. |

## 3. How a certificate is issued

Three ways, all ending in the same `step-ca` signing:

| Method | For | Default lifetime |
|--------|-----|------------------|
| **Dashboard** | Occasional issuance by an administrator (server or client certificate) | 30 days, 90 days, 1 year or 2 years (default), chosen at issuance |
| **JWK provisioner** (`step ca certificate`) | Scripts, one-off automation, protected by the provisioner password | 2 years |
| **ACME provisioner** | Automated issuance with standard ACME clients | 90 days |

### From the dashboard

```
Browser ─▶ POST /api/issue ─▶ 1. validate the request (names, key type, sizes)
                              2. generate the key pair on the server (never stored)
                              3. build the CSR (SANs + a private "server/client" marker extension)
                              4. sign a one-time JWT with the provisioner key (PyJWT, ES512)
                              5. POST /1.0/sign to step-ca  ──▶  leaf template ──▶ signed certificate
Browser ◀─ certificate, chain, private key, .p12 (not for ML-DSA) ◀──────────────┘
```

* The **private key exists only in this response**: download it (all files at once as a `.zip`, or one by one), it
  cannot be retrieved again. The dashboard asks for confirmation before discarding a key that was not downloaded.
* The **certificate and its chain** (public part) can be downloaded again at any time from the certificate's details.
* **Renew** (in the details) pre-fills the form from an existing certificate and creates a new certificate and key; the
  previous one stays valid until it expires or is revoked. Renewing a certificate with IP or e-mail SANs needs those
  removed: the dashboard only issues host names.
* The **leaf template** ([`leaf.tpl.tmpl`](volumes/stepca/config/templates/certs/x509/leaf.tpl.tmpl)) reads the marker
  extension to choose `serverAuth` or `clientAuth`, adds the AIA and CRL URLs, then the marker is dropped (it never
  ends up in the certificate).
* **Key types**: EC P-384 / P-521, Ed25519, RSA 4096 / 8192 (generation takes a few seconds), ML-DSA-44 / 65 / 87.
  RSA below 4096 bits is not offered.
* **Names**: a certificate name must look like a host name (at least two labels); the dashboard also checks sizes and
  types, the CA checks that the SANs match the token.

## 4. Post-quantum (ML-DSA)

`step-ca` signs ML-DSA certificates since **0.31.0**, so the official `smallstep/step-ca:latest` image is used as is.
If you pin an older image (≤ 0.30.2), set `PQC_ENABLED=false`.

| What | How | Notes |
|------|-----|-------|
| ML-DSA **leaf** certificates | `PQC_ENABLED=true` | Work whatever the CA key type. No `.p12` (PKCS#12 cannot hold ML-DSA keys). |
| ML-DSA **Root and Intermediate** | `CA_KEY_TYPE=ML-DSA-65` before `init-ca.sh` | The whole chain is ML-DSA. Tested end to end, including issuance of every key type. |
| **Hybrid key exchange** | Automatic | X25519MLKEM768 is negotiated by the Go runtime when the client supports it. |

If your clients cannot verify ML-DSA chains, keep `EC-P521` and use ML-DSA only for leaf certificates you control.

## 5. Revocation and the CRL

Revoking from the dashboard asks for a reason (unspecified, key compromise, affiliation changed, superseded, cessation
of operation, privilege withdrawn), recorded in the CRL, then calls `POST /1.0/revoke` on `step-ca` with a one-time
token (passive revocation). `step-ca`
adds the serial to the **CRL**, regenerated on each revocation and at least every 6 hours (cached for 24 hours).
nginx publishes it at `http://<CA_DNS>/intermediate_ca.crl`, and every certificate carries that URL.

* There is **no live OCSP responder**: a revoked certificate is refused by clients **only after they refresh the CRL**.
* The HTTP endpoints must stay reachable for the clients that validate certificates (they are also served on HTTPS).

## 6. The inventory and the statuses

The dashboard reads the certificates `step-ca` stored in PostgreSQL, parses each one (`cryptography`) and combines it
with the revocation table. It refreshes every 60 seconds.

| Status | Meaning |
|--------|---------|
| **valid** | Not revoked, more than 30 days left |
| **expiring** | Not revoked, 30 days or less left (a 30-day certificate is "expiring" from the start) |
| **expired** | Past `notAfter` |
| **revoked** | In the revocation table (takes precedence over the other statuses) |

Each row shows the common name, SANs, serial, issue and expiry dates, days left, SHA-256 fingerprint, key type
(`EC-384`, `RSA-4096`, `ML-DSA-65`...), provisioner (`jwk` or `acme`) and whether it is a server or client certificate
(read from the certificate's extended key usage, so it works for any certificate, however issued). If the database is
unreachable, the dashboard **shows an error rather than listing revoked certificates as valid**.

## 7. Signing in to the dashboard

* **Accounts** live in PostgreSQL (salted password hashes). The first start creates `admin` and prints its password
  **once** in the container logs. More users: `flask --app app create-user <name>`.
* **Password change** on the *Account* page (12 characters minimum, current password, plus a code when two-factor
  authentication is on). It signs out the other sessions of the account.
* **Two-factor authentication (TOTP)**, ported from [PyFRC2G](https://github.com/olivierb46/PyFRC2G): enrol on the
  *Account* page (QR code, first code, 10 single-use recovery codes). A code works once, tolerates one 30-second step of
  clock drift and counts in the sign-in throttle. `MFA_REQUIRED=all` makes it mandatory. The secret and the recovery
  hashes are encrypted with a key derived from the database password (a Docker secret, not in the database).
  `flask --app app reset-mfa <name>` resets a user who lost both phone and codes.
* **Throttling and logs**: 5 failures per 5 minutes per address and user (per worker process), and a log line for every
  sign-in, failure, issuance and revocation with the user and the address.
* **Browser side**: CSRF token on the forms, CSP, frame and nosniff headers, `no-store` on the API (it returns a private key).

## 8. How the root key is protected

```
                 Root CA   ── used once, key in root-ca-offline/, then moved off the host
                    │ signs
                    ▼
             Intermediate CA   ── the only CA key the running `step-ca` holds
                    │
          ┌─────────┴─────────┐
      Server certs       Client certs
```

`root-ca-offline/` holds `root_ca_key`, `root_password` and `root_ca.crt`. **Back it up, then remove it from the host.**
You need it again only to issue a new intermediate (in about 10 years) or to rebuild the PKI. This limits the damage if
the online CA host is compromised.

## 9. Security and data

### HTTPS for the dashboard: nginx as an ACME client

`pki-http` uses the **ACME module of nginx** (`ngx_http_acme_module`, shipped in the official image) with the `acme`
provisioner of `step-ca`. Nobody creates the dashboard's certificate by hand:

```
nginx ──▶ https://pki:443/acme/acme/directory     (verified against the PKI root)
      ◀── HTTP-01 challenge: step-ca fetches http://<CA_DNS>/.well-known/acme-challenge/...  (answered by nginx, port 80)
      ◀── certificate for <CA_DNS> (90 days, ECDSA P-256), renewed by the module before it expires
```

* `pki-http` has the network alias `<CA_DNS>`, so `step-ca` reaches it by name for the challenge.
* `step-ca` lists `pki` in its `dnsNames` (written by `init-ca.sh`), so nginx and the dashboard verify its certificate.
  **A CA created by an older version needs `"pki"` added to `dnsNames` in `ca.json`** (or a re-init).
* The account key and certificate are kept in the `nginx-acme` Docker volume, so a restart does not re-issue.
* Works with an ML-DSA chain too (tested), as long as the image's OpenSSL can verify it.
* The certificate is issued by your private root: browsers show a warning until the root is installed.

**TLS settings of the dashboard** (`nginx-pki.conf.template`): TLS 1.2 and 1.3 only; TLS 1.2 limited to the three ECDSA
AEAD suites (the certificate is ECDSA); server-preferred ciphers; key exchange `X25519MLKEM768` (post-quantum hybrid)
then `X25519` and `secp384r1`; session tickets off; HSTS for two years; no OCSP stapling (there is no responder, revocation
is by CRL); `server_tokens off`. A client that offers only P-256 for key exchange is refused: add `secp256r1` to
`ssl_ecdh_curve` if you must support one. If you give nginx an RSA certificate (`key=rsa:...` on `acme_certificate`), the
TLS 1.2 suite list must be extended accordingly.

### What is stored where

| Where | What is stored | Protection |
|-------|----------------|------------|
| `root-ca-offline/` | Root key + password | Move offline; git-ignored |
| `volumes/stepca/secrets/` | Intermediate key, passwords, **decrypted JWK provisioner key** | Mode 600; git-ignored; mounted read-only into the dashboard |
| `secrets/pg_password.txt` | PostgreSQL password (Docker secret) | Git-ignored; also derives the MFA encryption key |
| PostgreSQL | Certificates, revocations, dashboard users, MFA secrets (encrypted), session key | Not published outside the Docker network |
| Dashboard memory | Private keys during one request | Never written to disk or the database |

Things to know before relying on it:

* The dashboard certificate comes from the PKI itself: install the root in your browsers, or they will warn.
* The dashboard holds the provisioner key: whoever controls it can issue certificates. The `jwk` provisioner has no
  name policy yet, so restrict who can sign in, and enable MFA.
* If `step-ca` is down when nginx starts, HTTPS is unavailable until nginx retries (about a minute); `docker-compose.yml` waits for the CA to be healthy first.

## 10. Limits

* No OCSP: revocation is by CRL only.
* The dashboard shows what `step-ca` stored; certificates issued by other CAs are not listed.
* Passive revocation only; renewal from the dashboard is manual (automate it with `step ca renew` or ACME).
* ML-DSA needs `step-ca` 0.31.0 or later, and clients that understand ML-DSA chains.
* No roles: every signed-in user can issue and revoke.
* Single-file bind mounts need `init-ca.sh` to have run before `docker compose up`.
