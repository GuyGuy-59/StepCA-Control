# StepCA-Control

A self-contained private PKI built on [`step-ca`](https://smallstep.com/docs/step-ca/), with a web dashboard to
issue, inspect and revoke certificates. One command generates the whole PKI (offline root, intermediate, ACME and
JWK provisioners, CRL), Docker Compose runs it.

| Feature | |
|---------|---|
| **Two-tier CA** | Root key kept offline, Intermediate online; EC, or **post-quantum ML-DSA** |
| **Issuance** | Dashboard (server / client certificates), JWK provisioner (CLI), ACME (automation) |
| **Key types** | EC P-256 / P-384 / P-521, Ed25519, RSA 4096 / 8192, ML-DSA-44 / 65 / 87 |
| **Inventory** | Every certificate with status (valid, expiring, expired, revoked), SANs, fingerprint, key type |
| **Revocation** | From the dashboard, published in a CRL over HTTP |
| **Dashboard sign-in** | Password + optional **two-factor authentication (TOTP)** with recovery codes, throttling, audit log |
| **Distribution** | AIA (`/intermediate_ca.crt`) and CRL (`/intermediate_ca.crl`) served by nginx |
| **HTTPS dashboard** | nginx gets and renews **its own certificate from this PKI** with its ACME module |

> **StepCA-Control is a reference deployment.** Review certificate lifetimes, subjects, network exposure and
> authentication before production use.

## 🖼️ Overview

| Dashboard | Issue a certificate |
|:---:|:---:|
| [![Dashboard](docs/dashboard.png)](docs/dashboard.png) | [![Issue](docs/issue-certificate.png)](docs/issue-certificate.png) |
| **Issued certificate, ready to download** | **Certificate detail** |
| [![Result](docs/issue-result.png)](docs/issue-result.png) | [![Detail](docs/certificate-detail.png)](docs/certificate-detail.png) |

## 📦 Repository content

| Path | What it is |
|------|------------|
| [`init-ca.sh`](init-ca.sh) | Generates the whole PKI (keys, passwords, `ca.json`, provisioners, template) from `.env` |
| [`docker-compose.yml`](docker-compose.yml) | `step-ca`, PostgreSQL, nginx (AIA / CRL / reverse proxy) and the dashboard |
| [`BUILD/`](BUILD/) | Dockerfiles: the dashboard, and `step-ca` + `step` built with ML-DSA support; pinned requirements |
| [`volumes/app/`](volumes/app/) | The dashboard (Flask): certificates, issuance, revocation, sign-in and MFA, tests |
| [`HOW_IT_WORKS.md`](HOW_IT_WORKS.md) | What the platform does and how to read the results |
| [`docs/`](docs/) | [Operations](docs/OPERATIONS.md), screenshots |

## 🚀 Quick start

Prerequisites: Docker with Compose v2, Bash, OpenSSL, and a DNS name pointing to the host.

```bash
git clone https://github.com/GuyGuy-59/StepCA-Control.git && cd StepCA-Control
bash init-ca.sh pki.example.com      # creates .env, builds step-ca (a few minutes the first time), generates the PKI
docker compose up -d --build         # https://pki.example.com:8443/ (nginx certificate issued by the PKI)
docker compose logs pki-dashboard | grep "default dashboard user"    # the admin password, printed once
```

Then:

1. Save the **Root CA fingerprint** printed by `init-ca.sh` and install `volumes/stepca/certs/root_ca.crt` in the
   trust store of your clients (browsers included, otherwise they warn about the dashboard certificate).
2. **Move `root-ca-offline/` off the host** (it holds the root private key; the running CA does not need it).
3. Sign in as `admin`, then enable **two-factor authentication** on the *Account* page.

`init-ca.sh` is idempotent: it refuses to overwrite an existing CA (`--force` destroys it, after a confirmation).

## ⚙️ Configuration

One file, [`.env`](.env.example), created from `.env.example` on the first run:

| Variable | Default | Meaning |
|----------|---------|---------|
| `CA_DNS` | `pki.example.com` | PKI hostname: `ca.json`, certificate template, CRL / AIA URLs, nginx, JWT audience |
| `CA_KEY_TYPE` | `EC-P521` | Root and Intermediate key, fixed at init: `EC-P521`, `EC-P384`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` |
| `PQC_ENABLED` | `true` | Offer ML-DSA leaf certificates in the dashboard |
| `MFA_REQUIRED` | *(empty)* | `all`: every account must enrol two-factor authentication at its next sign-in |
| `DASHBOARD_HTTPS_PORT` | `8443` | Host port of the dashboard over HTTPS (443 is the `step-ca` API) |
| `COOKIE_SECURE` | `true` | `Secure` flag of the session cookie (the dashboard is served over HTTPS) |

## 🔐 Security

* **Two-factor authentication (TOTP)**, ported from [PyFRC2G](https://github.com/olivierb46/PyFRC2G): QR-code
  enrolment, 10 single-use recovery codes, replay protection, throttled, secrets encrypted in PostgreSQL.
  Details: [Operations](docs/OPERATIONS.md#two-factor-authentication-totp).
* Login throttling and audit log (sign-in, issuance, revocation with user and IP), CSRF token on forms,
  CSP / frame / nosniff headers, input validation, no private key stored after issuance.
* The root key is generated with its own password and moved to `root-ca-offline/`.
* **Post-quantum**: ML-DSA leaf certificates and an optional ML-DSA CA. Clients must verify ML-DSA chains
  (OpenSSL >= 3.5, Go >= 1.27): [How it works](HOW_IT_WORKS.md#4-post-quantum-ml-dsa).
* The dashboard is served over **HTTPS**: nginx obtains its certificate from the `acme` provisioner (HTTP-01) and
  renews it by itself; the CRL proxy and the dashboard verify `step-ca` against the PKI root. TLS 1.2/1.3 only,
  ECDSA AEAD suites, post-quantum hybrid key exchange (X25519MLKEM768) first, HSTS, no session tickets.
* Known gaps: no name policy on the `jwk` provisioner, `step-ca` runs as root (see [How it works](HOW_IT_WORKS.md#9-security-and-data)).

## 🧪 Tests

```bash
pip install -r BUILD/requirements-dev.txt
ruff check . && pytest
```

The unit tests need no database or CA. To also run the live tests against a real `step-ca`, set `STEPCA_IT_URL`,
`STEPCA_IT_JWK` (a decrypted `volumes/stepca/secrets/revoke_jwk.json`) and, for an ML-DSA-capable CA,
`STEPCA_IT_PQC=1`.

## 📚 Documentation

* [How it works](HOW_IT_WORKS.md): setup, issuance, post-quantum, revocation, statuses, sign-in, data and limits
* [Operations](docs/OPERATIONS.md): checks, issuing and revoking, MFA, backups, teardown, Windows

## 📄 License

GPL-3.0, see [LICENSE](LICENSE).
