# Operations

Day-to-day use: checking the deployment, issuing and revoking certificates, backups, teardown. Back to the [README](../README.md).

## Verifying the Deployment

### Check the CA health

```bash
docker exec pki \
  curl -sk https://localhost:443/health
```

Expected response:

```json
{"status":"ok"}
```

---

### List provisioners

```bash
docker exec pki step ca provisioner list
```

---

### Check CRL generation

```bash
docker exec pki \
  curl -sk https://localhost:443/crl -o /tmp/crl.der

openssl crl \
  -inform DER \
  -in /tmp/crl.der \
  -noout \
  -lastupdate \
  -nextupdate
```

---

### Check HTTP distribution

```bash
source .env

curl -sI http://$CA_DNS/intermediate_ca.crt        # also on https://$CA_DNS:8443/
curl -s http://$CA_DNS/intermediate_ca.crl \
  | openssl crl -inform DER -noout -nextupdate
```

## Issuing Certificates

### Using the JWK Provisioner

Bootstrap trust on a client:

```bash
step ca bootstrap \
  --ca-url https://$CA_DNS \
  --fingerprint <ROOT_FINGERPRINT>
```

Issue a certificate:

```bash
step ca certificate \
  web01.example.com \
  web01.crt \
  web01.key \
  --provisioner jwk \
  --ca-url https://$CA_DNS \
  --san web01.example.com \
  --password-file volumes/stepca/secrets/provisioner_pwd
```

---

### Using ACME

The ACME directory is available at:

```text
https://<CA_DNS>/acme/acme/directory
```

Example:

```bash
certbot certonly \
  --standalone \
  --server https://$CA_DNS/acme/acme/directory \
  -d web01.example.com
```

The client must trust the Root CA before connecting to the private CA.

---

# StepCA-Control Dashboard

![StepCA-Control Dashboard](dashboard.png)

The StepCA-Control dashboard provides a centralized view of certificates issued by the PKI.

The dashboard displays:

* Certificate subject
* Subject Alternative Names
* Issuer
* Serial number
* Fingerprint
* Validity period
* Certificate status
* Key type
* Provisioner

Supported statuses include:

* Valid
* Expiring
* Expired
* Revoked

## Certificate Details

![Certificate Details](certificate-detail.png)

Each certificate can be inspected to view:

* Subject DN
* Issuer DN
* SANs
* Serial number
* Fingerprint
* Key algorithm
* Validity dates
* Provisioner
* Current certificate status

## Certificate Issuance from the Dashboard

![Issue Certificate](issue-certificate.png)

The dashboard can issue certificates directly through the `step-ca` API.

Supported certificate types:

* Server certificates
* Client certificates

Supported key algorithms:

* EC P-384
* EC P-521
* RSA 4096
* RSA 8192 (key generation takes several seconds)
* ML-DSA-44 / 65 / 87 (post-quantum, **opt-in**, see below)

ML-DSA options appear when `PQC_ENABLED=true` in `.env` (the default with step-ca ≥ 0.31.0,
see [How it works](../HOW_IT_WORKS.md#4-post-quantum-ml-dsa)). PKCS#12 cannot hold ML-DSA keys, so no `.p12` is offered
for them.

The generated certificate package can include:

* Certificate
* Full certificate chain
* Private key
* PKCS#12 bundle

![Certificate Issuance Result](issue-result.png)

Private keys and generated certificate packages are not stored server-side after issuance.

The validity (30 days, 90 days, 1 year, 2 years) is chosen in the form. From a certificate's details you can download
the certificate or its full chain again, renew it (new key, pre-filled form) or revoke it with a reason.

### Updating the dashboard of an existing deployment

The CA, its database and `ca.json` are unchanged: restart the dashboard only.

```bash
git pull
docker compose restart pki-dashboard
```

Open sessions have to sign in again once.

## Dashboard Authentication

The dashboard requires authentication.

On first startup, a default `admin` user is created with a randomly generated password.

Retrieve it from the logs:

```bash
docker compose logs pki-dashboard \
  | grep "default dashboard user"
```

Create another user:

```bash
docker exec -it pki-dashboard \
  flask --app app create-user <username>
```

Passwords are stored as salted password hashes using Werkzeug. Each user can change their own on the *Account* page.

### Two-factor authentication (TOTP)

Every account can add a **time-based one-time code** (RFC 6238: 6 digits, 30 seconds, as shown by Aegis, FreeOTP,
Google or Microsoft Authenticator, Bitwarden, 1Password...) to its password. *Account > Two-factor authentication*:
scan the QR code (the key can also be typed), confirm with a first code, and keep the **10 recovery codes** (single
use, shown once). At sign-in the password is followed by a code. A code works once (replay protection), tolerates one
30-second step of clock drift and counts in the sign-in throttle. Turning it off or renewing the recovery codes asks
for the password and a code.

`MFA_REQUIRED=all` in `.env` forces the enrolment at the next sign-in and forbids turning it off. The secret and the
recovery code hashes are encrypted in PostgreSQL with a key derived from the database password (a Docker secret, not
in the database). If a user lost both the phone and the codes:

```bash
docker exec -it pki-dashboard flask --app app reset-mfa <username>
```

MFA protects the dashboard sign-in only; it does not replace network access control or TLS in front of the dashboard.

Failed logins are throttled (5 attempts per 5 minutes per IP and username, per worker process) and logged,
as are certificate issuance and revocation (with the dashboard user). Unknown and known users take the same
time to answer. The default password is printed once in the container logs: change it right away.

> Application authentication should not be considered a replacement for network segmentation or access control.

## Certificate Revocation

Certificate revocation is available through the dashboard.

The dashboard communicates with `step-ca` through its HTTP API using a provisioner-signed token.

No Docker socket is required.

No `step` subprocess is required for dashboard revocation.

Manual revocation is also possible:

```bash
docker exec -it pki \
  step ca revoke <serial> \
  --ca-url https://$CA_DNS \
  --root /home/step/certs/root_ca.crt
```

## Maintenance

### Reload the CA configuration

After modifying `ca.json`:

```bash
docker kill -s HUP pki
```

---

### Inspect a certificate

```bash
step certificate inspect web01.crt --short
```

---

### Backup the PostgreSQL database

```bash
docker exec pki-db \
  pg_dump -U stepca stepca \
  > stepca-$(date +%F).sql
```

---

### Revoke a certificate

```bash
docker exec -it pki \
  step ca revoke <serial>
```

Or use the StepCA-Control dashboard.

## Optional nginx Basic Authentication

The dashboard already requires application-level authentication.

An additional nginx authentication layer can be enabled.

Create an htpasswd file:

```bash
htpasswd -c volumes/nginx/htpasswd admin
```

Add `auth_basic "StepCA-Control"; auth_basic_user_file /etc/nginx/htpasswd;` to the `location /` of the HTTPS server in
`volumes/nginx/nginx-pki.conf.template` (keep the AIA/CRL locations open: clients need them), and mount the file:

```yaml
volumes:
  - ./volumes/nginx/htpasswd:/etc/nginx/htpasswd:ro
```

Then restart the stack:

```bash
docker compose up -d
```

## Teardown

Stop the services while preserving data:

```bash
docker compose down
```

Remove the PostgreSQL database and the nginx ACME state (account key, dashboard certificate):

```bash
docker compose down -v        # also removes the nginx-acme volume
rm -rf volumes/db
```

Remove CA material (keep the tracked certificate template):

```bash
rm -rf volumes/stepca/certs volumes/stepca/secrets volumes/stepca/db volumes/stepca/config/ca.json
rm -rf secrets
rm -f volumes/nginx/intermediate_ca.crt
```

Remove the offline Root CA vault:

```bash
rm -rf root-ca-offline
```

> These operations are destructive. Always verify your backups before deleting CA material.

## Windows and Docker Desktop

If PostgreSQL fails with:

```text
initdb: error: could not change permissions of directory
Operation not permitted
```

A previous PostgreSQL container may still be running or holding the bind mount.

Run:

```bash
docker compose down
```

Wait until all containers have stopped, then remove the database directory:

```bash
rm -rf volumes/db
```

Finally restart the stack:

```bash
docker compose up -d
```
