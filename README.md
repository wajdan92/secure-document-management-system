# SecureDocs — Secure Document Management System

**Team:** 23F-3046 Abdur Rafay Baig · 23F-3022 Wajdan Ali Zikria · 23F-3025 Sameer Ahmed

A Flask web application for uploading, storing, sharing and downloading confidential
documents. Documents are encrypted at rest, sharing is enforced both by server-side
access control and by cryptography, tampering is detected, and every security-relevant
action is written to a tamper-evident audit log.

![Architecture](docs/architecture.png)

## Security design at a glance

| Concern | Mechanism | Library |
|---|---|---|
| Passwords | Argon2id (m=64 MiB, t=3, p=4), lockout after 5 failures | argon2-cffi |
| User keys | RSA-3072 key pair per user; private key encrypted with AES-256-GCM under an Argon2id-derived key from the user's password | cryptography |
| Document confidentiality | Fresh 256-bit key (DEK) per document, AES-256-GCM, AAD binds ciphertext to `doc_id` + version | cryptography |
| Sharing | DEK wrapped with each authorised user's RSA public key (RSA-OAEP-SHA256) | cryptography |
| Revocation | ACL row + wrapped key deleted **and** DEK rotated (document re-encrypted) | cryptography |
| Integrity / authenticity | SHA-512 of stored blob + RSA-PSS (SHA-512) signature of last writer + GCM tag | cryptography |
| Access control | System RBAC (admin/user) + document DAC (owner/editor/viewer) + optional expiry; one `authorize()` choke point on every route | — |
| Audit | Append-only table (SQL triggers) + HMAC-SHA-512 hash chain + external checkpoint file | hmac/hashlib |
| Web | CSRF tokens, HttpOnly + SameSite=Strict cookies, CSP, `no-store`, no plaintext temp files | Flask |

Admins can manage users, read the audit trail and verify integrity, but **cannot read
document contents** (no wrapped key is ever issued to them implicitly).

## Setup

Requires Python 3.9+.

```bash
cd securedocs
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
# If pip tries to compile 'cryptography' from source and fails, use pre-built wheels:
#   pip install --only-binary=:all: -r requirements.txt
```

## Run

```bash
flask --app run seed-demo            # creates the demo accounts below (test data only)
python run.py                        # http://127.0.0.1:5000
```

| Username | Password | Role |
|---|---|---|
| admin | AdminPass123 | admin |
| alice | AlicePass123 | user |
| bob | BobPass12345 | user |
| charlie | CharliePass1 | user |

These are throw-away test credentials. For a real deployment create an admin with
`flask --app run create-admin <name>` (admins cannot self-register), serve behind HTTPS
and set `SECUREDOCS_SECURE_COOKIES=1`. Keep the key directory on a separate volume:
`SECUREDOCS_KEY_DIR=/secure/volume/keys`.

Runtime data lives in `instance/` (git-ignored):

```
instance/securedocs.db     metadata, ACLs, wrapped keys, audit log
instance/storage/*.bin     encrypted document blobs (random names)
instance/keys/             audit HMAC key, session-signing key, audit checkpoint
```

To reset everything: stop the server and delete `instance/`.

## Security tests (Part 3)

```bash
pytest -v -s tests/
```

`tests/test_security_scenarios.py` runs the seven adversarial scenarios against an
isolated temporary instance and prints the evidence. Saved output:
[`docs/security_test_output.txt`](docs/security_test_output.txt).

| # | Scenario | Result |
|---|---|---|
| 1 | Unauthorized document access | 404, logged `ACCESS_DENIED`; admin also gets 404 |
| 2 | Identifier manipulation (IDOR) | 404 for every forged id; same response as a non-existent id |
| 3 | Storage + DB exposure | ciphertext, encrypted filenames, Argon2id hashes only; metadata visible |
| 4 | Document modified on disk | SHA-512, GCM tag and signature checks fail; download blocked (409) |
| 5 | Privilege misuse | viewer/editor beyond role → 403; user → admin pages 403; role injection ignored |
| 6 | Access after revocation | 404; old DEK no longer decrypts (key rotated); downloaded copies remain (limitation) |
| 7 | Audit tampering | SQL update/delete blocked; forged / deleted / truncated rows detected |

### Live demonstration scripts

Run while the server is running, then look at the app:

```bash
python scripts/attacker_view_storage.py                     # scenario 3
python scripts/attack_tamper_document.py <doc-id> [--rewrite-hash]   # scenario 4
python scripts/attack_tamper_audit.py update|forge|delete <seq>      # scenario 7
flask --app run verify-audit                                # CLI chain verification
```

Screenshots of every scenario are in [`docs/screenshots/`](docs/screenshots/).

## Project layout

```
app/
  __init__.py     app factory, server key loading, error pages
  config.py       settings (paths, timeouts, cookie flags)
  db.py           SQLite schema (+ append-only audit triggers)
  crypto.py       ALL cryptographic operations (no home-made crypto)
  security.py     sessions + in-memory key store, CSRF, headers, decorators
  access.py       authorize(): the single access-control decision point
  auth.py         register, login, lockout, password change
  documents.py    upload, list, download, update, share, revoke, delete, verify
  admin.py        user management, audit investigation, integrity scan
  audit.py        HMAC hash-chained audit log + verification
  cli.py          create-admin, seed-demo, verify-audit
scripts/          attack demonstration scripts
tests/            security scenario tests
docs/             architecture diagram, screenshots, test evidence
```

## Acknowledgements

- [Flask](https://flask.palletsprojects.com/) — web framework (BSD-3)
- [pyca/cryptography](https://cryptography.io/) — AES-GCM, RSA-OAEP, RSA-PSS, SHA-512 (Apache-2.0/BSD)
- [argon2-cffi](https://argon2-cffi.readthedocs.io/) — Argon2id (MIT)
- OWASP Cheat Sheets: Password Storage, Authorization, CSRF Prevention, Logging
- NIST SP 800-38D (GCM), NIST SP 800-57 (key management), RFC 8017 (RSA OAEP/PSS), RFC 9106 (Argon2)
- W. Stallings & L. Brown, *Computer Security: Principles and Practice* (course textbook)
