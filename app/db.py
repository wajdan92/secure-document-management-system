"""SQLite access and schema.

The database holds metadata, ACLs, wrapped (encrypted) keys and the audit log.
It never holds document plaintext, plaintext filenames, plaintext private keys
or passwords."""
import sqlite3
from flask import current_app, g

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    username         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash    TEXT NOT NULL,                 -- Argon2id (salt embedded)
    role             TEXT NOT NULL CHECK (role IN ('admin','user')),
    public_key_pem   TEXT NOT NULL,                 -- RSA-3072 public key
    enc_private_key  BLOB NOT NULL,                 -- AES-256-GCM(KEK, PKCS8 DER)
    kek_salt         BLOB NOT NULL,                 -- salt for Argon2id KEK derivation
    pk_nonce         BLOB NOT NULL,
    is_active        INTEGER NOT NULL DEFAULT 1,
    failed_logins    INTEGER NOT NULL DEFAULT 0,
    locked_until     REAL NOT NULL DEFAULT 0,
    created_at       REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    id            TEXT PRIMARY KEY,                 -- random UUID4
    owner_id      INTEGER NOT NULL REFERENCES users(id),
    enc_name      BLOB NOT NULL,                    -- filename encrypted with the document DEK
    name_nonce    BLOB NOT NULL,
    size          INTEGER NOT NULL,                 -- plaintext size (accepted metadata leak)
    storage_name  TEXT NOT NULL UNIQUE,             -- random blob name, unrelated to id
    version       INTEGER NOT NULL DEFAULT 1,
    blob_sha512   TEXT NOT NULL,                    -- SHA-512 of the stored ciphertext blob
    signature     BLOB NOT NULL,                    -- RSA-PSS signature of (id|version|sha512)
    signed_by     INTEGER NOT NULL REFERENCES users(id),
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS permissions (
    doc_id      TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    role        TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
    granted_by  INTEGER NOT NULL REFERENCES users(id),
    granted_at  REAL NOT NULL,
    expires_at  REAL,                                -- NULL = no expiry
    PRIMARY KEY (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS document_keys (
    doc_id       TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id      INTEGER NOT NULL REFERENCES users(id),
    wrapped_dek  BLOB NOT NULL,                      -- RSA-OAEP(user public key, DEK)
    PRIMARY KEY (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    actor_id    INTEGER,
    actor_name  TEXT,
    action      TEXT NOT NULL,
    target      TEXT,
    outcome     TEXT NOT NULL,
    ip          TEXT,
    details     TEXT,
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL
);

-- Defence in depth: the application path can only INSERT audit rows.
-- (Someone with raw file access can drop these triggers; the HMAC chain
--  is what detects that kind of tampering.)
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


def connect(path):
    conn = sqlite3.connect(str(path), timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_schema(path):
    conn = connect(path)
    conn.executescript(SCHEMA)
    conn.close()
