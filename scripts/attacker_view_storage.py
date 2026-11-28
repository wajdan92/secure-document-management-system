"""DEMO (scenario 3): what an attacker sees after stealing the database file and the
blob storage directory -- but not the key directory or anyone's password.

    python scripts/attacker_view_storage.py
"""
import os
import sqlite3
import sys
from pathlib import Path

DATA = Path(os.environ.get("SECUREDOCS_DATA_DIR", Path(__file__).resolve().parent.parent / "instance"))

conn = sqlite3.connect(DATA / "securedocs.db")
conn.row_factory = sqlite3.Row

print("=== STOLEN: instance/storage/*.bin ===")
for blob in sorted((DATA / "storage").glob("*.bin")):
    data = blob.read_bytes()
    printable = sum(32 <= b < 127 for b in data) / max(len(data), 1)
    print(f"{blob.name}  {len(data):>7} bytes  first bytes: {data[:24].hex()}  "
          f"printable chars: {printable:.0%}")

print("\n=== STOLEN: users table ===")
for u in conn.execute("SELECT id, username, role, password_hash, length(enc_private_key) AS pk FROM users"):
    print(f"#{u['id']} {u['username']:10} {u['role']:5} hash={u['password_hash'][:38]}...  "
          f"encrypted private key: {u['pk']} bytes")

print("\n=== STOLEN: documents table ===")
for d in conn.execute("SELECT * FROM documents"):
    print(f"id={d['id']} owner=#{d['owner_id']} size={d['size']}B v{d['version']} "
          f"filename(ciphertext)={d['enc_name'].hex()[:32]}...")

print("\n=== STOLEN: permissions (who can access what) ===")
for p in conn.execute("SELECT doc_id, user_id, role FROM permissions"):
    print(f"doc {p['doc_id'][:8]}... user #{p['user_id']} -> {p['role']}")

print("\nCONCLUSION: contents, filenames, passwords, private keys and document keys are")
print("unreadable. Metadata (usernames, sizes, timestamps, sharing graph) is visible.")
sys.exit(0)
