"""DEMO (scenario 4): modify a stored document directly on disk, bypassing the app.

    python scripts/attack_tamper_document.py <document-id> [--rewrite-hash]

--rewrite-hash also updates the SHA-512 in the database (a smarter attacker);
the RSA-PSS signature check still fails because the attacker cannot re-sign.
Afterwards open the document in the app and click Download or Verify integrity."""
import hashlib
import os
import sqlite3
import sys
from pathlib import Path

DATA = Path(os.environ.get("SECUREDOCS_DATA_DIR", Path(__file__).resolve().parent.parent / "instance"))

if len(sys.argv) < 2:
    sys.exit(__doc__)
doc_id = sys.argv[1]
conn = sqlite3.connect(DATA / "securedocs.db")
row = conn.execute("SELECT storage_name FROM documents WHERE id=?", (doc_id,)).fetchone()
if row is None:
    sys.exit("no such document id")
path = DATA / "storage" / f"{row[0]}.bin"
data = bytearray(path.read_bytes())
pos = min(40, len(data) - 1)
data[pos] ^= 0xFF
path.write_bytes(bytes(data))
print(f"Flipped byte {pos} of {path.name}")
if "--rewrite-hash" in sys.argv:
    conn.execute("UPDATE documents SET blob_sha512=? WHERE id=?",
                 (hashlib.sha512(bytes(data)).hexdigest(), doc_id))
    conn.commit()
    print("Also rewrote blob_sha512 in the database to match")
