"""DEMO (scenario 7): try to alter / delete audit records.

    python scripts/attack_tamper_audit.py update <seq>    # try normal UPDATE (blocked by trigger)
    python scripts/attack_tamper_audit.py forge  <seq>    # drop triggers, rewrite actor_name
    python scripts/attack_tamper_audit.py delete <seq>    # drop triggers, delete the record

Afterwards log in as admin -> Audit log -> Verify hash chain
(or run:  flask --app run verify-audit)."""
import os
import sqlite3
import sys
from pathlib import Path

DATA = Path(os.environ.get("SECUREDOCS_DATA_DIR", Path(__file__).resolve().parent.parent / "instance"))

if len(sys.argv) < 3 or sys.argv[1] not in ("update", "forge", "delete"):
    sys.exit(__doc__)
mode, seq = sys.argv[1], int(sys.argv[2])
conn = sqlite3.connect(DATA / "securedocs.db")
row = conn.execute("SELECT seq, actor_name, action, outcome FROM audit_log WHERE seq=?",
                   (seq,)).fetchone()
if row is None:
    sys.exit("no such audit entry")
print(f"Target entry: #{row[0]} actor={row[1]} action={row[2]} outcome={row[3]}")

if mode == "update":
    try:
        conn.execute("UPDATE audit_log SET actor_name='someone-else' WHERE seq=?", (seq,))
        conn.commit()
        print("UPDATE succeeded")
    except sqlite3.IntegrityError as e:
        print(f"UPDATE blocked: {e}")
else:
    conn.execute("DROP TRIGGER IF EXISTS audit_no_update")
    conn.execute("DROP TRIGGER IF EXISTS audit_no_delete")
    print("Dropped append-only triggers (attacker has raw file access)")
    if mode == "forge":
        conn.execute("UPDATE audit_log SET actor_name='someone-else', outcome='success' WHERE seq=?",
                     (seq,))
        print("Rewrote actor_name and outcome")
    else:
        conn.execute("DELETE FROM audit_log WHERE seq=?", (seq,))
        print("Deleted the record")
    conn.commit()
    print("Triggers are re-created automatically on the next app start.")
