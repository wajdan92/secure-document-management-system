"""Tamper-evident audit trail.

Every entry stores prev_hash and entry_hash = HMAC-SHA512(K_audit, prev_hash | entry).
K_audit lives in the key directory, NOT in the database, so someone who can edit
the database file cannot recompute valid hashes after changing a row.
The latest (seq, hash) is also written to a checkpoint file outside the DB so that
deleting the newest rows (tail truncation) is detected too.

Never logged: passwords, keys, document contents or plaintext filenames."""
import json
import threading
import time

from flask import current_app, g, has_request_context, request

from . import crypto
from .db import get_db

GENESIS = "0" * 128
_lock = threading.Lock()


def _canonical(row) -> str:
    fields = {k: row[k] for k in
              ("seq", "ts", "actor_id", "actor_name", "action", "target", "outcome", "ip", "details")}
    return json.dumps(fields, sort_keys=True, separators=(",", ":"))


def _checkpoint_path(app):
    return app.config["KEY_DIR"] / "audit_checkpoint.json"


def log(action, outcome="success", target=None, details=None, actor=None):
    app = current_app._get_current_object()
    if actor is None and has_request_context():
        actor = g.get("user")
    ip = request.remote_addr if has_request_context() else None
    db = get_db()   # works in request and CLI app contexts
    with _lock:
        db.execute("BEGIN IMMEDIATE")
        try:
            last = db.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = last["entry_hash"] if last else GENESIS
            seq = (last["seq"] + 1) if last else 1
            row = {
                "seq": seq,
                "ts": round(time.time(), 6),
                "actor_id": actor["id"] if actor else None,
                "actor_name": actor["username"] if actor else None,
                "action": action,
                "target": target,
                "outcome": outcome,
                "ip": ip,
                "details": json.dumps(details, sort_keys=True) if details else None,
            }
            entry_hash = crypto.audit_mac(app.config["AUDIT_KEY"], prev_hash, _canonical(row))
            db.execute(
                "INSERT INTO audit_log (seq, ts, actor_id, actor_name, action, target, outcome, ip,"
                " details, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (row["seq"], row["ts"], row["actor_id"], row["actor_name"], row["action"],
                 row["target"], row["outcome"], row["ip"], row["details"], prev_hash, entry_hash))
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        _checkpoint_path(app).write_text(json.dumps({"seq": seq, "hash": entry_hash}))


def verify_chain(db=None):
    """Returns (ok, problems, count)."""
    app = current_app._get_current_object()
    db = db or get_db()
    key = app.config["AUDIT_KEY"]
    problems = []
    prev_hash = GENESIS
    expected_seq = 1
    count = 0
    for row in db.execute("SELECT * FROM audit_log ORDER BY seq"):
        count += 1
        if row["seq"] != expected_seq:
            problems.append(f"Gap in sequence: expected #{expected_seq}, found #{row['seq']} "
                            f"(records deleted)")
        if not crypto.constant_time_eq(row["prev_hash"], prev_hash):
            problems.append(f"Entry #{row['seq']}: chain link broken (prev_hash mismatch)")
        recomputed = crypto.audit_mac(key, row["prev_hash"], _canonical(row))
        if not crypto.constant_time_eq(recomputed, row["entry_hash"]):
            problems.append(f"Entry #{row['seq']}: contents modified (HMAC mismatch)")
        prev_hash = row["entry_hash"]
        expected_seq = row["seq"] + 1

    cp_file = _checkpoint_path(app)
    if cp_file.exists():
        cp = json.loads(cp_file.read_text())
        if cp["seq"] != expected_seq - 1 or not crypto.constant_time_eq(cp["hash"], prev_hash):
            problems.append(f"Checkpoint mismatch: checkpoint says last entry is #{cp['seq']}, "
                            f"log ends at #{expected_seq - 1} (tail truncated or replaced)")
    return (not problems), problems, count
