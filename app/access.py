"""Document-level access control: the single choke point every document route
calls before doing anything.

Model = hybrid:
  * RBAC at system level: 'admin' or 'user'. Admins manage accounts and audit
    logs but receive NO implicit access to document contents.
  * DAC at document level: the owner decides who gets 'editor' or 'viewer'.
  * Optional expiry on each grant (attribute-based condition).
The permission is re-read from the DB on every request (complete mediation),
so a revoke takes effect on the very next request."""
import time

from flask import abort, g

from . import audit
from .db import get_db

# action -> document roles allowed to perform it (least privilege)
POLICY = {
    "view":     {"owner", "editor", "viewer"},
    "download": {"owner", "editor", "viewer"},
    "verify":   {"owner", "editor", "viewer"},
    "update":   {"owner", "editor"},
    "share":    {"owner"},
    "revoke":   {"owner"},
    "delete":   {"owner"},
}


def get_permission(doc_id, user_id):
    row = get_db().execute("SELECT * FROM permissions WHERE doc_id = ? AND user_id = ?",
                           (doc_id, user_id)).fetchone()
    if row and row["expires_at"] is not None and row["expires_at"] < time.time():
        return None
    return row


def authorize(doc_id, action):
    """Returns (document_row, permission_row) or aborts.

    * No permission at all (or doc does not exist) -> 404, so an attacker
      guessing IDs cannot even learn whether a document exists.
    * Has some permission but not enough -> 403 (privilege misuse).
    Both outcomes are written to the audit trail."""
    user = g.user
    doc = get_db().execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    perm = get_permission(doc_id, user["id"]) if doc else None
    if doc is None or perm is None:
        audit.log("ACCESS_DENIED", "denied", target=f"doc:{doc_id}",
                  details={"action": action,
                           "reason": "no such document" if doc is None else "no permission"})
        abort(404)
    if perm["role"] not in POLICY[action]:
        audit.log("PRIVILEGE_DENIED", "denied", target=f"doc:{doc_id}",
                  details={"action": action, "role": perm["role"]})
        abort(403, description=f"Your role on this document ({perm['role']}) "
                               f"does not allow '{action}'.")
    return doc, perm
