"""Administrator console: account management, audit investigation, integrity scan.

Least privilege: an admin can see WHO did WHAT to WHICH document id and WHEN,
and can check that every stored blob is intact, but has no wrapped DEK for
documents nobody shared with them -- so they cannot read the contents."""
import time

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from . import audit, security
from .db import get_db
from .documents import check_integrity

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/users")
@security.admin_required
def users():
    db = get_db()
    rows = db.execute(
        "SELECT u.id, u.username, u.role, u.is_active, u.failed_logins, u.locked_until, u.created_at,"
        " (SELECT COUNT(*) FROM documents d WHERE d.owner_id = u.id) AS doc_count"
        " FROM users u ORDER BY u.id").fetchall()
    now = time.time()
    summary = {"total": len(rows),
               "active": sum(1 for u in rows if u["is_active"] and u["locked_until"] <= now),
               "locked": sum(1 for u in rows if u["is_active"] and u["locked_until"] > now),
               "disabled": sum(1 for u in rows if not u["is_active"]),
               "admins": sum(1 for u in rows if u["role"] == "admin")}
    return render_template("admin_users.html", users=rows, now=now, summary=summary)


@bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@security.admin_required
def toggle_user(user_id):
    if user_id == g.user["id"]:
        abort(400, description="You cannot disable your own account.")
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if u is None:
        abort(404)
    new_state = 0 if u["is_active"] else 1
    db.execute("UPDATE users SET is_active=?, failed_logins=0, locked_until=0 WHERE id=?",
               (new_state, user_id))
    if not new_state:
        security.destroy_user_sessions(user_id)   # compromised account: kill live sessions now
    audit.log("USER_ENABLE" if new_state else "USER_DISABLE", target=f"user:{user_id}",
              details={"username": u["username"]})
    flash(f"{u['username']} {'enabled' if new_state else 'disabled'}.", "ok")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@security.admin_required
def audit_view():
    db = get_db()
    where, params = [], []
    for field in ("action", "outcome", "actor_name"):
        val = request.args.get(field, "").strip()
        if val:
            where.append(f"{field} = ?")
            params.append(val)
    sql = "SELECT * FROM audit_log"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY seq DESC LIMIT 300"
    entries = db.execute(sql, params).fetchall()

    # Indicators of suspicious activity in the last 24 hours.
    since = time.time() - 86400
    suspicious = db.execute(
        "SELECT actor_name, COUNT(*) AS n,"
        " SUM(action='ACCESS_DENIED') AS access_denied,"
        " SUM(action='PRIVILEGE_DENIED') AS priv_denied,"
        " SUM(action='LOGIN' AND outcome!='success') AS failed_logins,"
        " SUM(action='INTEGRITY_FAILURE') AS integrity"
        " FROM audit_log WHERE ts > ? AND outcome IN ('denied','failure')"
        " AND action IN ('ACCESS_DENIED','PRIVILEGE_DENIED','LOGIN','INTEGRITY_FAILURE')"
        " GROUP BY actor_name ORDER BY n DESC", (since,)).fetchall()
    actions = [r[0] for r in db.execute("SELECT DISTINCT action FROM audit_log ORDER BY action")]
    audit.log("AUDIT_VIEW", details={k: v for k, v in request.args.items() if v} or None)
    return render_template("admin_audit.html", entries=entries, suspicious=suspicious,
                           actions=actions, args=request.args)


@bp.route("/audit/verify")
@security.admin_required
def audit_verify():
    ok, problems, count = audit.verify_chain()
    audit.log("AUDIT_VERIFY", "success" if ok else "failure",
              details=None if ok else {"problems": len(problems)})
    return render_template("admin_audit_verify.html", ok=ok, problems=problems, count=count)


@bp.route("/integrity")
@security.admin_required
def integrity_scan():
    db = get_db()
    results = []
    for doc in db.execute("SELECT d.*, u.username AS owner_name FROM documents d"
                          " JOIN users u ON u.id = d.owner_id ORDER BY d.created_at").fetchall():
        ok, checks, _ = check_integrity(doc)   # no DEK: hash + signature only
        results.append({"doc": doc, "ok": ok, "checks": checks})
    bad = [r["doc"]["id"] for r in results if not r["ok"]]
    audit.log("INTEGRITY_SCAN", "success" if not bad else "failure",
              details={"documents": len(results), "failed": bad} if bad else
              {"documents": len(results)})
    return render_template("admin_integrity.html", results=results)
