"""Document upload / list / download / update / share / revoke / delete / verify.

Envelope encryption:
    plaintext --AES-256-GCM(DEK, aad=doc|version)--> blob on disk (storage dir)
    DEK --RSA-OAEP(user public key)--> document_keys row, one per authorised user
The server can only unwrap a DEK while the user is logged in (their private
key is unlocked in memory for that session)."""
import io
import os
import re
import secrets
import time
import uuid

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template, request,
                   send_file, url_for)

from . import audit, crypto
from .access import POLICY, authorize
from .db import get_db
from .security import current_private_key, login_required

bp = Blueprint("docs", __name__)


# ------------------------------------------------------------------ helpers
def _blob_path(storage_name):
    return current_app.config["STORAGE_DIR"] / f"{storage_name}.bin"


def _write_blob(blob):
    name = secrets.token_hex(16)
    path = _blob_path(name)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(blob)
    os.replace(tmp, path)
    return name


def _remove_blob(storage_name):
    try:
        _blob_path(storage_name).unlink()
    except FileNotFoundError:
        pass


def _clean_filename(name):
    name = os.path.basename(name.replace("\\", "/"))
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return name[:200] or "unnamed"


def _my_dek(doc_id):
    row = get_db().execute("SELECT wrapped_dek FROM document_keys WHERE doc_id=? AND user_id=?",
                           (doc_id, g.user["id"])).fetchone()
    if row is None:
        abort(404)
    return crypto.unwrap_dek(current_private_key(), row["wrapped_dek"])


def _decrypt_name(doc, dek):
    return crypto.decrypt_blob(dek, doc["name_nonce"] + doc["enc_name"],
                               crypto.name_aad(doc["id"])).decode()


def _encrypt_name(dek, doc_id, name):
    blob = crypto.encrypt_blob(dek, name.encode(), crypto.name_aad(doc_id))
    return blob[crypto.NONCE_LEN:], blob[:crypto.NONCE_LEN]


def _public_key(user_id):
    row = get_db().execute("SELECT public_key_pem FROM users WHERE id=?", (user_id,)).fetchone()
    return crypto.load_public_key(row["public_key_pem"])


def check_integrity(doc, dek=None):
    """Integrity checks that need NO decryption key (so an admin can run them):
    blob present, SHA-512 matches DB, RSA-PSS signature valid. If a DEK is
    supplied, the AES-GCM tag is checked as well. Returns (ok, checks, plaintext)."""
    checks = []
    path = _blob_path(doc["storage_name"])
    if not path.exists():
        return False, [("Encrypted blob present in storage", False)], None
    blob = path.read_bytes()
    checks.append(("Encrypted blob present in storage", True))
    actual = crypto.sha512_hex(blob)
    hash_ok = crypto.constant_time_eq(actual, doc["blob_sha512"])
    checks.append(("SHA-512 of stored blob matches recorded hash", hash_ok))
    sig_ok = crypto.verify_document_signature(_public_key(doc["signed_by"]), doc["signature"],
                                              doc["id"], doc["version"], doc["blob_sha512"])
    checks.append(("RSA-PSS signature of last writer is valid", sig_ok))
    plaintext = None
    if dek is not None:
        try:
            plaintext = crypto.decrypt_blob(dek, blob, crypto.doc_aad(doc["id"], doc["version"]))
            checks.append(("AES-256-GCM authentication tag verifies", True))
        except crypto.IntegrityError:
            checks.append(("AES-256-GCM authentication tag verifies", False))
    ok = all(passed for _, passed in checks)
    return ok, checks, plaintext


def _store_version(doc_id, dek, plaintext, version, signer_priv):
    blob = crypto.encrypt_blob(dek, plaintext, crypto.doc_aad(doc_id, version))
    digest = crypto.sha512_hex(blob)
    signature = crypto.sign_document(signer_priv, doc_id, version, digest)
    return _write_blob(blob), digest, signature


# ------------------------------------------------------------------- routes
@bp.route("/")
@login_required
def dashboard():
    db = get_db()
    rows = db.execute(
        "SELECT d.*, p.role AS my_role, p.expires_at, u.username AS owner_name "
        "FROM permissions p JOIN documents d ON d.id = p.doc_id JOIN users u ON u.id = d.owner_id "
        "WHERE p.user_id = ? AND (p.expires_at IS NULL OR p.expires_at > ?) "
        "ORDER BY d.updated_at DESC", (g.user["id"], time.time())).fetchall()
    # How many other people hold a (non-expired) grant on each document I own.
    share_counts = {r["doc_id"]: r["n"] for r in db.execute(
        "SELECT p.doc_id, COUNT(*) AS n FROM permissions p JOIN documents d ON d.id = p.doc_id "
        "WHERE d.owner_id = ? AND p.role != 'owner' AND (p.expires_at IS NULL OR p.expires_at > ?) "
        "GROUP BY p.doc_id", (g.user["id"], time.time()))}
    owned, shared = [], []
    for d in rows:
        try:
            name = _decrypt_name(d, _my_dek(d["id"]))
        except crypto.IntegrityError:
            name = "⚠ (filename failed integrity check)"
        item = dict(d, name=name, share_count=share_counts.get(d["id"], 0))
        (owned if d["my_role"] == "owner" else shared).append(item)
    people = db.execute(
        "SELECT COUNT(DISTINCT p.user_id) FROM permissions p JOIN documents d ON d.id = p.doc_id "
        "WHERE d.owner_id = ? AND p.role != 'owner' AND (p.expires_at IS NULL OR p.expires_at > ?)",
        (g.user["id"], time.time())).fetchone()[0]
    stats = {"owned": len(owned), "shared": len(shared), "people": people,
             "storage": sum(d["size"] for d in owned)}
    return render_template("dashboard.html", owned=owned, shared=shared, stats=stats,
                           max_upload=current_app.config["MAX_CONTENT_LENGTH"])


@bp.route("/documents/upload", methods=["POST"])
@login_required
def upload():
    f = request.files.get("file")
    if f is None or f.filename == "":
        flash("Choose a file to upload.", "error")
        return redirect(url_for("docs.dashboard"))
    plaintext = f.read()
    name = _clean_filename(f.filename)
    doc_id = str(uuid.uuid4())
    dek = crypto.new_dek()
    priv = current_private_key()
    storage_name, digest, signature = _store_version(doc_id, dek, plaintext, 1, priv)
    enc_name, name_nonce = _encrypt_name(dek, doc_id, name)
    now = time.time()
    db = get_db()
    db.execute("BEGIN")
    db.execute("INSERT INTO documents (id, owner_id, enc_name, name_nonce, size, storage_name,"
               " version, blob_sha512, signature, signed_by, created_at, updated_at)"
               " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
               (doc_id, g.user["id"], enc_name, name_nonce, len(plaintext), storage_name, 1,
                digest, signature, g.user["id"], now, now))
    db.execute("INSERT INTO permissions (doc_id, user_id, role, granted_by, granted_at)"
               " VALUES (?,?,?,?,?)", (doc_id, g.user["id"], "owner", g.user["id"], now))
    db.execute("INSERT INTO document_keys (doc_id, user_id, wrapped_dek) VALUES (?,?,?)",
               (doc_id, g.user["id"], crypto.wrap_dek(_public_key(g.user["id"]), dek)))
    db.execute("COMMIT")
    audit.log("UPLOAD", target=f"doc:{doc_id}", details={"size": len(plaintext)})
    flash(f"Uploaded and encrypted “{name}”.", "ok")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>")
@login_required
def detail(doc_id):
    doc, perm = authorize(doc_id, "view")
    dek = _my_dek(doc_id)
    name = _decrypt_name(doc, dek)
    db = get_db()
    grants = []
    if perm["role"] == "owner":
        grants = db.execute(
            "SELECT p.*, u.username FROM permissions p JOIN users u ON u.id = p.user_id "
            "WHERE p.doc_id = ? ORDER BY p.role = 'owner' DESC, u.username", (doc_id,)).fetchall()
    people = db.execute("SELECT id, username FROM users WHERE id IN (?, ?)",
                        (doc["owner_id"], doc["signed_by"])).fetchall()
    names = {r["id"]: r["username"] for r in people}
    key_holders = db.execute("SELECT COUNT(*) FROM document_keys WHERE doc_id = ?",
                             (doc_id,)).fetchone()[0]
    granted_by = None
    if perm["role"] != "owner":
        row = db.execute("SELECT username FROM users WHERE id = ?", (perm["granted_by"],)).fetchone()
        granted_by = row["username"] if row else None
    audit.log("VIEW_METADATA", target=f"doc:{doc_id}")
    return render_template("document.html", doc=doc, name=name, perm=perm, grants=grants,
                           owner_name=names.get(doc["owner_id"]),
                           signer_name=names.get(doc["signed_by"]),
                           can={a: perm["role"] in roles for a, roles in POLICY.items()},
                           key_holders=key_holders, granted_by=granted_by,
                           max_upload=current_app.config["MAX_CONTENT_LENGTH"],
                           now=time.time())


@bp.route("/documents/<doc_id>/download")
@login_required
def download(doc_id):
    doc, _ = authorize(doc_id, "download")
    dek = _my_dek(doc_id)
    ok, checks, plaintext = check_integrity(doc, dek)
    if not ok:
        audit.log("INTEGRITY_FAILURE", "failure", target=f"doc:{doc_id}",
                  details={"failed": [c for c, passed in checks if not passed]})
        return render_template("integrity.html", doc=doc, name=_safe_name(doc, dek),
                               ok=False, checks=checks), 409
    name = _decrypt_name(doc, dek)
    audit.log("DOWNLOAD", target=f"doc:{doc_id}", details={"version": doc["version"]})
    # Decrypted in memory only -- no plaintext temp file is ever written.
    resp = send_file(io.BytesIO(plaintext), as_attachment=True, download_name=name,
                     mimetype="application/octet-stream")
    return resp


def _safe_name(doc, dek):
    try:
        return _decrypt_name(doc, dek)
    except crypto.IntegrityError:
        return "(filename unreadable)"


@bp.route("/documents/<doc_id>/verify")
@login_required
def verify(doc_id):
    doc, _ = authorize(doc_id, "verify")
    dek = _my_dek(doc_id)
    ok, checks, _ = check_integrity(doc, dek)
    audit.log("VERIFY", "success" if ok else "failure", target=f"doc:{doc_id}",
              details=None if ok else {"failed": [c for c, p in checks if not p]})
    return render_template("integrity.html", doc=doc, name=_safe_name(doc, dek), ok=ok,
                           checks=checks)


@bp.route("/documents/<doc_id>/update", methods=["POST"])
@login_required
def update(doc_id):
    doc, _ = authorize(doc_id, "update")
    f = request.files.get("file")
    if f is None or f.filename == "":
        flash("Choose a file for the new version.", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    dek = _my_dek(doc_id)
    ok, checks, _ = check_integrity(doc, dek)
    if not ok:
        audit.log("INTEGRITY_FAILURE", "failure", target=f"doc:{doc_id}",
                  details={"during": "update"})
        flash("Current version failed its integrity check; update refused.", "error")
        return redirect(url_for("docs.verify", doc_id=doc_id))
    plaintext = f.read()
    version = doc["version"] + 1
    storage_name, digest, signature = _store_version(doc_id, dek, plaintext, version,
                                                     current_private_key())
    get_db().execute("UPDATE documents SET storage_name=?, version=?, blob_sha512=?, signature=?,"
                     " signed_by=?, size=?, updated_at=? WHERE id=?",
                     (storage_name, version, digest, signature, g.user["id"], len(plaintext),
                      time.time(), doc_id))
    _remove_blob(doc["storage_name"])
    audit.log("UPDATE", target=f"doc:{doc_id}", details={"version": version, "size": len(plaintext)})
    flash(f"New version {version} saved and signed by you.", "ok")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/share", methods=["POST"])
@login_required
def share(doc_id):
    authorize(doc_id, "share")
    db = get_db()
    username = request.form.get("username", "").strip()
    role = request.form.get("role", "viewer")
    days = request.form.get("expires_days", "").strip()
    if role not in ("viewer", "editor"):
        abort(400, description="Role must be viewer or editor.")
    target = db.execute("SELECT * FROM users WHERE username = ? AND is_active = 1",
                        (username,)).fetchone()
    if target is None:
        flash("No active user with that username.", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    if target["id"] == g.user["id"]:
        flash("You already own this document.", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    expires_at = None
    if days:
        try:
            expires_at = time.time() + float(days) * 86400
        except ValueError:
            abort(400, description="Expiry must be a number of days.")
    wrapped = crypto.wrap_dek(crypto.load_public_key(target["public_key_pem"]), _my_dek(doc_id))
    db.execute("BEGIN")
    db.execute("INSERT OR REPLACE INTO permissions (doc_id, user_id, role, granted_by, granted_at,"
               " expires_at) VALUES (?,?,?,?,?,?)",
               (doc_id, target["id"], role, g.user["id"], time.time(), expires_at))
    db.execute("INSERT OR REPLACE INTO document_keys (doc_id, user_id, wrapped_dek) VALUES (?,?,?)",
               (doc_id, target["id"], wrapped))
    db.execute("COMMIT")
    audit.log("SHARE", target=f"doc:{doc_id}",
              details={"grantee": target["username"], "role": role, "expires_days": days or None})
    flash(f"Shared with {target['username']} as {role}.", "ok")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/revoke", methods=["POST"])
@login_required
def revoke(doc_id):
    doc, _ = authorize(doc_id, "revoke")
    db = get_db()
    try:
        target_id = int(request.form.get("user_id", ""))
    except ValueError:
        abort(400)
    target = db.execute("SELECT p.role, u.username FROM permissions p JOIN users u ON u.id=p.user_id"
                        " WHERE p.doc_id=? AND p.user_id=?", (doc_id, target_id)).fetchone()
    if target is None or target["role"] == "owner":
        abort(400, description="Nothing to revoke.")

    # 1) Remove the ACL entry and the user's wrapped key.
    # 2) Rotate the DEK: re-encrypt content + filename with a fresh key and
    #    re-wrap it only for the remaining users. Even if the revoked user had
    #    copied their unwrapped DEK, it no longer decrypts the stored document.
    old_dek = _my_dek(doc_id)
    ok, _, plaintext = check_integrity(doc, old_dek)
    if not ok:
        abort(409, description="Document failed integrity check; resolve before revoking.")
    name = _decrypt_name(doc, old_dek)
    new_dek = crypto.new_dek()
    version = doc["version"] + 1
    storage_name, digest, signature = _store_version(doc_id, new_dek, plaintext, version,
                                                     current_private_key())
    enc_name, name_nonce = _encrypt_name(new_dek, doc_id, name)
    db.execute("BEGIN")
    db.execute("DELETE FROM permissions WHERE doc_id=? AND user_id=?", (doc_id, target_id))
    db.execute("DELETE FROM document_keys WHERE doc_id=? AND user_id=?", (doc_id, target_id))
    for row in db.execute("SELECT user_id FROM document_keys WHERE doc_id=?", (doc_id,)).fetchall():
        db.execute("UPDATE document_keys SET wrapped_dek=? WHERE doc_id=? AND user_id=?",
                   (crypto.wrap_dek(_public_key(row["user_id"]), new_dek), doc_id, row["user_id"]))
    db.execute("UPDATE documents SET storage_name=?, version=?, blob_sha512=?, signature=?,"
               " signed_by=?, enc_name=?, name_nonce=?, updated_at=? WHERE id=?",
               (storage_name, version, digest, signature, g.user["id"], enc_name, name_nonce,
                time.time(), doc_id))
    db.execute("COMMIT")
    _remove_blob(doc["storage_name"])
    audit.log("REVOKE", target=f"doc:{doc_id}",
              details={"revoked_user": target["username"], "previous_role": target["role"],
                       "key_rotated": True, "new_version": version})
    flash(f"Access revoked for {target['username']}; document key rotated.", "ok")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/delete", methods=["POST"])
@login_required
def delete(doc_id):
    doc, _ = authorize(doc_id, "delete")
    db = get_db()
    db.execute("BEGIN")
    db.execute("DELETE FROM document_keys WHERE doc_id=?", (doc_id,))   # crypto-shredding
    db.execute("DELETE FROM permissions WHERE doc_id=?", (doc_id,))
    db.execute("DELETE FROM documents WHERE id=?", (doc_id,))
    db.execute("COMMIT")
    _remove_blob(doc["storage_name"])
    audit.log("DELETE", target=f"doc:{doc_id}")
    flash("Document deleted and its keys destroyed.", "ok")
    return redirect(url_for("docs.dashboard"))
