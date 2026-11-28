"""Registration, login (Argon2id + lockout), logout, password change."""
import re
import time

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for

from . import audit, crypto, security
from .db import get_db

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def validate_password(pw):
    if len(pw) < current_app.config["MIN_PASSWORD_LENGTH"]:
        return f"Password must be at least {current_app.config['MIN_PASSWORD_LENGTH']} characters."
    if pw.lower() == pw or pw.upper() == pw or not re.search(r"\d", pw):
        return "Password must contain upper-case, lower-case letters and a digit."
    return None


def create_user(username, password, role="user"):
    """Shared by the registration form and the CLI/seed script."""
    public_pem, enc_priv, salt, nonce = crypto.generate_user_keypair(password)
    db = get_db()
    cur = db.execute(
        "INSERT INTO users (username, password_hash, role, public_key_pem, enc_private_key,"
        " kek_salt, pk_nonce, created_at) VALUES (?,?,?,?,?,?,?,?)",
        (username, crypto.hash_password(password), role, public_pem, enc_priv, salt, nonce,
         time.time()))
    return cur.lastrowid


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("docs.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        error = None
        if not USERNAME_RE.match(username):
            error = "Username must be 3-32 characters: letters, digits, _ . -"
        elif password != confirm:
            error = "Passwords do not match."
        else:
            error = validate_password(password)
        if not error and get_db().execute("SELECT 1 FROM users WHERE username = ?",
                                          (username,)).fetchone():
            error = "That username is taken."
        if error:
            flash(error, "error")
        else:
            uid = create_user(username, password)   # every self-registered account is 'user'
            audit.log("REGISTER", target=f"user:{uid}", actor={"id": uid, "username": username})
            flash("Account created. Please log in.", "ok")
            return redirect(url_for("auth.login"))
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("docs.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        generic = "Invalid username or password."
        now = time.time()

        if user is None:
            crypto.dummy_verify()
            audit.log("LOGIN", "failure", details={"username": username[:64], "reason": "unknown user"})
            flash(generic, "error")
            return render_template("login.html"), 401

        actor = {"id": user["id"], "username": user["username"]}
        if user["locked_until"] > now:
            audit.log("LOGIN", "denied", actor=actor, details={"reason": "account locked"})
            flash("Account temporarily locked after repeated failures. Try again later.", "error")
            return render_template("login.html"), 429
        if not user["is_active"]:
            crypto.dummy_verify()
            audit.log("LOGIN", "denied", actor=actor, details={"reason": "account disabled"})
            flash(generic, "error")
            return render_template("login.html"), 401
        if not crypto.verify_password(user["password_hash"], password):
            fails = user["failed_logins"] + 1
            locked = now + current_app.config["LOCKOUT_SECONDS"] \
                if fails >= current_app.config["MAX_FAILED_LOGINS"] else 0
            db.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                       (0 if locked else fails, locked, user["id"]))
            audit.log("LOGIN", "failure", actor=actor,
                      details={"reason": "bad password", "attempt": fails,
                               "locked": bool(locked)})
            flash(generic, "error")
            return render_template("login.html"), 401

        # Success: unlock the private key with the password-derived KEK.
        priv = crypto.decrypt_private_key(user["enc_private_key"], user["kek_salt"],
                                          user["pk_nonce"], password)
        db.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
        security.create_session(user["id"], priv)
        g.user = user
        audit.log("LOGIN", "success")
        return redirect(url_for("admin.users" if user["role"] == "admin" else "docs.dashboard"))
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    if g.user:
        audit.log("LOGOUT")
    security.destroy_session()
    flash("Logged out.", "ok")
    return redirect(url_for("auth.login"))


@bp.route("/account/password", methods=["GET", "POST"])
@security.login_required
def change_password():
    if request.method == "POST":
        current = request.form.get("current", "")
        new = request.form.get("new", "")
        if not crypto.verify_password(g.user["password_hash"], current):
            audit.log("PASSWORD_CHANGE", "failure", details={"reason": "wrong current password"})
            flash("Current password is incorrect.", "error")
        elif new != request.form.get("confirm", ""):
            flash("New passwords do not match.", "error")
        elif (err := validate_password(new)):
            flash(err, "error")
        else:
            # Re-encrypt the SAME private key under a KEK from the new password,
            # so access to existing documents is preserved.
            priv = security.current_private_key()
            enc, salt, nonce = crypto.encrypt_private_key(priv, new)
            get_db().execute(
                "UPDATE users SET password_hash=?, enc_private_key=?, kek_salt=?, pk_nonce=? WHERE id=?",
                (crypto.hash_password(new), enc, salt, nonce, g.user["id"]))
            security.destroy_user_sessions(g.user["id"])   # kill all other sessions too
            audit.log("PASSWORD_CHANGE")
            security.destroy_session()
            flash("Password changed. Please log in again.", "ok")
            return redirect(url_for("auth.login"))
    return render_template("change_password.html")
