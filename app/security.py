"""Sessions, CSRF protection, login/role decorators and security headers.

Session design: the browser cookie (signed by Flask, HttpOnly, SameSite=Strict)
only carries a random session id. The user's unlocked RSA private key is held
in server memory keyed by that id, never sent to the browser and never written
to disk. Logout, idle timeout, account disable or a server restart destroys it."""
import secrets
import threading
import time
from functools import wraps

from flask import abort, current_app, flash, g, redirect, request, session, url_for

from .db import get_db

_sessions = {}          # sid -> {"user_id", "private_key", "created", "last_seen"}
_sessions_lock = threading.Lock()


def create_session(user_id, private_key):
    sid = secrets.token_urlsafe(32)
    now = time.time()
    with _sessions_lock:
        _sessions[sid] = {"user_id": user_id, "private_key": private_key,
                          "created": now, "last_seen": now}
    session.clear()
    session["sid"] = sid
    session["csrf"] = secrets.token_urlsafe(32)
    return sid


def destroy_session():
    sid = session.get("sid")
    if sid:
        with _sessions_lock:
            _sessions.pop(sid, None)
    session.clear()


def destroy_user_sessions(user_id):
    with _sessions_lock:
        for sid in [s for s, v in _sessions.items() if v["user_id"] == user_id]:
            del _sessions[sid]


def current_private_key():
    return _sessions[session["sid"]]["private_key"]


def load_user():
    """Runs before every request. Identity and role are re-read from the DB on
    every request rather than trusted from the cookie."""
    g.user = None
    sid = session.get("sid")
    if not sid:
        return
    with _sessions_lock:
        s = _sessions.get(sid)
    now = time.time()
    if (s is None
            or now - s["last_seen"] > current_app.config["SESSION_IDLE_SECONDS"]
            or now - s["created"] > current_app.config["SESSION_ABSOLUTE_SECONDS"]):
        destroy_session()
        return
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (s["user_id"],)).fetchone()
    if user is None or not user["is_active"]:
        destroy_session()
        return
    s["last_seen"] = now
    g.user = user


def csrf_token():
    # Anonymous visitors (login / register forms) get a token too.
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, description="Missing or invalid CSRF token")


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            flash("Please log in.", "error")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if g.user["role"] != "admin":
            from . import audit
            audit.log("PRIVILEGE_DENIED", "denied", target=request.path,
                      details={"reason": "admin role required"})
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def set_security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    return resp
