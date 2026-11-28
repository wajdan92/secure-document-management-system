"""SecureDocs - Secure Document Management System."""
import os
import secrets

from flask import Flask, render_template

from . import db as dbmod
from .config import Config


def _load_or_create_key(path, nbytes=32):
    if not path.exists():
        path.write_bytes(secrets.token_bytes(nbytes))
        os.chmod(path, 0o600)
    return path.read_bytes()


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)

    for key in ("DATA_DIR", "STORAGE_DIR", "KEY_DIR"):
        app.config[key].mkdir(parents=True, exist_ok=True)
    os.chmod(app.config["KEY_DIR"], 0o700)

    # Server secrets live in the key directory, never in the DB or source code.
    app.secret_key = _load_or_create_key(app.config["KEY_DIR"] / "flask_secret.key")
    app.config["AUDIT_KEY"] = _load_or_create_key(app.config["KEY_DIR"] / "audit_hmac.key")

    dbmod.init_schema(app.config["DB_PATH"])
    app.teardown_appcontext(dbmod.close_db)

    from . import security
    app.before_request(security.load_user)
    app.before_request(security.check_csrf)
    app.after_request(security.set_security_headers)
    app.jinja_env.globals["csrf_token"] = security.csrf_token

    from .auth import bp as auth_bp
    from .documents import bp as docs_bp
    from .admin import bp as admin_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(docs_bp)
    app.register_blueprint(admin_bp)

    from .cli import register_cli
    register_cli(app)

    @app.template_filter("dt")
    def _fmt_time(ts):
        import datetime
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"

    @app.template_filter("ago")
    def _ago(ts):
        import time as _t
        if not ts:
            return "-"
        s = max(0, int(_t.time() - ts))
        for limit, div, unit in ((60, 1, None), (3600, 60, "minute"), (86400, 3600, "hour"),
                                 (86400 * 30, 86400, "day"), (86400 * 365, 86400 * 30, "month")):
            if s < limit:
                if unit is None:
                    return "just now"
                n = s // div
                return f"{n} {unit}{'s' if n != 1 else ''} ago"
        n = s // (86400 * 365)
        return f"{n} year{'s' if n != 1 else ''} ago"

    @app.template_filter("details")
    def _details(raw):
        """Audit `details` JSON -> list of (key, value) pairs for display."""
        import json as _json
        if not raw:
            return []
        try:
            data = _json.loads(raw)
        except ValueError:
            return [("", raw)]
        out = []
        for k, v in data.items():
            if v is None:
                continue
            if isinstance(v, list):
                v = ", ".join(map(str, v)) or "none"
            elif isinstance(v, bool):
                v = "yes" if v else "no"
            out.append((k.replace("_", " "), str(v)))
        return out

    @app.template_filter("filekind")
    def _filekind(name):
        """(short label, colour class) for the file-type badge."""
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        kinds = {"pdf": "red", "doc": "blue", "docx": "blue", "odt": "blue", "rtf": "blue",
                 "xls": "green", "xlsx": "green", "csv": "green", "ods": "green",
                 "ppt": "orange", "pptx": "orange", "odp": "orange",
                 "png": "purple", "jpg": "purple", "jpeg": "purple", "gif": "purple",
                 "svg": "purple", "webp": "purple", "zip": "yellow", "rar": "yellow",
                 "7z": "yellow", "gz": "yellow", "txt": "gray", "md": "gray", "json": "gray"}
        return (ext[:4].upper() or "FILE"), kinds.get(ext, "gray")

    @app.template_filter("filesize")
    def _fmt_size(n):
        for unit in ("B", "KB", "MB"):
            if n < 1024:
                return f"{n:.0f} {unit}"
            n /= 1024
        return f"{n:.1f} GB"

    for code, title in ((400, "Bad request"), (403, "Forbidden"), (404, "Not found"),
                        (409, "Conflict"), (413, "File too large")):
        def handler(err, code=code, title=title):
            return render_template("error.html", code=code, title=title,
                                   message=getattr(err, "description", "")), code
        app.register_error_handler(code, handler)

    return app
