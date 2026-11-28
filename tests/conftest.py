import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app  # noqa: E402
from app.auth import create_user  # noqa: E402

PASSWORDS = {"admin": "AdminPass123", "alice": "AlicePass123", "bob": "BobPass12345",
             "charlie": "CharliePass1"}


@pytest.fixture
def app(tmp_path):
    app = create_app({"DATA_DIR": tmp_path, "DB_PATH": tmp_path / "test.db",
                      "STORAGE_DIR": tmp_path / "storage", "KEY_DIR": tmp_path / "keys",
                      "TESTING": True})
    with app.app_context():
        for name, pw in PASSWORDS.items():
            create_user(name, pw, "admin" if name == "admin" else "user")
    return app


class Client:
    """Wraps the Flask test client and handles CSRF tokens like a browser."""

    def __init__(self, app):
        self.app = app
        self.c = app.test_client()

    def token(self):
        with self.c.session_transaction() as s:
            if "csrf" not in s:
                s["csrf"] = "test-csrf-token"
            return s["csrf"]

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, data=None, **kw):
        data = dict(data or {})
        data.setdefault("csrf_token", self.token())
        return self.c.post(url, data=data, **kw)

    def login(self, name):
        r = self.post("/login", {"username": name, "password": PASSWORDS[name]})
        assert r.status_code == 302, f"login failed for {name}"
        return self

    def upload(self, filename, content):
        import io
        r = self.post("/documents/upload", {"file": (io.BytesIO(content), filename)},
                      content_type="multipart/form-data")
        assert r.status_code == 302
        return re.search(r"/documents/([0-9a-f-]{36})", r.headers["Location"]).group(1)


@pytest.fixture
def login(app):
    def _login(name):
        return Client(app).login(name)
    return _login
