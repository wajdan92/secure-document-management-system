"""Configuration. Paths can be overridden with environment variables so that the
key directory can live on a different volume from the database and blob storage
(storage separation: stealing one location is not enough)."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    DATA_DIR = Path(os.environ.get("SECUREDOCS_DATA_DIR", BASE_DIR / "instance"))
    DB_PATH = Path(os.environ.get("SECUREDOCS_DB", DATA_DIR / "securedocs.db"))
    STORAGE_DIR = Path(os.environ.get("SECUREDOCS_STORAGE", DATA_DIR / "storage"))
    KEY_DIR = Path(os.environ.get("SECUREDOCS_KEY_DIR", DATA_DIR / "keys"))

    MAX_CONTENT_LENGTH = 20 * 1024 * 1024          # 20 MB upload limit
    SESSION_IDLE_SECONDS = 30 * 60                 # 30 min idle timeout
    SESSION_ABSOLUTE_SECONDS = 8 * 60 * 60         # 8 h absolute lifetime
    MAX_FAILED_LOGINS = 5
    LOCKOUT_SECONDS = 15 * 60
    MIN_PASSWORD_LENGTH = 10

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    # Set SECUREDOCS_SECURE_COOKIES=1 when served over HTTPS (production).
    SESSION_COOKIE_SECURE = os.environ.get("SECUREDOCS_SECURE_COOKIES", "0") == "1"
    SESSION_COOKIE_NAME = "sd_session"
