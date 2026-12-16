import os
import secrets
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Base configuration for SecureVault."""

    APP_NAME = "SecureVault"
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    # Session & Cookie Security
    SESSION_COOKIE_NAME = "securevault_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)

    # CSRF Protection (Flask-WTF)
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # SQLite keeps local development self-contained; set DB_ENGINE=mysql to use MySQL.
    DB_ENGINE = os.environ.get("DB_ENGINE", "sqlite").strip().lower()
    MYSQL_HOST = os.environ.get("MYSQL_HOST", "127.0.0.1")
    MYSQL_PORT = int(os.environ.get("MYSQL_PORT", "3306"))
    MYSQL_USER = os.environ.get("MYSQL_USER", "root")
    MYSQL_PASSWORD = os.environ.get("MYSQL_PASSWORD", "")
    MYSQL_DB = os.environ.get("MYSQL_DB", "securevault_db")
    SQLITE_PATH = os.environ.get(
        "SQLITE_PATH", os.path.join(BASE_DIR, "instance", "securevault_dev.db")
    )

    # Argon2id KDF defaults (OWASP-aligned balanced parameters)
    KDF_TIME_COST = int(os.environ.get("KDF_TIME_COST", "3"))
    KDF_MEMORY_COST = int(os.environ.get("KDF_MEMORY_COST", "65536"))  # 64 MiB
    KDF_PARALLELISM = int(os.environ.get("KDF_PARALLELISM", "4"))

    # Authentication rate limiting
    AUTH_RATE_LIMIT_MAX_ATTEMPTS = int(
        os.environ.get("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "5")
    )
    AUTH_RATE_LIMIT_WINDOW_SECONDS = int(
        os.environ.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", "300")
    )

    TESTING = False


class DevelopmentConfig(Config):
    """Development configuration."""

    DEBUG = True


class ProductionConfig(Config):
    """Production configuration for cloud deployment (Render/Railway/Gunicorn)."""

    DEBUG = False
    DB_ENGINE = os.environ.get("DB_ENGINE", "mysql").strip().lower()
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", True)


class TestingConfig(Config):
    """Testing configuration using isolated SQLite test database."""

    TESTING = True
    WTF_CSRF_ENABLED = True
    DB_ENGINE = "sqlite"
    SQLITE_PATH = ":memory:"
    KDF_TIME_COST = 1
    KDF_MEMORY_COST = 8192
    KDF_PARALLELISM = 1


config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
    "default": DevelopmentConfig,
}
