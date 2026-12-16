"""Shared route helpers: authentication decorators, rate limiting, and vault key access."""

from __future__ import annotations

import re
import threading
import time
from functools import wraps
from typing import Any, Callable
from urllib.parse import urlparse

from flask import current_app, flash, g, jsonify, redirect, request, session, url_for

from models.user import UserModel
from services.encryption import vault_key_store

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthRateLimiter:
    """Thread-safe sliding-window rate limiter for auth and unlock attempts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._attempts: dict[str, list[float]] = {}

    def is_limited(self, key: str, max_attempts: int, window_seconds: int) -> tuple[bool, int]:
        now = time.time()
        with self._lock:
            timestamps = [t for t in self._attempts.get(key, []) if now - t < window_seconds]
            self._attempts[key] = timestamps
            if len(timestamps) >= max_attempts:
                retry_after = int(max(1, window_seconds - (now - timestamps[0])))
                return True, retry_after
            return False, 0

    def record_failure(self, key: str, window_seconds: int) -> None:
        now = time.time()
        with self._lock:
            timestamps = [t for t in self._attempts.get(key, []) if now - t < window_seconds]
            timestamps.append(now)
            self._attempts[key] = timestamps

    def reset(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)


rate_limiter = AuthRateLimiter()


def get_client_ip() -> str:
    """Return client IP safely (first X-Forwarded-For or remote_addr)."""
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or (request.remote_addr or "127.0.0.1")


def get_user_agent() -> str:
    return (request.headers.get("User-Agent") or "")[:255]


def sanitize_url(url: str) -> str:
    """Allow only http/https URLs or blank strings to prevent javascript: XSS links."""
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    if not cleaned.startswith(("http://", "https://")):
        cleaned = "https://" + cleaned
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Website URL must be a valid http:// or https:// address.")
    return cleaned


def load_current_user() -> dict[str, Any] | None:
    """Load current authenticated user and settings into `flask.g`."""
    user_id = session.get("user_id")
    if not user_id:
        g.user = None
        g.user_settings = None
        g.vault_unlocked = False
        return None

    user = UserModel.find_by_id(int(user_id))
    if not user:
        session.clear()
        g.user = None
        g.user_settings = None
        g.vault_unlocked = False
        return None

    settings = UserModel.get_settings(user["id"])
    ttl_seconds = int(settings.get("auto_lock_minutes", 15)) * 60
    vault_token = session.get("vault_token")
    vault_key = vault_key_store.get_key(vault_token, user["id"], ttl_seconds)

    g.user = user
    g.user_settings = settings
    g.vault_unlocked = vault_key is not None
    g.vault_key = vault_key
    return user


def get_active_vault_key() -> bytes | None:
    """Return the active 32-byte derived vault key from ephemeral RAM, or None."""
    if not getattr(g, "user", None):
        return None
    return getattr(g, "vault_key", None)


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated session; return 401 JSON for API endpoints."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if not getattr(g, "user", None):
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Authentication required."}), 401
            flash("Please sign in to access that page.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        return fn(*args, **kwargs)

    return wrapper


def check_rate_limit(scope: str, identifier: str = "") -> tuple[bool, int]:
    max_attempts = int(current_app.config.get("AUTH_RATE_LIMIT_MAX_ATTEMPTS", 5))
    window = int(current_app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 300))
    ip = get_client_ip()
    ip_key = f"{scope}:ip:{ip}"
    limited, wait = rate_limiter.is_limited(ip_key, max_attempts * 5, window)
    if limited:
        return True, wait
    if identifier:
        id_key = f"{scope}:ip:{ip}:id:{identifier.lower()}"
        return rate_limiter.is_limited(id_key, max_attempts, window)
    return False, 0


def record_rate_limit_failure(scope: str, identifier: str = "") -> None:
    window = int(current_app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 300))
    ip = get_client_ip()
    rate_limiter.record_failure(f"{scope}:ip:{ip}", window)
    if identifier:
        rate_limiter.record_failure(f"{scope}:ip:{ip}:id:{identifier.lower()}", window)


def reset_rate_limit(scope: str, identifier: str = "") -> None:
    ip = get_client_ip()
    if identifier:
        rate_limiter.reset(f"{scope}:ip:{ip}:id:{identifier.lower()}")
    else:
        rate_limiter.reset(f"{scope}:ip:{ip}")
