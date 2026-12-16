"""Database connection management and parameterized query helpers.

Primary production engine: MySQL via PyMySQL (DictCursor, parameterized %s queries).
Test/fallback engine: SQLite3 when DB_ENGINE=sqlite (used by automated test suite).
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from typing import Any, Iterator

import pymysql
from flask import current_app

SQLITE_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NULL,
    password_hash TEXT NOT NULL,
    kdf_salt TEXT NOT NULL,
    kdf_version TEXT NOT NULL DEFAULT 'argon2id-v1',
    kdf_time_cost INTEGER NOT NULL DEFAULT 3,
    kdf_memory_cost INTEGER NOT NULL DEFAULT 65536,
    kdf_parallelism INTEGER NOT NULL DEFAULT 4,
    kdf_check_ciphertext TEXT NOT NULL,
    kdf_check_nonce TEXT NOT NULL,
    recovery_code_hash TEXT NULL,
    quiz_best_score INTEGER NOT NULL DEFAULT 0,
    last_login_at TEXT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS vault_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Other',
    website_url TEXT NULL,
    encrypted_username TEXT NOT NULL,
    username_nonce TEXT NOT NULL,
    encrypted_password TEXT NOT NULL,
    password_nonce TEXT NOT NULL,
    encrypted_notes TEXT NULL,
    notes_nonce TEXT NULL,
    encryption_version TEXT NOT NULL DEFAULT 'aes-256-gcm-v1',
    is_favorite INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO',
    description TEXT NOT NULL,
    ip_address TEXT NULL,
    user_agent TEXT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_settings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE,
    auto_lock_minutes INTEGER NOT NULL DEFAULT 15,
    clipboard_clear_seconds INTEGER NOT NULL DEFAULT 20,
    default_password_length INTEGER NOT NULL DEFAULT 16,
    default_include_symbols INTEGER NOT NULL DEFAULT 1,
    show_strength_warnings INTEGER NOT NULL DEFAULT 1,
    security_alerts_enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
"""


def _dict_row_factory(cursor: sqlite3.Cursor, row: tuple[Any, ...]) -> dict[str, Any]:
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}


def _get_sqlite_conn() -> sqlite3.Connection:
    sqlite_path = current_app.config["SQLITE_PATH"]
    if sqlite_path == ":memory:":
        conn = current_app.extensions.get("sqlite_mem_conn")
        if conn is None:
            conn = sqlite3.connect(":memory:", check_same_thread=False)
            conn.row_factory = _dict_row_factory
            conn.executescript(SQLITE_SCHEMA_SQL)
            current_app.extensions["sqlite_mem_conn"] = conn
        return conn

    os.makedirs(os.path.dirname(os.path.abspath(sqlite_path)), exist_ok=True)
    need_init = not os.path.exists(sqlite_path)
    conn = sqlite3.connect(sqlite_path, check_same_thread=False)
    conn.row_factory = _dict_row_factory
    conn.execute("PRAGMA foreign_keys = ON;")
    if need_init:
        conn.executescript(SQLITE_SCHEMA_SQL)
        conn.commit()
    return conn


@contextmanager
def get_db_connection() -> Iterator[Any]:
    """Yield a database connection and close it cleanly if not shared memory."""
    engine = current_app.config.get("DB_ENGINE", "mysql")
    if engine == "sqlite":
        conn = _get_sqlite_conn()
        is_mem = current_app.config["SQLITE_PATH"] == ":memory:"
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            if not is_mem:
                conn.close()
        return

    conn = pymysql.connect(
        host=current_app.config["MYSQL_HOST"],
        port=int(current_app.config["MYSQL_PORT"]),
        user=current_app.config["MYSQL_USER"],
        password=current_app.config["MYSQL_PASSWORD"],
        database=current_app.config["MYSQL_DB"],
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False,
    )
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _adapt_sql(sql: str, engine: str) -> str:
    if engine == "sqlite":
        # Convert MySQL %s placeholders and NOW() to SQLite equivalents
        adapted = sql.replace("NOW()", "CURRENT_TIMESTAMP")
        return adapted.replace("%s", "?")
    return sql


def query_one(sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
    """Execute a parameterized SELECT returning a single row dict or None."""
    engine = current_app.config.get("DB_ENGINE", "mysql")
    adapted_sql = _adapt_sql(sql, engine)
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute(adapted_sql, params)
        row = cur.fetchone()
        cur.close()
        return row


def query_all(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    """Execute a parameterized SELECT returning a list of row dicts."""
    engine = current_app.config.get("DB_ENGINE", "mysql")
    adapted_sql = _adapt_sql(sql, engine)
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute(adapted_sql, params)
        rows = cur.fetchall()
        cur.close()
        return list(rows)


def execute_write(sql: str, params: tuple[Any, ...] = ()) -> int:
    """Execute a parameterized INSERT/UPDATE/DELETE and return lastrowid or rowcount."""
    engine = current_app.config.get("DB_ENGINE", "mysql")
    adapted_sql = _adapt_sql(sql, engine)
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute(adapted_sql, params)
        last_id = getattr(cur, "lastrowid", 0) or 0
        rowcount = cur.rowcount
        cur.close()
        return last_id if adapted_sql.lstrip().upper().startswith("INSERT") else rowcount
