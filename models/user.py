"""User, UserSettings, and SecurityLog database models."""

from __future__ import annotations

from typing import Any

from models.db import execute_write, get_db_connection, query_all, query_one, _adapt_sql
from flask import current_app


class UserModel:
    """Data access layer for `users`, `user_settings`, and `security_logs`."""

    @staticmethod
    def find_by_id(user_id: int) -> dict[str, Any] | None:
        return query_one("SELECT * FROM users WHERE id = %s", (user_id,))

    @staticmethod
    def find_by_email(email: str) -> dict[str, Any] | None:
        return query_one(
            "SELECT * FROM users WHERE LOWER(email) = LOWER(%s)",
            (email.strip(),),
        )

    @staticmethod
    def find_by_username(username: str) -> dict[str, Any] | None:
        return query_one(
            "SELECT * FROM users WHERE LOWER(username) = LOWER(%s)",
            (username.strip(),),
        )

    @staticmethod
    def find_by_identifier(identifier: str) -> dict[str, Any] | None:
        cleaned = identifier.strip()
        return query_one(
            "SELECT * FROM users WHERE LOWER(email) = LOWER(%s) OR LOWER(username) = LOWER(%s)",
            (cleaned, cleaned),
        )

    @staticmethod
    def create_user(
        username: str,
        email: str,
        full_name: str,
        password_hash: str,
        kdf_salt: str,
        kdf_time_cost: int,
        kdf_memory_cost: int,
        kdf_parallelism: int,
        recovery_code_hash: str,
        canary_fn: Any,
    ) -> int:
        """Create user + default settings atomically, returning new user_id."""
        engine = current_app.config.get("DB_ENGINE", "mysql")
        with get_db_connection() as conn:
            cur = conn.cursor()
            insert_sql = _adapt_sql(
                """
                INSERT INTO users (
                    username, email, full_name, password_hash,
                    kdf_salt, kdf_version, kdf_time_cost, kdf_memory_cost, kdf_parallelism,
                    kdf_check_ciphertext, kdf_check_nonce, recovery_code_hash
                )
                VALUES (%s, %s, %s, %s, %s, 'argon2id-v1', %s, %s, %s, '', '', %s)
                """,
                engine,
            )
            cur.execute(
                insert_sql,
                (
                    username.strip(),
                    email.strip().lower(),
                    full_name.strip() or None,
                    password_hash,
                    kdf_salt,
                    kdf_time_cost,
                    kdf_memory_cost,
                    kdf_parallelism,
                    recovery_code_hash,
                ),
            )
            user_id = cur.lastrowid

            # Generate user_id-bound canary ciphertext
            canary_ct, canary_nonce = canary_fn(user_id)
            update_canary_sql = _adapt_sql(
                "UPDATE users SET kdf_check_ciphertext = %s, kdf_check_nonce = %s WHERE id = %s",
                engine,
            )
            cur.execute(update_canary_sql, (canary_ct, canary_nonce, user_id))

            settings_sql = _adapt_sql(
                "INSERT INTO user_settings (user_id) VALUES (%s)",
                engine,
            )
            cur.execute(settings_sql, (user_id,))
            cur.close()
            return int(user_id)

    @staticmethod
    def update_last_login(user_id: int) -> None:
        execute_write("UPDATE users SET last_login_at = NOW() WHERE id = %s", (user_id,))

    @staticmethod
    def update_profile(user_id: int, username: str, email: str, full_name: str) -> None:
        execute_write(
            """
            UPDATE users
            SET username = %s, email = %s, full_name = %s, updated_at = NOW()
            WHERE id = %s
            """,
            (username.strip(), email.strip().lower(), full_name.strip() or None, user_id),
        )

    @staticmethod
    def update_login_password(user_id: int, new_password_hash: str) -> None:
        execute_write(
            "UPDATE users SET password_hash = %s, updated_at = NOW() WHERE id = %s",
            (new_password_hash, user_id),
        )

    @staticmethod
    def update_recovery_code(user_id: int, new_recovery_hash: str) -> None:
        execute_write(
            "UPDATE users SET recovery_code_hash = %s, updated_at = NOW() WHERE id = %s",
            (new_recovery_hash, user_id),
        )

    @staticmethod
    def reset_vault_kdf(
        user_id: int,
        kdf_salt: str,
        kdf_time_cost: int,
        kdf_memory_cost: int,
        kdf_parallelism: int,
        canary_ct: str,
        canary_nonce: str,
    ) -> None:
        """Wipe old vault entries and re-initialize master KDF metadata (used only on explicit vault reset)."""
        engine = current_app.config.get("DB_ENGINE", "mysql")
        with get_db_connection() as conn:
            cur = conn.cursor()
            cur.execute(
                _adapt_sql("DELETE FROM vault_entries WHERE user_id = %s", engine),
                (user_id,),
            )
            cur.execute(
                _adapt_sql(
                    """
                    UPDATE users
                    SET kdf_salt = %s, kdf_time_cost = %s, kdf_memory_cost = %s,
                        kdf_parallelism = %s, kdf_check_ciphertext = %s,
                        kdf_check_nonce = %s, updated_at = NOW()
                    WHERE id = %s
                    """,
                    engine,
                ),
                (
                    kdf_salt,
                    kdf_time_cost,
                    kdf_memory_cost,
                    kdf_parallelism,
                    canary_ct,
                    canary_nonce,
                    user_id,
                ),
            )
            cur.close()

    @staticmethod
    def update_quiz_best_score(user_id: int, score: int) -> None:
        execute_write(
            """
            UPDATE users
            SET quiz_best_score = CASE WHEN quiz_best_score < %s THEN %s ELSE quiz_best_score END
            WHERE id = %s
            """,
            (score, score, user_id),
        )

    # ------------------------------------------------------------------
    # User Settings
    # ------------------------------------------------------------------

    @staticmethod
    def get_settings(user_id: int) -> dict[str, Any]:
        row = query_one("SELECT * FROM user_settings WHERE user_id = %s", (user_id,))
        if row is None:
            execute_write("INSERT INTO user_settings (user_id) VALUES (%s)", (user_id,))
            row = query_one("SELECT * FROM user_settings WHERE user_id = %s", (user_id,))
        return row or {
            "user_id": user_id,
            "auto_lock_minutes": 15,
            "clipboard_clear_seconds": 20,
            "default_password_length": 16,
            "default_include_symbols": 1,
            "show_strength_warnings": 1,
            "security_alerts_enabled": 1,
        }

    @staticmethod
    def update_settings(
        user_id: int,
        auto_lock_minutes: int,
        clipboard_clear_seconds: int,
        default_password_length: int,
        default_include_symbols: bool,
        show_strength_warnings: bool,
        security_alerts_enabled: bool,
    ) -> None:
        execute_write(
            """
            UPDATE user_settings
            SET auto_lock_minutes = %s,
                clipboard_clear_seconds = %s,
                default_password_length = %s,
                default_include_symbols = %s,
                show_strength_warnings = %s,
                security_alerts_enabled = %s,
                updated_at = NOW()
            WHERE user_id = %s
            """,
            (
                int(auto_lock_minutes),
                int(clipboard_clear_seconds),
                int(default_password_length),
                1 if default_include_symbols else 0,
                1 if show_strength_warnings else 0,
                1 if security_alerts_enabled else 0,
                user_id,
            ),
        )

    # ------------------------------------------------------------------
    # Security Logs
    # ------------------------------------------------------------------

    @staticmethod
    def log_event(
        user_id: int | None,
        event_type: str,
        description: str,
        severity: str = "INFO",
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        execute_write(
            """
            INSERT INTO security_logs (user_id, event_type, severity, description, ip_address, user_agent)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                user_id,
                event_type[:64],
                severity[:16],
                description[:255],
                (ip_address or "")[:45] or None,
                (user_agent or "")[:255] or None,
            ),
        )

    @staticmethod
    def get_recent_logs(user_id: int, limit: int = 12) -> list[dict[str, Any]]:
        return query_all(
            """
            SELECT id, event_type, severity, description, ip_address, created_at
            FROM security_logs
            WHERE user_id = %s
            ORDER BY created_at DESC, id DESC
            LIMIT %s
            """,
            (user_id, int(limit)),
        )

    @staticmethod
    def clear_logs(user_id: int) -> int:
        return execute_write(
            "DELETE FROM security_logs WHERE user_id = %s", (user_id,)
        )
