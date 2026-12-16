"""Password Vault database model (stores only AES-256-GCM encrypted fields)."""

from __future__ import annotations

from typing import Any

from models.db import execute_write, query_all, query_one

ALLOWED_CATEGORIES = (
    "Banking",
    "Work",
    "Email",
    "Social",
    "Shopping",
    "Developer",
    "Education",
    "Other",
)


class VaultModel:
    """Data access layer for `vault_entries`, strictly scoped by `user_id`."""

    @staticmethod
    def count_by_user(user_id: int) -> int:
        row = query_one(
            "SELECT COUNT(*) AS cnt FROM vault_entries WHERE user_id = %s", (user_id,)
        )
        return int(row["cnt"]) if row else 0

    @staticmethod
    def list_by_user(
        user_id: int,
        category: str | None = None,
        favorites_only: bool = False,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM vault_entries WHERE user_id = %s"
        params: list[Any] = [user_id]

        if category and category != "All":
            sql += " AND category = %s"
            params.append(category)

        if favorites_only:
            sql += " AND is_favorite = 1"

        sql += " ORDER BY is_favorite DESC, updated_at DESC, id DESC"
        return query_all(sql, tuple(params))

    @staticmethod
    def get_by_id(entry_id: int, user_id: int) -> dict[str, Any] | None:
        return query_one(
            "SELECT * FROM vault_entries WHERE id = %s AND user_id = %s",
            (entry_id, user_id),
        )

    @staticmethod
    def create_entry(
        user_id: int,
        title: str,
        category: str,
        website_url: str,
        encrypted_username: str,
        username_nonce: str,
        encrypted_password: str,
        password_nonce: str,
        encrypted_notes: str | None,
        notes_nonce: str | None,
        is_favorite: bool = False,
    ) -> int:
        safe_category = category if category in ALLOWED_CATEGORIES else "Other"
        return execute_write(
            """
            INSERT INTO vault_entries (
                user_id, title, category, website_url,
                encrypted_username, username_nonce,
                encrypted_password, password_nonce,
                encrypted_notes, notes_nonce,
                encryption_version, is_favorite
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'aes-256-gcm-v1', %s)
            """,
            (
                user_id,
                title.strip()[:120],
                safe_category,
                (website_url or "").strip()[:255] or None,
                encrypted_username,
                username_nonce,
                encrypted_password,
                password_nonce,
                encrypted_notes,
                notes_nonce,
                1 if is_favorite else 0,
            ),
        )

    @staticmethod
    def update_entry(
        entry_id: int,
        user_id: int,
        title: str,
        category: str,
        website_url: str,
        encrypted_username: str,
        username_nonce: str,
        encrypted_password: str,
        password_nonce: str,
        encrypted_notes: str | None,
        notes_nonce: str | None,
        is_favorite: bool = False,
    ) -> int:
        safe_category = category if category in ALLOWED_CATEGORIES else "Other"
        return execute_write(
            """
            UPDATE vault_entries
            SET title = %s,
                category = %s,
                website_url = %s,
                encrypted_username = %s,
                username_nonce = %s,
                encrypted_password = %s,
                password_nonce = %s,
                encrypted_notes = %s,
                notes_nonce = %s,
                is_favorite = %s,
                updated_at = NOW()
            WHERE id = %s AND user_id = %s
            """,
            (
                title.strip()[:120],
                safe_category,
                (website_url or "").strip()[:255] or None,
                encrypted_username,
                username_nonce,
                encrypted_password,
                password_nonce,
                encrypted_notes,
                notes_nonce,
                1 if is_favorite else 0,
                entry_id,
                user_id,
            ),
        )

    @staticmethod
    def delete_entry(entry_id: int, user_id: int) -> int:
        return execute_write(
            "DELETE FROM vault_entries WHERE id = %s AND user_id = %s",
            (entry_id, user_id),
        )
