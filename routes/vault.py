"""Password Vault routes: unlock, lock, CRUD, reveal, search, and master reset."""

from __future__ import annotations

import secrets
from typing import Any

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from models.user import UserModel
from models.vault import ALLOWED_CATEGORIES, VaultModel
from routes import (
    check_rate_limit,
    get_active_vault_key,
    get_client_ip,
    get_user_agent,
    login_required,
    record_rate_limit_failure,
    reset_rate_limit,
    sanitize_url,
)
from services.encryption import (
    EncryptionError,
    create_key_canary,
    decrypt_vault_field,
    derive_vault_key,
    encrypt_vault_field,
    generate_kdf_salt,
    vault_key_store,
    verify_key_canary,
    verify_login_password,
)
from services.password_analyzer import analyze_password

vault_bp = Blueprint("vault", __name__)


@vault_bp.route("/vault")
@login_required
def index():
    user = g.user
    vault_key = get_active_vault_key()
    selected_category = request.args.get("category", "All")
    search_query = (request.args.get("q") or "").strip().lower()
    favorites_only = request.args.get("favorites") == "1"

    entries_view: list[dict[str, Any]] = []
    if vault_key is not None:
        raw_rows = VaultModel.list_by_user(
            user["id"], category=selected_category, favorites_only=favorites_only
        )
        for row in raw_rows:
            try:
                username = decrypt_vault_field(
                    row["encrypted_username"],
                    row["username_nonce"],
                    vault_key,
                    user["id"],
                    "username",
                )
                notes = ""
                if row.get("encrypted_notes") and row.get("notes_nonce"):
                    notes = decrypt_vault_field(
                        row["encrypted_notes"],
                        row["notes_nonce"],
                        vault_key,
                        user["id"],
                        "notes",
                    )
                pw_plain = decrypt_vault_field(
                    row["encrypted_password"],
                    row["password_nonce"],
                    vault_key,
                    user["id"],
                    "password",
                )
                pw_strength = analyze_password(pw_plain)
            except EncryptionError:
                continue

            if search_query:
                haystack = f"{row['title']} {username} {row.get('website_url') or ''} {notes} {row['category']}".lower()
                if search_query not in haystack:
                    continue

            entries_view.append(
                {
                    "id": row["id"],
                    "title": row["title"],
                    "category": row["category"],
                    "website_url": row.get("website_url") or "",
                    "username": username,
                    "notes": notes,
                    "is_favorite": bool(row["is_favorite"]),
                    "updated_at": row.get("updated_at"),
                    "encryption_version": row.get("encryption_version", "aes-256-gcm-v1"),
                    "strength_level": pw_strength["level"],
                    "strength_score": pw_strength["score"],
                }
            )

    return render_template(
        "vault.html",
        entries=entries_view,
        categories=ALLOWED_CATEGORIES,
        selected_category=selected_category,
        search_query=request.args.get("q", ""),
        favorites_only=favorites_only,
        total_vault_count=VaultModel.count_by_user(user["id"]),
    )


@vault_bp.route("/vault/unlock", methods=["POST"])
@login_required
def unlock():
    user = g.user
    master_password = request.form.get("master_password") or ""
    next_page = request.form.get("next") or url_for("vault.index")

    limited, wait_sec = check_rate_limit("unlock", str(user["id"]))
    if limited:
        flash(f"Too many incorrect master password attempts. Wait {wait_sec} seconds.", "danger")
        return redirect(next_page), 429

    if not master_password:
        flash("Please enter your Vault Master Password.", "danger")
        return redirect(next_page)

    derived = derive_vault_key(
        master_password,
        user["kdf_salt"],
        time_cost=user["kdf_time_cost"],
        memory_cost=user["kdf_memory_cost"],
        parallelism=user["kdf_parallelism"],
    )
    if not verify_key_canary(
        user["id"], derived, user["kdf_check_ciphertext"], user["kdf_check_nonce"]
    ):
        record_rate_limit_failure("unlock", str(user["id"]))
        UserModel.log_event(
            user["id"],
            "VAULT_UNLOCK_FAILED",
            "Invalid Master Password entered when attempting to unlock vault.",
            "WARNING",
            get_client_ip(),
            get_user_agent(),
        )
        flash("Incorrect Vault Master Password.", "danger")
        return redirect(next_page)

    reset_rate_limit("unlock", str(user["id"]))
    vault_token = session.get("vault_token") or secrets.token_urlsafe(32)
    session["vault_token"] = vault_token
    ttl_seconds = int(g.user_settings.get("auto_lock_minutes", 15)) * 60
    vault_key_store.set_key(vault_token, derived, ttl_seconds, user["id"])

    UserModel.log_event(
        user["id"],
        "VAULT_UNLOCKED",
        "Vault unlocked with Master Password via Argon2id KDF.",
        "INFO",
        get_client_ip(),
        get_user_agent(),
    )
    flash("Vault unlocked successfully.", "success")
    return redirect(next_page)


@vault_bp.route("/vault/lock", methods=["POST"])
@login_required
def lock():
    user = g.user
    vault_key_store.revoke(session.get("vault_token"))
    UserModel.log_event(
        user["id"],
        "VAULT_LOCKED",
        "Vault locked manually and derived key cleared from memory.",
        "INFO",
        get_client_ip(),
        get_user_agent(),
    )
    flash("Vault locked. Your encryption key has been cleared from memory.", "info")
    return redirect(request.form.get("next") or url_for("vault.index"))


@vault_bp.route("/vault/reset-master", methods=["POST"])
@login_required
def reset_master():
    """Zero-knowledge safety: wipe inaccessible encrypted entries and set a new Master Password."""
    user = g.user
    login_pw = request.form.get("login_password") or ""
    new_master = request.form.get("new_master_password") or ""
    confirm_master = request.form.get("confirm_master_password") or ""

    if not verify_login_password(user["password_hash"], login_pw):
        flash("Current login password is incorrect.", "danger")
        return redirect(url_for("vault.index"))
    if len(new_master) < 8 or new_master != confirm_master:
        flash("New Master Password must be at least 8 characters and match confirmation.", "danger")
        return redirect(url_for("vault.index"))

    kdf_salt = generate_kdf_salt(16)
    t_cost = int(current_app.config.get("KDF_TIME_COST", 3))
    m_cost = int(current_app.config.get("KDF_MEMORY_COST", 65536))
    p_cost = int(current_app.config.get("KDF_PARALLELISM", 4))
    derived = derive_vault_key(new_master, kdf_salt, t_cost, m_cost, p_cost)
    canary_ct, canary_nonce = create_key_canary(user["id"], derived)

    UserModel.reset_vault_kdf(
        user["id"], kdf_salt, t_cost, m_cost, p_cost, canary_ct, canary_nonce
    )
    vault_token = session.get("vault_token") or secrets.token_urlsafe(32)
    session["vault_token"] = vault_token
    ttl_seconds = int(g.user_settings.get("auto_lock_minutes", 15)) * 60
    vault_key_store.set_key(vault_token, derived, ttl_seconds, user["id"])

    UserModel.log_event(
        user["id"],
        "VAULT_MASTER_RESET",
        "Vault wiped and re-initialized with a new Master Password.",
        "CRITICAL",
        get_client_ip(),
        get_user_agent(),
    )
    flash("Vault reset with your new Master Password.", "warning")
    return redirect(url_for("vault.index"))


@vault_bp.route("/vault/add", methods=["POST"])
@login_required
def add_entry():
    user = g.user
    vault_key = get_active_vault_key()
    if vault_key is None:
        flash("Please unlock your vault before adding credentials.", "warning")
        return redirect(url_for("vault.index")), 403

    title = (request.form.get("title") or "").strip()
    category = (request.form.get("category") or "Other").strip()
    website_url_raw = request.form.get("website_url") or ""
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    notes = (request.form.get("notes") or "").strip()
    is_favorite = request.form.get("is_favorite") == "on"

    if not title or not username or not password:
        flash("Title, Username/Email, and Password are required.", "danger")
        return redirect(url_for("vault.index")), 400

    try:
        website_url = sanitize_url(website_url_raw)
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("vault.index")), 400

    enc_user, user_nonce = encrypt_vault_field(username, vault_key, user["id"], "username")
    enc_pw, pw_nonce = encrypt_vault_field(password, vault_key, user["id"], "password")
    enc_notes, notes_nonce = (
        encrypt_vault_field(notes, vault_key, user["id"], "notes") if notes else (None, None)
    )

    VaultModel.create_entry(
        user_id=user["id"],
        title=title,
        category=category,
        website_url=website_url,
        encrypted_username=enc_user,
        username_nonce=user_nonce,
        encrypted_password=enc_pw,
        password_nonce=pw_nonce,
        encrypted_notes=enc_notes,
        notes_nonce=notes_nonce,
        is_favorite=is_favorite,
    )
    UserModel.log_event(
        user["id"],
        "VAULT_ENTRY_ADDED",
        f"Encrypted and stored credential '{title[:60]}' ({category}).",
        "INFO",
        get_client_ip(),
        get_user_agent(),
    )
    flash(f"'{title}' encrypted with AES-256-GCM and saved to your vault.", "success")
    return redirect(url_for("vault.index"))


@vault_bp.route("/vault/edit/<int:entry_id>", methods=["POST"])
@login_required
def edit_entry(entry_id: int):
    user = g.user
    vault_key = get_active_vault_key()
    if vault_key is None:
        flash("Unlock your vault to edit credentials.", "warning")
        return redirect(url_for("vault.index")), 403

    existing = VaultModel.get_by_id(entry_id, user["id"])
    if not existing:
        flash("Credential not found or unauthorized.", "danger")
        return redirect(url_for("vault.index")), 404

    title = (request.form.get("title") or "").strip()
    category = (request.form.get("category") or "Other").strip()
    website_url_raw = request.form.get("website_url") or ""
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    notes = (request.form.get("notes") or "").strip()
    is_favorite = request.form.get("is_favorite") == "on"

    if not title or not username:
        flash("Title and Username/Email are required.", "danger")
        return redirect(url_for("vault.index")), 400

    # Keep existing encrypted password if user left password field blank while editing metadata
    if not password:
        try:
            password = decrypt_vault_field(
                existing["encrypted_password"],
                existing["password_nonce"],
                vault_key,
                user["id"],
                "password",
            )
        except EncryptionError:
            flash("Failed to decrypt existing password for update.", "danger")
            return redirect(url_for("vault.index")), 400

    try:
        website_url = sanitize_url(website_url_raw)
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("vault.index")), 400

    enc_user, user_nonce = encrypt_vault_field(username, vault_key, user["id"], "username")
    enc_pw, pw_nonce = encrypt_vault_field(password, vault_key, user["id"], "password")
    enc_notes, notes_nonce = (
        encrypt_vault_field(notes, vault_key, user["id"], "notes") if notes else (None, None)
    )

    VaultModel.update_entry(
        entry_id=entry_id,
        user_id=user["id"],
        title=title,
        category=category,
        website_url=website_url,
        encrypted_username=enc_user,
        username_nonce=user_nonce,
        encrypted_password=enc_pw,
        password_nonce=pw_nonce,
        encrypted_notes=enc_notes,
        notes_nonce=notes_nonce,
        is_favorite=is_favorite,
    )
    UserModel.log_event(
        user["id"],
        "VAULT_ENTRY_UPDATED",
        f"Updated and re-encrypted credential '{title[:60]}'.",
        "INFO",
        get_client_ip(),
        get_user_agent(),
    )
    flash(f"'{title}' updated and re-encrypted.", "success")
    return redirect(url_for("vault.index"))


@vault_bp.route("/vault/delete/<int:entry_id>", methods=["POST"])
@login_required
def delete_entry(entry_id: int):
    user = g.user
    existing = VaultModel.get_by_id(entry_id, user["id"])
    if not existing:
        flash("Credential not found or unauthorized.", "danger")
        return redirect(url_for("vault.index")), 404

    VaultModel.delete_entry(entry_id, user["id"])
    UserModel.log_event(
        user["id"],
        "VAULT_ENTRY_DELETED",
        f"Deleted credential '{existing['title'][:60]}' from vault.",
        "WARNING",
        get_client_ip(),
        get_user_agent(),
    )
    flash(f"'{existing['title']}' deleted from your vault.", "info")
    return redirect(url_for("vault.index"))


@vault_bp.route("/api/vault/reveal/<int:entry_id>", methods=["POST"])
@login_required
def reveal_entry_password(entry_id: int):
    """Reveal a single decrypted credential password via CSRF-protected POST."""
    user = g.user
    vault_key = get_active_vault_key()
    if vault_key is None:
        return jsonify({"ok": False, "error": "Vault is locked."}), 403

    entry = VaultModel.get_by_id(entry_id, user["id"])
    if not entry:
        return jsonify({"ok": False, "error": "Credential not found."}), 404

    try:
        password = decrypt_vault_field(
            entry["encrypted_password"],
            entry["password_nonce"],
            vault_key,
            user["id"],
            "password",
        )
        username = decrypt_vault_field(
            entry["encrypted_username"],
            entry["username_nonce"],
            vault_key,
            user["id"],
            "username",
        )
        notes = ""
        if entry.get("encrypted_notes") and entry.get("notes_nonce"):
            notes = decrypt_vault_field(
                entry["encrypted_notes"],
                entry["notes_nonce"],
                vault_key,
                user["id"],
                "notes",
            )
    except EncryptionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    return jsonify(
        {
            "ok": True,
            "id": entry["id"],
            "title": entry["title"],
            "category": entry["category"],
            "website_url": entry.get("website_url") or "",
            "username": username,
            "password": password,
            "notes": notes,
            "is_favorite": bool(entry["is_favorite"]),
        }
    )
