"""Dashboard, user profile, and settings routes."""

from __future__ import annotations

import json
from typing import Any

from flask import (
    Blueprint,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from models.user import UserModel
from models.vault import VaultModel
from routes import (
    EMAIL_RE,
    USERNAME_RE,
    get_active_vault_key,
    get_client_ip,
    get_user_agent,
    login_required,
)
from services.encryption import (
    EncryptionError,
    decrypt_vault_field,
    generate_recovery_code,
    hash_login_password,
    verify_login_password,
)
from services.password_analyzer import analyze_vault_health

dashboard_bp = Blueprint("dashboard", __name__)


def _decrypt_user_entries_for_analysis(user_id: int, vault_key: bytes) -> list[dict[str, Any]]:
    raw_entries = VaultModel.list_by_user(user_id)
    decrypted: list[dict[str, Any]] = []
    for row in raw_entries:
        try:
            pw = decrypt_vault_field(
                row["encrypted_password"], row["password_nonce"], vault_key, user_id, "password"
            )
            decrypted.append(
                {
                    "id": row["id"],
                    "title": row["title"],
                    "category": row["category"],
                    "website_url": row.get("website_url"),
                    "password": pw,
                    "updated_at": row.get("updated_at"),
                }
            )
        except EncryptionError:
            continue
    return decrypted


@dashboard_bp.route("/dashboard")
@login_required
def index():
    user = g.user
    vault_key = get_active_vault_key()
    total_saved = VaultModel.count_by_user(user["id"])
    recent_logs = UserModel.get_recent_logs(user["id"], limit=10)

    health = None
    if vault_key is not None:
        decrypted = _decrypt_user_entries_for_analysis(user["id"], vault_key)
        health = analyze_vault_health(decrypted)

    return render_template(
        "dashboard.html",
        total_saved=total_saved,
        health=health,
        recent_logs=recent_logs,
    )


@dashboard_bp.route("/api/dashboard/metrics")
@login_required
def api_metrics():
    user = g.user
    vault_key = get_active_vault_key()
    total_saved = VaultModel.count_by_user(user["id"])
    if vault_key is None:
        return jsonify(
            {
                "ok": True,
                "unlocked": False,
                "total_count": total_saved,
            }
        )

    decrypted = _decrypt_user_entries_for_analysis(user["id"], vault_key)
    health = analyze_vault_health(decrypted)
    return jsonify(
        {
            "ok": True,
            "unlocked": True,
            "total_count": health["total_count"],
            "strong_count": health["strong_count"],
            "moderate_count": health["moderate_count"],
            "weak_count": health["weak_count"],
            "reused_count": health["reused_count"],
            "overall_score": health["overall_score"],
            "grade": health["grade"],
            "category_counts": health["category_counts"],
            "radar_metrics": health["radar_metrics"],
        }
    )


@dashboard_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = g.user
    new_recovery_code = None

    if request.method == "POST":
        action = request.form.get("action") or "update_profile"

        if action == "update_profile":
            username = (request.form.get("username") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            full_name = (request.form.get("full_name") or "").strip()

            if not USERNAME_RE.match(username):
                flash("Username must be 3-32 valid characters.", "danger")
                return redirect(url_for("dashboard.profile"))
            if not EMAIL_RE.match(email):
                flash("Please enter a valid email address.", "danger")
                return redirect(url_for("dashboard.profile"))

            existing_u = UserModel.find_by_username(username)
            if existing_u and existing_u["id"] != user["id"]:
                flash("That username is already taken.", "danger")
                return redirect(url_for("dashboard.profile"))

            existing_e = UserModel.find_by_email(email)
            if existing_e and existing_e["id"] != user["id"]:
                flash("That email address is already registered.", "danger")
                return redirect(url_for("dashboard.profile"))

            UserModel.update_profile(user["id"], username, email, full_name)
            UserModel.log_event(
                user["id"],
                "PROFILE_UPDATED",
                "Updated account profile details.",
                "INFO",
                get_client_ip(),
                get_user_agent(),
            )
            flash("Profile updated successfully.", "success")
            return redirect(url_for("dashboard.profile"))

        elif action == "change_password":
            current_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""

            if not verify_login_password(user["password_hash"], current_pw):
                flash("Current login password is incorrect.", "danger")
                return redirect(url_for("dashboard.profile"))
            if len(new_pw) < 8:
                flash("New password must be at least 8 characters.", "danger")
                return redirect(url_for("dashboard.profile"))
            if new_pw != confirm_pw:
                flash("New passwords do not match.", "danger")
                return redirect(url_for("dashboard.profile"))

            UserModel.update_login_password(user["id"], hash_login_password(new_pw))
            UserModel.log_event(
                user["id"],
                "LOGIN_PASSWORD_CHANGED",
                "User changed their account login password.",
                "WARNING",
                get_client_ip(),
                get_user_agent(),
            )
            flash("Login password updated successfully.", "success")
            return redirect(url_for("dashboard.profile"))

        elif action == "regenerate_recovery":
            current_pw = request.form.get("current_password") or ""
            if not verify_login_password(user["password_hash"], current_pw):
                flash("Verify your current password to regenerate a Recovery Code.", "danger")
                return redirect(url_for("dashboard.profile"))

            new_recovery_code = generate_recovery_code()
            UserModel.update_recovery_code(user["id"], hash_login_password(new_recovery_code))
            UserModel.log_event(
                user["id"],
                "RECOVERY_CODE_ROTATED",
                "Generated a new one-time account recovery code.",
                "WARNING",
                get_client_ip(),
                get_user_agent(),
            )
            flash("New recovery code generated. Save it immediately!", "success")
            user = UserModel.find_by_id(user["id"])

    vault_count = VaultModel.count_by_user(user["id"])
    logs_count = len(UserModel.get_recent_logs(user["id"], limit=50))
    return render_template(
        "profile.html",
        profile_user=user,
        vault_count=vault_count,
        logs_count=logs_count,
        new_recovery_code=new_recovery_code,
    )


@dashboard_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    user = g.user
    if request.method == "POST":
        action = request.form.get("action") or "save_settings"

        if action == "save_settings":
            try:
                auto_lock = int(request.form.get("auto_lock_minutes", 15))
                clipboard_sec = int(request.form.get("clipboard_clear_seconds", 20))
                default_len = int(request.form.get("default_password_length", 16))
            except ValueError:
                flash("Invalid numeric settings provided.", "danger")
                return redirect(url_for("dashboard.settings"))

            auto_lock = max(1, min(120, auto_lock))
            clipboard_sec = max(0, min(120, clipboard_sec))
            default_len = max(8, min(64, default_len))

            UserModel.update_settings(
                user_id=user["id"],
                auto_lock_minutes=auto_lock,
                clipboard_clear_seconds=clipboard_sec,
                default_password_length=default_len,
                default_include_symbols=request.form.get("default_include_symbols") == "on",
                show_strength_warnings=request.form.get("show_strength_warnings") == "on",
                security_alerts_enabled=request.form.get("security_alerts_enabled") == "on",
            )
            UserModel.log_event(
                user["id"],
                "SETTINGS_UPDATED",
                "Updated security preferences and generator defaults.",
                "INFO",
                get_client_ip(),
                get_user_agent(),
            )
            flash("Security settings saved.", "success")
            return redirect(url_for("dashboard.settings"))

        elif action == "clear_logs":
            UserModel.clear_logs(user["id"])
            UserModel.log_event(
                user["id"],
                "LOGS_CLEARED",
                "Previous security activity logs cleared by user.",
                "WARNING",
                get_client_ip(),
                get_user_agent(),
            )
            flash("Security activity logs cleared.", "info")
            return redirect(url_for("dashboard.settings"))

    current_settings = UserModel.get_settings(user["id"])
    return render_template("settings.html", settings=current_settings)


@dashboard_bp.route("/settings/export-encrypted")
@login_required
def export_encrypted_backup():
    """Export only encrypted vault records (never plaintext passwords)."""
    user = g.user
    entries = VaultModel.list_by_user(user["id"])
    safe_export = {
        "app": "SecureVault",
        "export_type": "encrypted_vault_backup",
        "encryption_version": "aes-256-gcm-v1",
        "kdf_version": user["kdf_version"],
        "kdf_salt": user["kdf_salt"],
        "entries": [
            {
                "title": e["title"],
                "category": e["category"],
                "website_url": e["website_url"],
                "encrypted_username": e["encrypted_username"],
                "username_nonce": e["username_nonce"],
                "encrypted_password": e["encrypted_password"],
                "password_nonce": e["password_nonce"],
                "encrypted_notes": e["encrypted_notes"],
                "notes_nonce": e["notes_nonce"],
                "is_favorite": bool(e["is_favorite"]),
            }
            for e in entries
        ],
    }
    UserModel.log_event(
        user["id"],
        "VAULT_EXPORTED",
        f"Exported {len(entries)} encrypted vault entries (ciphertext only).",
        "INFO",
        get_client_ip(),
        get_user_agent(),
    )
    return Response(
        json.dumps(safe_export, indent=2),
        mimetype="application/json",
        headers={
            "Content-Disposition": "attachment; filename=securevault_encrypted_backup.json"
        },
    )
