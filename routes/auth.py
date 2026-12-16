"""Authentication routes: landing, register, login, logout, forgot/reset password."""

from __future__ import annotations

import secrets
from urllib.parse import urlparse

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from models.user import UserModel
from routes import (
    EMAIL_RE,
    USERNAME_RE,
    check_rate_limit,
    get_client_ip,
    get_user_agent,
    record_rate_limit_failure,
    reset_rate_limit,
)
from services.encryption import (
    create_key_canary,
    derive_vault_key,
    generate_kdf_salt,
    generate_recovery_code,
    hash_login_password,
    needs_password_rehash,
    vault_key_store,
    verify_key_canary,
    verify_login_password,
)

auth_bp = Blueprint("auth", __name__)


def _reset_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="securevault-reset")


def _safe_next_url(target: str | None) -> str:
    if not target:
        return url_for("dashboard.index")
    parsed = urlparse(target)
    if not parsed.scheme and not parsed.netloc and target.startswith("/"):
        return target
    return url_for("dashboard.index")


@auth_bp.route("/")
def landing():
    if getattr(g, "user", None):
        return redirect(url_for("dashboard.index"))
    return render_template("index.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if getattr(g, "user", None):
        return redirect(url_for("dashboard.index"))

    recovery_code_display = None

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        full_name = (request.form.get("full_name") or "").strip()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        same_master = request.form.get("same_as_login") == "on"
        master_password = password if same_master else (request.form.get("master_password") or "")
        confirm_master = (
            password if same_master else (request.form.get("confirm_master_password") or "")
        )

        errors: list[str] = []
        if not USERNAME_RE.match(username):
            errors.append(
                "Username must be 3-32 characters using letters, numbers, underscores, dots, or hyphens."
            )
        if not EMAIL_RE.match(email):
            errors.append("Please enter a valid email address.")
        if len(password) < 8:
            errors.append("Login password must be at least 8 characters long.")
        if password != confirm_password:
            errors.append("Login passwords do not match.")
        if len(master_password) < 8:
            errors.append("Vault Master Password must be at least 8 characters long.")
        if master_password != confirm_master:
            errors.append("Vault Master Passwords do not match.")

        if not errors:
            if UserModel.find_by_username(username):
                errors.append("That username is already registered.")
            if UserModel.find_by_email(email):
                errors.append("That email address is already registered.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "register.html",
                form_data={"username": username, "email": email, "full_name": full_name},
            ), 400

        # Cryptographic setup: Argon2id login hash + per-user Argon2id KDF + AES-256-GCM canary
        password_hash = hash_login_password(password)
        kdf_salt = generate_kdf_salt(16)
        t_cost = int(current_app.config.get("KDF_TIME_COST", 3))
        m_cost = int(current_app.config.get("KDF_MEMORY_COST", 65536))
        p_cost = int(current_app.config.get("KDF_PARALLELISM", 4))

        derived_key = derive_vault_key(
            master_password,
            kdf_salt,
            time_cost=t_cost,
            memory_cost=m_cost,
            parallelism=p_cost,
        )

        recovery_code = generate_recovery_code()
        recovery_hash = hash_login_password(recovery_code)

        user_id = UserModel.create_user(
            username=username,
            email=email,
            full_name=full_name,
            password_hash=password_hash,
            kdf_salt=kdf_salt,
            kdf_time_cost=t_cost,
            kdf_memory_cost=m_cost,
            kdf_parallelism=p_cost,
            recovery_code_hash=recovery_hash,
            canary_fn=lambda uid: create_key_canary(uid, derived_key),
        )

        UserModel.log_event(
            user_id=user_id,
            event_type="ACCOUNT_CREATED",
            description="New SecureVault account registered with Argon2id + AES-256-GCM.",
            severity="INFO",
            ip_address=get_client_ip(),
            user_agent=get_user_agent(),
        )

        # Log user in and unlock vault immediately
        session.clear()
        session.permanent = True
        vault_token = secrets.token_urlsafe(32)
        session["user_id"] = user_id
        session["vault_token"] = vault_token
        vault_key_store.set_key(vault_token, derived_key, 15 * 60, user_id)

        recovery_code_display = recovery_code
        flash(
            "Account created and vault unlocked! Save your one-time Recovery Code below.",
            "success",
        )
        return render_template(
            "register.html",
            registration_complete=True,
            recovery_code=recovery_code_display,
        )

    return render_template("register.html", form_data={})


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if getattr(g, "user", None):
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        identifier = (request.form.get("identifier") or "").strip()
        password = request.form.get("password") or ""
        master_password = request.form.get("master_password") or ""
        next_url = request.form.get("next") or request.args.get("next")

        limited, wait_sec = check_rate_limit("login", identifier)
        if limited:
            flash(
                f"Too many failed login attempts. Please wait {wait_sec} seconds before trying again.",
                "danger",
            )
            return render_template("login.html", identifier=identifier), 429

        if not identifier or not password:
            flash("Please enter both your email/username and password.", "danger")
            return render_template("login.html", identifier=identifier), 400

        user = UserModel.find_by_identifier(identifier)
        if not user or not verify_login_password(user["password_hash"], password):
            record_rate_limit_failure("login", identifier)
            UserModel.log_event(
                user_id=user["id"] if user else None,
                event_type="LOGIN_FAILED",
                description=f"Failed login attempt for '{identifier[:60]}'.",
                severity="WARNING",
                ip_address=get_client_ip(),
                user_agent=get_user_agent(),
            )
            flash("Invalid username/email or password.", "danger")
            return render_template("login.html", identifier=identifier), 401

        reset_rate_limit("login", identifier)

        # Upgrade Argon2id hash transparently if parameters changed
        if needs_password_rehash(user["password_hash"]):
            UserModel.update_login_password(user["id"], hash_login_password(password))

        # Regenerate session to mitigate session fixation
        session.clear()
        session.permanent = True
        vault_token = secrets.token_urlsafe(32)
        session["user_id"] = user["id"]
        session["vault_token"] = vault_token

        UserModel.update_last_login(user["id"])
        UserModel.log_event(
            user_id=user["id"],
            event_type="LOGIN_SUCCESS",
            description="User signed in successfully.",
            severity="INFO",
            ip_address=get_client_ip(),
            user_agent=get_user_agent(),
        )

        # Optional immediate vault unlock (check supplied master password, or try login password if user reused it)
        settings = UserModel.get_settings(user["id"])
        ttl_seconds = int(settings.get("auto_lock_minutes", 15)) * 60
        candidate_master = master_password or password
        derived = derive_vault_key(
            candidate_master,
            user["kdf_salt"],
            time_cost=user["kdf_time_cost"],
            memory_cost=user["kdf_memory_cost"],
            parallelism=user["kdf_parallelism"],
        )
        if verify_key_canary(
            user["id"], derived, user["kdf_check_ciphertext"], user["kdf_check_nonce"]
        ):
            vault_key_store.set_key(vault_token, derived, ttl_seconds, user["id"])
            UserModel.log_event(
                user_id=user["id"],
                event_type="VAULT_UNLOCKED",
                description="Vault key derived and unlocked on sign-in.",
                severity="INFO",
                ip_address=get_client_ip(),
                user_agent=get_user_agent(),
            )
            flash("Signed in and vault unlocked.", "success")
        elif master_password:
            flash(
                "Signed in, but the Vault Master Password entered did not match. Unlock your vault manually.",
                "warning",
            )
        else:
            flash(
                "Signed in! Enter your Vault Master Password on the Dashboard or Vault page to unlock your credentials.",
                "info",
            )

        return redirect(_safe_next_url(next_url))

    return render_template("login.html", identifier="")


@auth_bp.route("/logout", methods=["POST"])
def logout():
    user = getattr(g, "user", None)
    vault_token = session.get("vault_token")
    vault_key_store.revoke(vault_token)
    if user:
        UserModel.log_event(
            user_id=user["id"],
            event_type="LOGOUT",
            description="User signed out and ephemeral vault key purged from memory.",
            severity="INFO",
            ip_address=get_client_ip(),
            user_agent=get_user_agent(),
        )
    session.clear()
    flash("You have been signed out and your vault has been locked.", "info")
    return redirect(url_for("auth.landing"))


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if getattr(g, "user", None):
        return redirect(url_for("dashboard.index"))

    demo_reset_url = None
    if request.method == "POST":
        identifier = (request.form.get("identifier") or "").strip()
        recovery_code = (request.form.get("recovery_code") or "").strip().upper()
        new_password = request.form.get("new_password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        mode = request.form.get("mode") or "token"

        limited, wait_sec = check_rate_limit("forgot", identifier)
        if limited:
            flash(f"Too many recovery attempts. Wait {wait_sec} seconds.", "danger")
            return render_template("forgot_password.html"), 429

        user = UserModel.find_by_identifier(identifier) if identifier else None

        if mode == "recovery":
            if not user or not user.get("recovery_code_hash"):
                record_rate_limit_failure("forgot", identifier)
                flash("Account not found or recovery code invalid.", "danger")
                return render_template("forgot_password.html"), 400
            if not verify_login_password(user["recovery_code_hash"], recovery_code):
                record_rate_limit_failure("forgot", identifier)
                UserModel.log_event(
                    user_id=user["id"],
                    event_type="RECOVERY_FAILED",
                    description="Invalid recovery code submitted.",
                    severity="WARNING",
                    ip_address=get_client_ip(),
                    user_agent=get_user_agent(),
                )
                flash("Invalid recovery code.", "danger")
                return render_template("forgot_password.html"), 401
            if len(new_password) < 8 or new_password != confirm_password:
                flash("New password must be at least 8 characters and match confirmation.", "danger")
                return render_template("forgot_password.html"), 400

            reset_rate_limit("forgot", identifier)
            UserModel.update_login_password(user["id"], hash_login_password(new_password))
            new_code = generate_recovery_code()
            UserModel.update_recovery_code(user["id"], hash_login_password(new_code))
            UserModel.log_event(
                user_id=user["id"],
                event_type="PASSWORD_RESET",
                description="Login password reset via one-time Recovery Code.",
                severity="WARNING",
                ip_address=get_client_ip(),
                user_agent=get_user_agent(),
            )
            flash(
                f"Login password updated! Your new rotated Recovery Code is: {new_code} (save it safely).",
                "success",
            )
            return redirect(url_for("auth.login"))

        # Mode: timed reset token (local demo delivery)
        if user:
            token = _reset_serializer().dumps(
                {"uid": user["id"], "ph": user["password_hash"][-16:]}
            )
            demo_reset_url = url_for("auth.reset_password", token=token, _external=True)
            UserModel.log_event(
                user_id=user["id"],
                event_type="PASSWORD_RESET_REQUESTED",
                description="Timed password reset token generated.",
                severity="INFO",
                ip_address=get_client_ip(),
                user_agent=get_user_agent(),
            )
        flash(
            "If an account matches that identifier, a 15-minute reset link has been generated.",
            "info",
        )
        return render_template("forgot_password.html", demo_reset_url=demo_reset_url)

    return render_template("forgot_password.html", demo_reset_url=None)


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token: str):
    if getattr(g, "user", None):
        return redirect(url_for("dashboard.index"))

    try:
        payload = _reset_serializer().loads(token, max_age=900)
    except SignatureExpired:
        flash("This password reset link has expired. Please request a new one.", "danger")
        return redirect(url_for("auth.forgot_password"))
    except BadSignature:
        flash("Invalid password reset link.", "danger")
        return redirect(url_for("auth.forgot_password"))

    user = UserModel.find_by_id(int(payload.get("uid", 0)))
    if not user or user["password_hash"][-16:] != payload.get("ph"):
        flash("This reset link is no longer valid.", "danger")
        return redirect(url_for("auth.forgot_password"))

    if request.method == "POST":
        new_password = request.form.get("new_password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        if len(new_password) < 8:
            flash("Password must be at least 8 characters long.", "danger")
            return render_template("reset_password.html", token=token), 400
        if new_password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("reset_password.html", token=token), 400

        UserModel.update_login_password(user["id"], hash_login_password(new_password))
        UserModel.log_event(
            user_id=user["id"],
            event_type="PASSWORD_RESET",
            description="Login password reset via timed reset token.",
            severity="WARNING",
            ip_address=get_client_ip(),
            user_agent=get_user_agent(),
        )
        flash("Your login password has been reset. You can now sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("reset_password.html", token=token)
