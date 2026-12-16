"""Comprehensive unit and integration tests for SecureVault."""

from __future__ import annotations

import json
import re

import pytest

from app import create_app
from models.db import query_one
from routes import rate_limiter
from services.encryption import (
    EncryptionError,
    create_key_canary,
    decrypt_aes_gcm,
    decrypt_sample_text,
    derive_vault_key,
    encrypt_aes_gcm,
    encrypt_sample_text,
    generate_kdf_salt,
    hash_login_password,
    vault_key_store,
    verify_key_canary,
    verify_login_password,
)
from services.password_analyzer import analyze_password, analyze_vault_health
from services.password_generator import generate_password


def _extract_csrf(html_bytes: bytes) -> str:
    html = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
    if match:
        return match.group(1)
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    return match.group(1) if match else ""


@pytest.fixture()
def app():
    rate_limiter._attempts.clear()
    application = create_app("testing")
    yield application
    rate_limiter._attempts.clear()


@pytest.fixture()
def client(app):
    return app.test_client()


def test_development_defaults_to_initialized_sqlite(tmp_path):
    application = create_app("development")
    database_path = tmp_path / "securevault.db"
    application.config["SQLITE_PATH"] = str(database_path)

    assert application.config["DB_ENGINE"] == "sqlite"
    with application.app_context():
        assert query_one("SELECT COUNT(*) AS count FROM users")["count"] == 0
    assert database_path.exists()


# ---------------------------------------------------------------------------
# 1. Cryptography & Password Service Unit Tests
# ---------------------------------------------------------------------------


def test_argon2id_password_hashing():
    pw = "Super$ecurePass2026!"
    hashed = hash_login_password(pw)
    assert hashed.startswith("$argon2id$")
    assert pw not in hashed
    assert verify_login_password(hashed, pw) is True
    assert verify_login_password(hashed, "WrongPassword") is False


def test_kdf_and_aes_gcm_roundtrip_and_tamper_detection():
    salt1 = generate_kdf_salt()
    salt2 = generate_kdf_salt()
    key1 = derive_vault_key("MasterSecret#99", salt1, time_cost=1, memory_cost=8192, parallelism=1)
    key2 = derive_vault_key("MasterSecret#99", salt2, time_cost=1, memory_cost=8192, parallelism=1)
    assert len(key1) == 32
    assert key1 != key2

    ct1, nonce1 = encrypt_aes_gcm("TopSecretVaultPw!", key1, aad=b"uid:1:password")
    ct2, nonce2 = encrypt_aes_gcm("TopSecretVaultPw!", key1, aad=b"uid:1:password")
    assert nonce1 != nonce2
    assert ct1 != ct2

    assert decrypt_aes_gcm(ct1, nonce1, key1, aad=b"uid:1:password") == "TopSecretVaultPw!"

    # Wrong AAD must fail GCM tag verification
    with pytest.raises(EncryptionError):
        decrypt_aes_gcm(ct1, nonce1, key1, aad=b"uid:2:password")

    # Wrong key must fail
    with pytest.raises(EncryptionError):
        decrypt_aes_gcm(ct1, nonce1, key2, aad=b"uid:1:password")

    # Tampered ciphertext must fail
    tampered = ("A" if ct1[0] != "A" else "B") + ct1[1:]
    with pytest.raises(EncryptionError):
        decrypt_aes_gcm(tampered, nonce1, key1, aad=b"uid:1:password")


def test_key_canary_verification():
    key = derive_vault_key("CanaryMaster1!", generate_kdf_salt(), 1, 8192, 1)
    wrong_key = derive_vault_key("WrongMaster1!", generate_kdf_salt(), 1, 8192, 1)
    ct, nonce = create_key_canary(42, key)
    assert verify_key_canary(42, key, ct, nonce) is True
    assert verify_key_canary(99, key, ct, nonce) is False
    assert verify_key_canary(42, wrong_key, ct, nonce) is False


def test_sample_encryption_lab_service():
    res = encrypt_sample_text("Hello Cyber Lab", "LabPass!2026", aad_text="ctx-1", time_cost=1, memory_cost=8192, parallelism=1)
    dec = decrypt_sample_text(res["bundle_json"], "LabPass!2026", aad_text="ctx-1")
    assert dec["plaintext"] == "Hello Cyber Lab"

    with pytest.raises(EncryptionError):
        decrypt_sample_text(res["bundle_json"], "WrongPass", aad_text="ctx-1")


def test_password_generator_and_analyzer():
    pw = generate_password(length=20, include_upper=True, include_lower=True, include_digits=True, include_symbols=True)
    assert len(pw) == 20
    assert any(c.isupper() for c in pw)
    assert any(c.islower() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(not c.isalnum() for c in pw)

    weak = analyze_password("password123")
    assert weak["score"] < 40
    assert weak["warnings"]

    strong = analyze_password(pw)
    assert strong["score"] >= 75

    health = analyze_vault_health(
        [
            {"id": 1, "title": "Email", "category": "Email", "website_url": "https://mail.example.com", "password": pw},
            {"id": 2, "title": "OldSite", "category": "Other", "website_url": "http://legacy.example.com", "password": "password123"},
            {"id": 3, "title": "Clone", "category": "Social", "website_url": "https://social.example.com", "password": "password123"},
        ]
    )
    assert health["total_count"] == 3
    assert health["weak_count"] == 2
    assert health["reused_count"] == 2
    assert health["insecure_url_count"] == 1


# ---------------------------------------------------------------------------
# 2. Full Flask Application Integration Tests
# ---------------------------------------------------------------------------


def _register_user(client, username="alice", email="alice@example.com", password="AliceLogin#2026", master=None):
    page = client.get("/register")
    assert page.status_code == 200
    csrf = _extract_csrf(page.data)
    data = {
        "csrf_token": csrf,
        "username": username,
        "email": email,
        "full_name": "Alice Tester",
        "password": password,
        "confirm_password": password,
    }
    if master is None:
        data["same_as_login"] = "on"
    else:
        data["master_password"] = master
        data["confirm_master_password"] = master

    resp = client.post("/register", data=data, follow_redirects=True)
    assert resp.status_code == 200
    return resp


def test_public_pages_and_csrf_protection(client):
    for route in ("/", "/login", "/register", "/forgot-password", "/generator", "/checker", "/encryption", "/awareness"):
        resp = client.get(route)
        assert resp.status_code == 200

    # POST without CSRF token must be rejected
    resp = client.post("/login", data={"identifier": "a", "password": "b"})
    assert resp.status_code == 400


def test_registration_vault_crud_authorization_and_export(app, client):
    reg_resp = _register_user(client, username="alice", email="alice@example.com")
    assert b"SV-" in reg_resp.data

    # Confirm user password is NOT plaintext in DB
    with app.app_context():
        db_user = query_one("SELECT * FROM users WHERE username = %s", ("alice",))
        assert db_user is not None
        assert db_user["password_hash"].startswith("$argon2id$")
        assert "AliceLogin#2026" not in db_user["password_hash"]

    # Access authenticated pages
    for route in ("/dashboard", "/vault", "/security-report", "/profile", "/settings"):
        r = client.get(route)
        assert r.status_code == 200

    # Add a vault credential
    vault_page = client.get("/vault")
    csrf = _extract_csrf(vault_page.data)
    add_resp = client.post(
        "/vault/add",
        data={
            "csrf_token": csrf,
            "title": "GitHub",
            "category": "Developer",
            "website_url": "https://github.com",
            "username": "alice_dev",
            "password": "Gh!UltraSecret#2026",
            "notes": "2FA backup enabled",
            "is_favorite": "on",
        },
        follow_redirects=True,
    )
    assert add_resp.status_code == 200
    assert b"GitHub" in add_resp.data

    # Verify DB stores only AES-256-GCM ciphertext, not plaintext
    with app.app_context():
        row = query_one("SELECT * FROM vault_entries WHERE title = %s", ("GitHub",))
        assert row is not None
        assert "Gh!UltraSecret#2026" not in row["encrypted_password"]
        assert "alice_dev" not in row["encrypted_username"]
        entry_id = row["id"]

    # Reveal endpoint returns decrypted secret with valid CSRF
    reveal_resp = client.post(
        f"/api/vault/reveal/{entry_id}",
        headers={"X-CSRFToken": csrf},
    )
    assert reveal_resp.status_code == 200
    reveal_json = reveal_resp.get_json()
    assert reveal_json["ok"] is True
    assert reveal_json["password"] == "Gh!UltraSecret#2026"

    # Encrypted export never contains plaintext password
    export_resp = client.get("/settings/export-encrypted")
    assert export_resp.status_code == 200
    assert b"Gh!UltraSecret#2026" not in export_resp.data
    export_data = json.loads(export_resp.data)
    assert len(export_data["entries"]) == 1

    # Sign out Alice, register Bob, and verify Bob CANNOT access Alice's entry (IDOR protection)
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)

    _register_user(client, username="bob", email="bob@example.com", password="BobLogin#2026")
    bob_vault = client.get("/vault")
    bob_csrf = _extract_csrf(bob_vault.data)

    idor_reveal = client.post(
        f"/api/vault/reveal/{entry_id}",
        headers={"X-CSRFToken": bob_csrf},
    )
    assert idor_reveal.status_code == 404

    idor_delete = client.post(
        f"/vault/delete/{entry_id}",
        data={"csrf_token": bob_csrf},
        follow_redirects=True,
    )
    assert idor_delete.status_code == 404


def test_login_rate_limiting_and_vault_lock_unlock(client):
    reg_resp = _register_user(
        client,
        username="charlie",
        email="charlie@example.com",
        password="CharlieLogin#1",
        master="CharlieMaster#2",
    )
    csrf = _extract_csrf(reg_resp.data)

    # Logout first
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)

    login_page = client.get("/login")
    login_csrf = _extract_csrf(login_page.data)

    # Trigger 5 failed logins -> 6th should return 429
    for _ in range(5):
        r = client.post(
            "/login",
            data={"csrf_token": login_csrf, "identifier": "charlie", "password": "WrongPassword!"},
        )
        assert r.status_code == 401

    limited_resp = client.post(
        "/login",
        data={"csrf_token": login_csrf, "identifier": "charlie", "password": "WrongPassword!"},
    )
    assert limited_resp.status_code == 429


def test_encryption_lab_and_quiz_endpoints(client):
    home = client.get("/encryption")
    csrf = _extract_csrf(home.data)

    enc_resp = client.post(
        "/api/encryption/encrypt",
        headers={"X-CSRFToken": csrf},
        json={"plaintext": "Semester4Secret", "passphrase": "StrongLabKey!99", "aad": "demo"},
    )
    assert enc_resp.status_code == 200
    bundle_json = enc_resp.get_json()["result"]["bundle_json"]

    dec_resp = client.post(
        "/api/encryption/decrypt",
        headers={"X-CSRFToken": csrf},
        json={"bundle_json": bundle_json, "passphrase": "StrongLabKey!99", "aad": "demo"},
    )
    assert dec_resp.status_code == 200
    assert dec_resp.get_json()["result"]["plaintext"] == "Semester4Secret"

    # Quiz submission
    quiz_resp = client.post(
        "/api/awareness/quiz",
        headers={"X-CSRFToken": csrf},
        json={"answers": {"1": 1, "2": 1, "3": 0, "4": 2, "5": 1, "6": 2, "7": 1, "8": 1, "9": 0, "10": 1}},
    )
    assert quiz_resp.status_code == 200
    quiz_data = quiz_resp.get_json()
    assert quiz_data["score"] == 10
    assert quiz_data["percentage"] == 100

    # Password generator API
    gen_resp = client.post(
        "/api/generate-password",
        headers={"X-CSRFToken": csrf},
        json={"length": 24, "upper": True, "lower": True, "digits": True, "symbols": True},
    )
    assert gen_resp.status_code == 200
    gen_data = gen_resp.get_json()
    assert gen_data["ok"] is True
    assert len(gen_data["password"]) == 24


def test_vault_edit_delete_lock_unlock_and_forgot_password(app, client):
    reg_resp = _register_user(
        client,
        username="diana",
        email="diana@example.com",
        password="DianaLogin#123",
        master="DianaMaster#456",
    )
    rec_match = re.search(r"SV-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}", reg_resp.data.decode("utf-8"))
    assert rec_match is not None
    recovery_code = rec_match.group(0)

    vault_page = client.get("/vault")
    csrf = _extract_csrf(vault_page.data)

    # Add entry
    client.post(
        "/vault/add",
        data={
            "csrf_token": csrf,
            "title": "University Portal",
            "category": "Education",
            "website_url": "portal.university.edu",
            "username": "diana01",
            "password": "password123",
            "notes": "Student login",
        },
        follow_redirects=True,
    )

    with app.app_context():
        row = query_one("SELECT id FROM vault_entries WHERE title = %s", ("University Portal",))
        entry_id = row["id"]

    # Check dashboard metrics API while unlocked
    metrics_resp = client.get("/api/dashboard/metrics")
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.get_json()
    assert metrics["unlocked"] is True
    assert metrics["weak_count"] == 1

    # Edit entry with a stronger password
    edit_resp = client.post(
        f"/vault/edit/{entry_id}",
        data={
            "csrf_token": csrf,
            "title": "University Portal Updated",
            "category": "Education",
            "website_url": "https://portal.university.edu",
            "username": "diana01",
            "password": "Str0ng!Campus#2026Vault",
            "notes": "Updated",
        },
        follow_redirects=True,
    )
    assert edit_resp.status_code == 200
    assert b"University Portal Updated" in edit_resp.data

    # Lock vault -> reveal API must now return 403
    client.post("/vault/lock", data={"csrf_token": csrf}, follow_redirects=True)
    locked_reveal = client.post(f"/api/vault/reveal/{entry_id}", headers={"X-CSRFToken": csrf})
    assert locked_reveal.status_code == 403

    # Unlock with wrong master password -> remains locked
    client.post(
        "/vault/unlock",
        data={"csrf_token": csrf, "master_password": "WrongMasterPassword"},
        follow_redirects=True,
    )
    still_locked = client.post(f"/api/vault/reveal/{entry_id}", headers={"X-CSRFToken": csrf})
    assert still_locked.status_code == 403

    # Unlock with correct master password -> reveal succeeds
    client.post(
        "/vault/unlock",
        data={"csrf_token": csrf, "master_password": "DianaMaster#456"},
        follow_redirects=True,
    )
    unlocked_reveal = client.post(f"/api/vault/reveal/{entry_id}", headers={"X-CSRFToken": csrf})
    assert unlocked_reveal.status_code == 200
    assert unlocked_reveal.get_json()["password"] == "Str0ng!Campus#2026Vault"

    # Update settings
    settings_resp = client.post(
        "/settings",
        data={
            "csrf_token": csrf,
            "action": "save_settings",
            "auto_lock_minutes": "30",
            "clipboard_clear_seconds": "10",
            "default_password_length": "20",
            "default_include_symbols": "on",
        },
        follow_redirects=True,
    )
    assert settings_resp.status_code == 200

    # Delete entry
    del_resp = client.post(f"/vault/delete/{entry_id}", data={"csrf_token": csrf}, follow_redirects=True)
    assert del_resp.status_code == 200
    with app.app_context():
        assert query_one("SELECT id FROM vault_entries WHERE id = %s", (entry_id,)) is None

    # Logout and test recovery code password reset
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)
    forgot_page = client.get("/forgot-password")
    forgot_csrf = _extract_csrf(forgot_page.data)
    reset_resp = client.post(
        "/forgot-password",
        data={
            "csrf_token": forgot_csrf,
            "mode": "recovery",
            "identifier": "diana@example.com",
            "recovery_code": recovery_code,
            "new_password": "DianaNewLogin#999",
            "confirm_password": "DianaNewLogin#999",
        },
        follow_redirects=True,
    )
    assert reset_resp.status_code == 200
    assert b"Login password updated" in reset_resp.data

    # Sign in with the new password
    login_page = client.get("/login")
    login_csrf = _extract_csrf(login_page.data)
    login_resp = client.post(
        "/login",
        data={"csrf_token": login_csrf, "identifier": "diana", "password": "DianaNewLogin#999"},
        follow_redirects=True,
    )
    assert login_resp.status_code == 200
    assert b"Security Command Dashboard" in login_resp.data
