"""Cryptographic services for SecureVault.

Implements:
- Argon2id password hashing for login passwords and recovery codes.
- Argon2id key derivation (KDF) from Master Password + per-user random salt.
- AES-256-GCM authenticated encryption for vault credentials and interactive tool.
- Ephemeral server-side RAM vault key cache (never persisted to DB, disk, or cookies).
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
import threading
import time
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_ENCRYPTION_VERSION = "aes-256-gcm-v1"
KDF_VERSION = "argon2id-v1"
CANARY_PLAINTEXT = "SECUREVAULT_KEY_VERIFICATION_CANARY_V1"

# Standard Argon2id password hasher for authentication & recovery codes
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


class EncryptionError(Exception):
    """Raised when encryption, decryption, or key verification fails."""


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode(data: str, label: str = "data") -> bytes:
    if not isinstance(data, str) or not data.strip():
        raise EncryptionError(f"Missing or invalid {label}.")
    try:
        return base64.b64decode(data.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EncryptionError(f"Malformed Base64 encoding for {label}.") from exc


# ---------------------------------------------------------------------------
# Authentication Password Hashing (Argon2id)
# ---------------------------------------------------------------------------


def hash_login_password(password: str) -> str:
    """Hash a login password or recovery code using Argon2id."""
    if not password:
        raise ValueError("Password cannot be empty.")
    return _password_hasher.hash(password)


def verify_login_password(stored_hash: str, candidate: str) -> bool:
    """Verify a login password or recovery code against an Argon2id hash."""
    if not stored_hash or not candidate:
        return False
    try:
        return _password_hasher.verify(stored_hash, candidate)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_password_rehash(stored_hash: str) -> bool:
    """Return True if an existing Argon2id hash should be upgraded."""
    try:
        return _password_hasher.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


def generate_recovery_code() -> str:
    """Generate a human-readable high-entropy recovery code (SV-XXXX-XXXX-XXXX)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return f"SV-{'-'.join(groups)}"


# ---------------------------------------------------------------------------
# Master-Password Key Derivation (Argon2id KDF)
# ---------------------------------------------------------------------------


def generate_kdf_salt(length: int = 16) -> str:
    """Generate a random KDF salt encoded as Base64."""
    return _b64_encode(os.urandom(length))


def derive_vault_key(
    master_password: str,
    b64_salt: str,
    time_cost: int = 3,
    memory_cost: int = 65536,
    parallelism: int = 4,
) -> bytes:
    """Derive a 256-bit (32-byte) encryption key from Master Password using Argon2id."""
    if not master_password:
        raise EncryptionError("Master password is required for key derivation.")
    salt = _b64_decode(b64_salt, "KDF salt")
    if len(salt) < 8:
        raise EncryptionError("KDF salt is too short.")

    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=int(time_cost),
        memory_cost=int(memory_cost),
        parallelism=int(parallelism),
        hash_len=32,
        type=Type.ID,
    )


# ---------------------------------------------------------------------------
# AES-256-GCM Authenticated Encryption
# ---------------------------------------------------------------------------


def encrypt_aes_gcm(
    plaintext: str,
    key: bytes,
    aad: bytes | None = None,
) -> tuple[str, str]:
    """Encrypt UTF-8 plaintext using AES-256-GCM with a fresh 96-bit nonce.

    Returns (base64_ciphertext_with_tag, base64_nonce).
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise EncryptionError("AES-256-GCM requires a 32-byte key.")
    if plaintext is None:
        plaintext = ""

    nonce = os.urandom(12)
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)
    return _b64_encode(ciphertext), _b64_encode(nonce)


def decrypt_aes_gcm(
    b64_ciphertext: str,
    b64_nonce: str,
    key: bytes,
    aad: bytes | None = None,
) -> str:
    """Decrypt AES-256-GCM ciphertext and verify its authentication tag."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise EncryptionError("AES-256-GCM requires a 32-byte key.")

    nonce = _b64_decode(b64_nonce, "nonce")
    if len(nonce) != 12:
        raise EncryptionError("AES-GCM nonce must be 12 bytes (96 bits).")

    ciphertext = _b64_decode(b64_ciphertext, "ciphertext")
    if len(ciphertext) < 16:
        raise EncryptionError("Ciphertext is too short to contain a GCM tag.")

    aesgcm = AESGCM(bytes(key))
    try:
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise EncryptionError(
            "Decryption failed: invalid passphrase/key, tampered ciphertext, or AAD mismatch."
        ) from exc

    try:
        return plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EncryptionError("Decrypted payload is not valid UTF-8 text.") from exc


# ---------------------------------------------------------------------------
# Master Key Canary & Vault Field Helpers
# ---------------------------------------------------------------------------


def create_key_canary(user_id: int, key: bytes) -> tuple[str, str]:
    """Create an encrypted verification canary so master password can be verified later."""
    aad = f"securevault:canary:{user_id}".encode("utf-8")
    return encrypt_aes_gcm(CANARY_PLAINTEXT, key, aad=aad)


def verify_key_canary(
    user_id: int, key: bytes, b64_ciphertext: str, b64_nonce: str
) -> bool:
    """Verify whether a derived key matches the user's stored verification canary."""
    aad = f"securevault:canary:{user_id}".encode("utf-8")
    try:
        decrypted = decrypt_aes_gcm(b64_ciphertext, b64_nonce, key, aad=aad)
        return secrets.compare_digest(decrypted, CANARY_PLAINTEXT)
    except EncryptionError:
        return False


def _field_aad(user_id: int, field_name: str) -> bytes:
    return f"securevault:vault:{user_id}:{field_name}:{VAULT_ENCRYPTION_VERSION}".encode(
        "utf-8"
    )


def encrypt_vault_field(
    value: str, key: bytes, user_id: int, field_name: str
) -> tuple[str, str]:
    """Encrypt a vault entry field bound via AAD to user_id and field_name."""
    return encrypt_aes_gcm(value, key, aad=_field_aad(user_id, field_name))


def decrypt_vault_field(
    b64_ciphertext: str,
    b64_nonce: str,
    key: bytes,
    user_id: int,
    field_name: str,
) -> str:
    """Decrypt a vault entry field bound via AAD to user_id and field_name."""
    return decrypt_aes_gcm(
        b64_ciphertext, b64_nonce, key, aad=_field_aad(user_id, field_name)
    )


# ---------------------------------------------------------------------------
# Interactive AES-256-GCM Lab Tool Helpers
# ---------------------------------------------------------------------------


def encrypt_sample_text(
    plaintext: str,
    passphrase: str,
    aad_text: str = "",
    time_cost: int = 2,
    memory_cost: int = 32768,
    parallelism: int = 2,
) -> dict[str, Any]:
    """Encrypt arbitrary sample text for the Encryption/Decryption Lab page."""
    if not plaintext:
        raise EncryptionError("Please enter plaintext to encrypt.")
    if not passphrase or len(passphrase) < 4:
        raise EncryptionError("Please provide a passphrase of at least 4 characters.")

    b64_salt = generate_kdf_salt(16)
    key = derive_vault_key(
        passphrase,
        b64_salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    aad_bytes = aad_text.encode("utf-8") if aad_text else None
    b64_combined, b64_nonce = encrypt_aes_gcm(plaintext, key, aad=aad_bytes)

    raw_combined = _b64_decode(b64_combined, "ciphertext")
    raw_ct = raw_combined[:-16]
    raw_tag = raw_combined[-16:]

    bundle = {
        "version": VAULT_ENCRYPTION_VERSION,
        "kdf": KDF_VERSION,
        "kdf_params": {
            "t": time_cost,
            "m": memory_cost,
            "p": parallelism,
        },
        "salt": b64_salt,
        "nonce": b64_nonce,
        "ciphertext": b64_combined,
        "has_aad": bool(aad_text),
    }

    return {
        "version": VAULT_ENCRYPTION_VERSION,
        "algorithm": "AES-256-GCM",
        "kdf": "Argon2id",
        "salt": b64_salt,
        "nonce": b64_nonce,
        "ciphertext_only": _b64_encode(raw_ct),
        "auth_tag": _b64_encode(raw_tag),
        "combined_ciphertext": b64_combined,
        "bundle_json": json.dumps(bundle, indent=2),
    }


def decrypt_sample_text(
    payload_json: str,
    passphrase: str,
    aad_text: str = "",
) -> dict[str, Any]:
    """Decrypt a JSON bundle generated by encrypt_sample_text."""
    if not payload_json or not payload_json.strip():
        raise EncryptionError("Please paste the encrypted JSON bundle to decrypt.")
    if not passphrase:
        raise EncryptionError("Passphrase is required for decryption.")

    try:
        bundle = json.loads(payload_json)
    except json.JSONDecodeError as exc:
        raise EncryptionError(
            "Invalid encrypted payload format. Expected valid JSON bundle."
        ) from exc

    if not isinstance(bundle, dict):
        raise EncryptionError("Encrypted payload must be a JSON object.")

    for required in ("salt", "nonce", "ciphertext"):
        if required not in bundle:
            raise EncryptionError(f"Encrypted bundle is missing required field: '{required}'.")

    kdf_params = bundle.get("kdf_params") or {}
    time_cost = int(kdf_params.get("t", 2))
    memory_cost = int(kdf_params.get("m", 32768))
    parallelism = int(kdf_params.get("p", 2))

    # Bound KDF costs to prevent resource exhaustion from crafted payloads
    if not (1 <= time_cost <= 10) or not (4096 <= memory_cost <= 262144) or not (1 <= parallelism <= 8):
        raise EncryptionError("KDF parameters in payload are outside safe bounds.")

    key = derive_vault_key(
        passphrase,
        bundle["salt"],
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    aad_bytes = aad_text.encode("utf-8") if aad_text else None
    plaintext = decrypt_aes_gcm(
        bundle["ciphertext"],
        bundle["nonce"],
        key,
        aad=aad_bytes,
    )
    return {
        "plaintext": plaintext,
        "version": bundle.get("version", VAULT_ENCRYPTION_VERSION),
        "kdf": bundle.get("kdf", KDF_VERSION),
    }


# ---------------------------------------------------------------------------
# Ephemeral Server-Side RAM Vault Key Store
# ---------------------------------------------------------------------------


class VaultSessionStore:
    """In-memory ephemeral store for derived vault keys during an active user session.

    Keys live strictly in process RAM with automatic idle expiration and are
    never written to the database, disk, logs, or HTTP cookies.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._store: dict[str, tuple[bytes, float, int]] = {}

    def set_key(self, token: str, key: bytes, ttl_seconds: int, user_id: int) -> None:
        expires_at = time.time() + max(60, int(ttl_seconds))
        with self._lock:
            self._prune_expired_locked()
            self._store[token] = (bytes(key), expires_at, int(user_id))

    def get_key(self, token: str | None, user_id: int, ttl_seconds: int) -> bytes | None:
        if not token:
            return None
        now = time.time()
        with self._lock:
            entry = self._store.get(token)
            if not entry:
                return None
            key, expires_at, owner_id = entry
            if owner_id != int(user_id) or now > expires_at:
                self._store.pop(token, None)
                return None
            # Slide expiration window on active use
            self._store[token] = (key, now + max(60, int(ttl_seconds)), owner_id)
            return key

    def revoke(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._store.pop(token, None)

    def revoke_user(self, user_id: int) -> None:
        with self._lock:
            to_delete = [k for k, v in self._store.items() if v[2] == int(user_id)]
            for k in to_delete:
                self._store.pop(k, None)

    def _prune_expired_locked(self) -> None:
        now = time.time()
        expired = [k for k, (_, exp, _) in self._store.items() if now > exp]
        for k in expired:
            self._store.pop(k, None)


vault_key_store = VaultSessionStore()
