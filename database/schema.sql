-- ============================================================================
-- SecureVault - Advanced Password Security Management System
-- MySQL Database Schema (securevault_db)
-- ============================================================================

CREATE DATABASE IF NOT EXISTS securevault_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE securevault_db;

-- ----------------------------------------------------------------------------
-- 1. Users Table
-- Stores authentication credentials (Argon2id hash) and KDF metadata.
-- NEVER stores plain-text passwords, master passwords, or derived keys.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    email VARCHAR(120) NOT NULL,
    full_name VARCHAR(100) NULL,
    password_hash VARCHAR(255) NOT NULL,
    kdf_salt VARCHAR(64) NOT NULL,
    kdf_version VARCHAR(32) NOT NULL DEFAULT 'argon2id-v1',
    kdf_time_cost INT NOT NULL DEFAULT 3,
    kdf_memory_cost INT NOT NULL DEFAULT 65536,
    kdf_parallelism INT NOT NULL DEFAULT 4,
    kdf_check_ciphertext TEXT NOT NULL,
    kdf_check_nonce VARCHAR(64) NOT NULL,
    recovery_code_hash VARCHAR(255) NULL,
    quiz_best_score INT NOT NULL DEFAULT 0,
    last_login_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT uq_users_username UNIQUE (username),
    CONSTRAINT uq_users_email UNIQUE (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. Vault Entries Table
-- Stores AES-256-GCM encrypted credentials with per-field 96-bit nonces.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS vault_entries (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    title VARCHAR(120) NOT NULL,
    category VARCHAR(50) NOT NULL DEFAULT 'Other',
    website_url VARCHAR(255) NULL,
    encrypted_username TEXT NOT NULL,
    username_nonce VARCHAR(64) NOT NULL,
    encrypted_password TEXT NOT NULL,
    password_nonce VARCHAR(64) NOT NULL,
    encrypted_notes TEXT NULL,
    notes_nonce VARCHAR(64) NULL,
    encryption_version VARCHAR(32) NOT NULL DEFAULT 'aes-256-gcm-v1',
    is_favorite TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_vault_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_vault_user_category (user_id, category),
    INDEX idx_vault_user_updated (user_id, updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. Security Logs Table
-- Tracks authentication events, vault actions, and security alerts.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL DEFAULT 'INFO',
    description VARCHAR(255) NOT NULL,
    ip_address VARCHAR(45) NULL,
    user_agent VARCHAR(255) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_logs_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_logs_user_created (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. User Settings Table
-- Stores per-user security preferences and generator defaults.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_settings (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    auto_lock_minutes INT NOT NULL DEFAULT 15,
    clipboard_clear_seconds INT NOT NULL DEFAULT 20,
    default_password_length INT NOT NULL DEFAULT 16,
    default_include_symbols TINYINT(1) NOT NULL DEFAULT 1,
    show_strength_warnings TINYINT(1) NOT NULL DEFAULT 1,
    security_alerts_enabled TINYINT(1) NOT NULL DEFAULT 1,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT uq_settings_user UNIQUE (user_id),
    CONSTRAINT fk_settings_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
