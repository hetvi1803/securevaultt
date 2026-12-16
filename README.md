# SecureVault – Advanced Password Security Management System

A full-stack cybersecurity web application built with **Python (Flask)**, **MySQL**, **Bootstrap 5**, **Chart.js**, **Argon2id**, and **AES-256-GCM** authenticated encryption.

Designed as a clean, modular, production-inspired **Semester 4 Cybersecurity Project**.

---

## Key Features

1. **Landing Page (`/`)**: Modern cybersecurity SaaS overview showcasing the cryptographic pipeline.
2. **Authentication & Account Recovery (`/register`, `/login`, `/forgot-password`, `/reset-password`)**:
   - Argon2id login password hashing (`argon2-cffi`).
   - Master-password-based Argon2id Key Derivation (KDF) with per-user random salt and AES-256-GCM verification canary (Master Passwords and derived keys are **never** stored in the database, disk, logs, or cookies).
   - One-time Recovery Code (`SV-XXXX-XXXX-XXXX`) + time-limited signed reset tokens.
   - Sliding-window rate limiting on login, unlock, and recovery attempts.
3. **Security Command Dashboard (`/dashboard`)**:
   - KPI cards for Total Saved, Strong, Weak, Reused credentials, and Overall Security Score.
   - Interactive **Chart.js** visualizations (Strength Distribution Doughnut & Category Bar Chart).
   - Real-time account activity audit table from `security_logs`.
4. **Encrypted Password Vault (`/vault`)**:
   - Full CRUD (Add, Edit, Delete, Search, Category Filter, Favorites).
   - AES-256-GCM encryption per field (`username`, `password`, `notes`) with unique 96-bit random nonces (`os.urandom(12)`) and user/field-bound Associated Authenticated Data (AAD).
   - On-demand reveal toggle (`/api/vault/reveal/<id>`) and automatic clipboard clearing.
5. **Cryptographic Password Generator (`/generator`)**:
   - Length slider (8–64), character class toggles, ambiguous character exclusion, live entropy & crack-time estimation, local CSPRNG (`crypto.getRandomValues`) + server `secrets` API (`/api/generate-password`).
6. **Local Password Strength Checker (`/checker`)**:
   - Runs **100% locally in the browser** (`static/js/checker.js`) — test passwords are never sent to the server.
   - Detects dictionary/common patterns, keyboard walks (`qwerty`), sequential runs (`1234`, `abcd`), repeated characters, and year patterns.
7. **AES-256-GCM Encryption & Decryption Lab (`/encryption`)**:
   - Encrypt and decrypt sample text with optional AAD, inspect Argon2id salt, 96-bit nonce, ciphertext, and 128-bit GCM authentication tag, and test tamper detection.
8. **Security Health Report (`/security-report`)**:
   - Overall grade (`A+` to `F`), 5-axis Chart.js radar posture chart, weak password list, reused password groups, stale (>90 days) & non-HTTPS URL alerts.
9. **Cybersecurity Awareness & Quiz (`/awareness`)**:
   - Educational modules on Password Hygiene, Phishing Defense, and Web/Crypto Security plus a 10-question instant-graded quiz with explanations.
10. **User Profile & Settings (`/profile`, `/settings`)**:
    - Edit profile, change login password, rotate recovery code, configure auto-lock idle timeout, clipboard auto-clear timer, generator defaults, clear logs, and export encrypted-only JSON backups.

---

## Project Structure

```text
securevaultt/
├── app.py                  # Flask application factory, CSRF, CSP & security headers
├── config.py               # Environment-driven configuration (Development / Testing)
├── requirements.txt        # Python dependencies
├── .env.example            # Environment variable template
├── README.md
├── database/
│   └── schema.sql          # MySQL schema for securevault_db
├── models/
│   ├── __init__.py
│   ├── db.py               # Parameterized PyMySQL connector (+ SQLite test adapter)
│   ├── user.py             # User, UserSettings, and SecurityLog models
│   └── vault.py            # VaultEntry model strictly scoped by user_id
├── routes/
│   ├── __init__.py         # Auth decorators, rate limiter, input sanitizers
│   ├── auth.py             # Landing, register, login, logout, forgot/reset password
│   ├── dashboard.py        # Dashboard, metrics API, profile, settings, encrypted export
│   ├── vault.py            # Vault unlock/lock, CRUD, reveal API, master reset
│   └── security.py         # Generator, Checker, AES Lab, Security Report, Awareness Quiz
├── services/
│   ├── __init__.py
│   ├── encryption.py       # Argon2id hashing/KDF, AES-256-GCM AEAD, RAM VaultSessionStore
│   ├── password_generator.py
│   └── password_analyzer.py
├── static/
│   ├── css/style.css       # Dark navy + neon green cybersecurity theme
│   ├── images/logo.svg
│   └── js/
│       ├── main.js
│       ├── generator.js
│       ├── checker.js
│       ├── dashboard.js
│       ├── vault.js
│       ├── encryption.js
│       └── awareness.js
├── templates/              # 15 responsive Jinja2 + Bootstrap 5 templates
└── tests/
    └── test_securevault.py # Unit & integration test suite
```

---

## Installation & Setup

### 1. Prerequisites
- Python 3.10+
- MySQL Server 8.0+ (or MariaDB via XAMPP / MySQL Workbench)

### 2. Install Dependencies
```bash
python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# Install requirements:
pip install -r requirements.txt
```

### 3. Initialize MySQL Database (`securevault_db`)
Run the schema script in MySQL:
```bash
mysql -u root -p < database/schema.sql
```
Or copy/execute the contents of `database/schema.sql` in **MySQL Workbench** / **phpMyAdmin**.

### 4. Configure Environment Variables
Copy `.env.example` to `.env` and update your MySQL credentials and `SECRET_KEY`:
```env
FLASK_ENV=development
SECRET_KEY=replace-with-a-64-char-random-hex-string
DB_ENGINE=mysql
MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=your_mysql_password
MYSQL_DB=securevault_db
```

> **Quick Demo Without MySQL Running:** If you want to test the UI before installing MySQL locally, set `DB_ENGINE=sqlite` in `.env` and the app will automatically initialize `instance/securevault_dev.db`. Switch back to `DB_ENGINE=mysql` for MySQL grading/deployment.

### 5. Run the Application Locally
```bash
python app.py
```
Open your browser at `http://127.0.0.1:5000`.

---

## Deploying Online from GitHub (Live URL)

> **Note:** GitHub Pages only hosts static HTML/CSS/JS files and cannot run Python/Flask, Argon2id, or AES-256-GCM backend endpoints. To host this exact full-stack Flask application online from your GitHub repository, use **Render**, **Railway**, or **PythonAnywhere**.

### Deploy via Render (Blueprint included: `render.yaml`)
1. Push this repository to GitHub.
2. Sign in at [render.com](https://render.com) with GitHub, click **New + -> Blueprint**, and select your `securevault` repository.
3. Render automatically reads `render.yaml` (`gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4`), generates a secure `SECRET_KEY`, and gives you a live HTTPS URL (e.g. `https://securevault.onrender.com`) identical to `http://127.0.0.1:5000/`.
4. *(Optional)* To connect a cloud MySQL database instead of the built-in SQLite demo mode, set `DB_ENGINE=mysql`, `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, and `MYSQL_DB=securevault_db` in Render's **Environment** tab after importing `database/schema.sql`.

---

## Running Automated Tests

Run the full unit and Flask integration test suite with `pytest`:
```bash
python -m pytest -v
```

---

## Security Architecture Highlights

- **Zero Plaintext Storage**: Login passwords & recovery codes are hashed with **Argon2id**. Vault credentials (`username`, `password`, `notes`) are encrypted with **AES-256-GCM** using a 256-bit key derived from the user's Master Password via **Argon2id KDF**.
- **Master Key Protection**: The derived 256-bit key lives only in process RAM (`VaultSessionStore`) during an unlocked session, expires automatically based on `auto_lock_minutes`, and is never stored in MySQL, cookies, or logs.
- **SQL Injection Defense**: Every SQL statement uses parameterized queries (`%s` placeholders via `PyMySQL`).
- **CSRF & XSS Defense**: Global `Flask-WTF` `CSRFProtect`, Jinja2 auto-escaping, URL scheme sanitization (`http`/`https` only), `HttpOnly` + `SameSite=Lax` cookies, and a strict `Content-Security-Policy` with zero inline scripts.
- **Authorization**: Every vault read, reveal, update, and delete filters strictly by authenticated `user_id` and cryptographically binds `user_id` inside AES-GCM Associated Authenticated Data (AAD).
