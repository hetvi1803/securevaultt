"""Security tool routes: Password Generator, Strength Checker, AES Lab, Health Report, Awareness."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, g, jsonify, render_template, request

from models.user import UserModel
from models.vault import VaultModel
from routes import get_active_vault_key, get_client_ip, get_user_agent, login_required
from services.encryption import (
    EncryptionError,
    decrypt_sample_text,
    decrypt_vault_field,
    encrypt_sample_text,
)
from services.password_analyzer import analyze_password, analyze_vault_health
from services.password_generator import generate_password

security_bp = Blueprint("security", __name__)

QUIZ_QUESTIONS = [
    {
        "id": 1,
        "question": "Which characteristic contributes MOST to resisting brute-force password cracking?",
        "options": [
            "Changing your password every 30 days",
            "Increasing password length and randomness (entropy)",
            "Using your birth year at the end of a word",
            "Substituting 'a' with '@' in a dictionary word",
        ],
        "answer_index": 1,
        "explanation": "Every extra random character exponentially increases the search space, far outweighing simple predictable substitutions like '@' for 'a'.",
    },
    {
        "id": 2,
        "question": "Why should login passwords be hashed with Argon2id instead of SHA-256?",
        "options": [
            "SHA-256 is reversible, while Argon2id is not",
            "Argon2id is memory-hard and intentionally slow, resisting GPU/ASIC brute-force attacks",
            "SHA-256 cannot hash passwords longer than 16 characters",
            "Argon2id encrypts the database table automatically",
        ],
        "answer_index": 1,
        "explanation": "Fast hashes like SHA-256 can be computed billions of times per second on GPUs. Argon2id uses configurable memory and iterations to slow down attackers.",
    },
    {
        "id": 3,
        "question": "What security guarantee does AES-256-GCM provide that plain AES-CBC does not?",
        "options": [
            "Authenticated encryption (both confidentiality and integrity/tamper detection)",
            "Keyless decryption",
            "Compression of ciphertext",
            "Automatic password generation",
        ],
        "answer_index": 0,
        "explanation": "AES-GCM is an AEAD cipher: it encrypts data and computes an authentication tag so any modification to ciphertext, nonce, or AAD is detected.",
    },
    {
        "id": 4,
        "question": "What happens if you reuse the exact same nonce/IV with the same AES-GCM key?",
        "options": [
            "Nothing, AES-GCM ignores nonces",
            "The password automatically expires",
            "It catastrophically breaks confidentiality and authentication tag security",
            "It doubles the encryption strength",
        ],
        "answer_index": 2,
        "explanation": "AES-GCM is a stream-like counter mode under the hood; nonce reuse leaks XOR differences of plaintexts and can allow tag forgery.",
    },
    {
        "id": 5,
        "question": "Why does password reuse across different websites create severe risk?",
        "options": [
            "Browsers refuse to autofill reused passwords",
            "A breach on one low-security site enables credential stuffing attacks against your banking/email",
            "Reused passwords consume more database storage",
            "HTTPS strips reused passwords from headers",
        ],
        "answer_index": 1,
        "explanation": "Attackers routinely test leaked email/password pairs from one breach across hundreds of high-value services (credential stuffing).",
    },
    {
        "id": 6,
        "question": "Which URL is MOST likely a phishing attempt impersonating PayPal?",
        "options": [
            "https://www.paypal.com/signin",
            "https://paypal.com/myaccount/security",
            "https://paypal-security-verify.login-support.example.net/auth",
            "https://developer.paypal.com/docs",
        ],
        "answer_index": 2,
        "explanation": "Always inspect the registrable root domain right before the first single slash. Here the real domain is 'example.net', not 'paypal.com'.",
    },
    {
        "id": 7,
        "question": "What is the purpose of a cryptographic salt in Key Derivation Functions (KDFs)?",
        "options": [
            "To keep the password secret from the user",
            "To ensure identical passwords produce different hashes/keys and defeat precomputed rainbow tables",
            "To shorten the derived encryption key",
            "To disable HTTPS verification",
        ],
        "answer_index": 1,
        "explanation": "A unique random salt per user forces attackers to compute keys separately for each target instead of reusing precomputed tables.",
    },
    {
        "id": 8,
        "question": "How do parameterized SQL queries protect a web application?",
        "options": [
            "They encrypt the database file on disk",
            "They separate SQL code structure from user-supplied data, preventing SQL injection",
            "They block all POST requests without JavaScript",
            "They compress JSON responses",
        ],
        "answer_index": 1,
        "explanation": "Prepared/parameterized statements bind user inputs strictly as data values, so quotes or SQL keywords inside input cannot alter query logic.",
    },
    {
        "id": 9,
        "question": "What is the primary defense provided by HttpOnly cookies?",
        "options": [
            "They prevent client-side JavaScript (and XSS payloads) from reading session cookies via document.cookie",
            "They allow cookies to work without a web browser",
            "They automatically generate CSRF tokens",
            "They bypass CORS policies",
        ],
        "answer_index": 0,
        "explanation": "Setting HttpOnly blocks JavaScript access to session cookies, limiting session hijacking impact if an XSS flaw occurs.",
    },
    {
        "id": 10,
        "question": "What does a CSRF (Cross-Site Request Forgery) token prevent?",
        "options": [
            "Weak passwords in the vault",
            "Malicious third-party websites tricking a logged-in user's browser into submitting unauthorized state-changing requests",
            "Server hardware failure",
            "Brute-force guessing of TLS certificates",
        ],
        "answer_index": 1,
        "explanation": "A unique secret CSRF token tied to the user's session cannot be guessed by external sites, ensuring requests genuinely originated from your app's forms.",
    },
]


@security_bp.route("/generator")
def generator():
    default_len = 16
    default_symbols = True
    if getattr(g, "user_settings", None):
        default_len = int(g.user_settings.get("default_password_length", 16))
        default_symbols = bool(g.user_settings.get("default_include_symbols", 1))
    return render_template(
        "generator.html",
        default_length=default_len,
        default_symbols=default_symbols,
    )


@security_bp.route("/api/generate-password", methods=["POST"])
def api_generate_password():
    data = request.get_json(silent=True) or {}
    try:
        pw = generate_password(
            length=data.get("length", 16),
            include_upper=bool(data.get("upper", True)),
            include_lower=bool(data.get("lower", True)),
            include_digits=bool(data.get("digits", True)),
            include_symbols=bool(data.get("symbols", True)),
            exclude_ambiguous=bool(data.get("exclude_ambiguous", False)),
        )
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    analysis = analyze_password(pw)
    return jsonify({"ok": True, "password": pw, "analysis": analysis})


@security_bp.route("/checker")
def checker():
    return render_template("checker.html")


@security_bp.route("/encryption")
def encryption_tool():
    return render_template("encryption.html")


@security_bp.route("/api/encryption/encrypt", methods=["POST"])
def api_encrypt_sample():
    data = request.get_json(silent=True) or {}
    plaintext = data.get("plaintext") or ""
    passphrase = data.get("passphrase") or ""
    aad = data.get("aad") or ""
    try:
        result = encrypt_sample_text(plaintext, passphrase, aad)
        if getattr(g, "user", None):
            UserModel.log_event(
                g.user["id"],
                "ENCRYPTION_LAB_ENCRYPT",
                "Encrypted sample text in the AES-256-GCM Lab.",
                "INFO",
                get_client_ip(),
                get_user_agent(),
            )
        return jsonify({"ok": True, "result": result})
    except EncryptionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@security_bp.route("/api/encryption/decrypt", methods=["POST"])
def api_decrypt_sample():
    data = request.get_json(silent=True) or {}
    bundle_json = data.get("bundle_json") or ""
    passphrase = data.get("passphrase") or ""
    aad = data.get("aad") or ""
    try:
        result = decrypt_sample_text(bundle_json, passphrase, aad)
        if getattr(g, "user", None):
            UserModel.log_event(
                g.user["id"],
                "ENCRYPTION_LAB_DECRYPT",
                "Verified tag and decrypted bundle in AES-256-GCM Lab.",
                "INFO",
                get_client_ip(),
                get_user_agent(),
            )
        return jsonify({"ok": True, "result": result})
    except EncryptionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@security_bp.route("/security-report")
@login_required
def security_report():
    user = g.user
    vault_key = get_active_vault_key()
    total_saved = VaultModel.count_by_user(user["id"])
    health = None

    if vault_key is not None:
        raw_entries = VaultModel.list_by_user(user["id"])
        decrypted: list[dict[str, Any]] = []
        for row in raw_entries:
            try:
                pw = decrypt_vault_field(
                    row["encrypted_password"],
                    row["password_nonce"],
                    vault_key,
                    user["id"],
                    "password",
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
        health = analyze_vault_health(decrypted)

    return render_template(
        "security_report.html",
        total_saved=total_saved,
        health=health,
    )


@security_bp.route("/awareness")
def awareness():
    # Pass questions without answer keys to client template; grading happens server-side or safely
    public_questions = [
        {"id": q["id"], "question": q["question"], "options": q["options"]}
        for q in QUIZ_QUESTIONS
    ]
    best_score = g.user.get("quiz_best_score", 0) if getattr(g, "user", None) else 0
    return render_template(
        "awareness.html",
        questions=public_questions,
        best_score=best_score,
    )


@security_bp.route("/api/awareness/quiz", methods=["POST"])
def submit_quiz():
    data = request.get_json(silent=True) or {}
    answers = data.get("answers") or {}
    if not isinstance(answers, dict):
        return jsonify({"ok": False, "error": "Invalid quiz submission format."}), 400

    correct_count = 0
    details = []
    for q in QUIZ_QUESTIONS:
        qid = str(q["id"])
        selected = answers.get(qid)
        try:
            selected_int = int(selected) if selected is not None else -1
        except (TypeError, ValueError):
            selected_int = -1

        is_correct = selected_int == q["answer_index"]
        if is_correct:
            correct_count += 1
        details.append(
            {
                "id": q["id"],
                "correct": is_correct,
                "correct_index": q["answer_index"],
                "selected_index": selected_int,
                "explanation": q["explanation"],
            }
        )

    total = len(QUIZ_QUESTIONS)
    percentage = round((correct_count / total) * 100)

    if getattr(g, "user", None):
        UserModel.update_quiz_best_score(g.user["id"], percentage)
        UserModel.log_event(
            g.user["id"],
            "QUIZ_COMPLETED",
            f"Completed Cybersecurity Awareness Quiz with score {correct_count}/{total} ({percentage}%).",
            "INFO",
            get_client_ip(),
            get_user_agent(),
        )

    return jsonify(
        {
            "ok": True,
            "score": correct_count,
            "total": total,
            "percentage": percentage,
            "details": details,
        }
    )
