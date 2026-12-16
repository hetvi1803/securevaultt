"""Password strength analysis and vault security health auditing service."""

from __future__ import annotations

import math
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

COMMON_PATTERNS = {
    "password",
    "passw0rd",
    "123456",
    "12345678",
    "123456789",
    "qwerty",
    "abc123",
    "admin",
    "welcome",
    "letmein",
    "monkey",
    "dragon",
    "iloveyou",
    "football",
    "baseball",
    "trustno1",
    "sunshine",
    "master",
    "shadow",
    "superman",
    "securevault",
}

KEYBOARD_WALKS = ("qwerty", "asdfgh", "zxcvbn", "qazwsx", "123456", "098765")


def _has_sequence(pw: str, min_len: int = 4) -> bool:
    lower = pw.lower()
    if len(lower) < min_len:
        return False
    asc_run = 1
    desc_run = 1
    for i in range(1, len(lower)):
        diff = ord(lower[i]) - ord(lower[i - 1])
        if diff == 1 and lower[i].isalnum() and lower[i - 1].isalnum():
            asc_run += 1
            desc_run = 1
        elif diff == -1 and lower[i].isalnum() and lower[i - 1].isalnum():
            desc_run += 1
            asc_run = 1
        else:
            asc_run = 1
            desc_run = 1
        if asc_run >= min_len or desc_run >= min_len:
            return True
    return False


def _estimate_crack_time(entropy_bits: float) -> str:
    # Assume 10 billion guesses/sec offline GPU cluster (conservative threat model)
    guesses_per_sec = 1e10
    if entropy_bits <= 0:
        return "Instant"
    seconds = (2 ** min(entropy_bits, 128)) / (2 * guesses_per_sec)
    if seconds < 1:
        return "Instant (< 1 second)"
    if seconds < 60:
        return f"{int(seconds)} seconds"
    if seconds < 3600:
        return f"{int(seconds // 60)} minutes"
    if seconds < 86400:
        return f"{int(seconds // 3600)} hours"
    if seconds < 86400 * 365:
        return f"{int(seconds // 86400)} days"
    years = seconds / (86400 * 365.25)
    if years < 1000:
        return f"{int(years):,} years"
    if years < 1_000_000:
        return f"{years / 1000:.1f} thousand years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f} million years"
    return "Centuries+"


def analyze_password(password: str) -> dict[str, Any]:
    """Analyze a password's length, diversity, patterns, entropy, and score (0-100)."""
    if not password:
        return {
            "score": 0,
            "level": "Very Weak",
            "entropy_bits": 0.0,
            "crack_time": "Instant",
            "checks": {
                "length_12": False,
                "uppercase": False,
                "lowercase": False,
                "digits": False,
                "symbols": False,
                "no_common_pattern": False,
            },
            "warnings": ["Password is empty."],
            "recommendations": ["Use at least 12-16 random characters."],
        }

    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32

    entropy_bits = round(length * math.log2(max(pool_size, 1)), 1)

    lower_pw = password.lower()
    warnings: list[str] = []
    recommendations: list[str] = []
    penalties = 0

    if lower_pw in COMMON_PATTERNS or any(pat in lower_pw for pat in COMMON_PATTERNS if len(pat) >= 5):
        penalties += 35
        warnings.append("Contains a commonly breached password or dictionary word.")
        recommendations.append("Avoid dictionary words like 'password', 'admin', or 'welcome'.")

    if any(walk in lower_pw for walk in KEYBOARD_WALKS):
        penalties += 20
        warnings.append("Contains a predictable keyboard walk pattern (e.g. qwerty).")
        recommendations.append("Replace keyboard sequences with random characters.")

    if _has_sequence(password):
        penalties += 15
        warnings.append("Contains sequential characters (e.g. 1234 or abcd).")
        recommendations.append("Avoid alphabetical or numerical sequences.")

    if re.search(r"(.)\1{2,}", password):
        penalties += 15
        warnings.append("Contains 3 or more repeated characters in a row.")
        recommendations.append("Avoid repeating the same character consecutively.")

    if re.search(r"(19\d\d|20[0-3]\d)", password):
        penalties += 10
        warnings.append("Contains a year pattern, which attackers test early.")

    # Base score from length and diversity
    score = 0
    if length >= 8:
        score += 15
    if length >= 12:
        score += 20
    if length >= 16:
        score += 15
    if length >= 20:
        score += 10

    diversity_count = sum([has_upper, has_lower, has_digit, has_symbol])
    score += diversity_count * 10  # up to 40 points

    score = max(0, min(100, score - penalties))

    if score < 25:
        level = "Very Weak"
    elif score < 50:
        level = "Weak"
    elif score < 75:
        level = "Fair"
    elif score < 90:
        level = "Strong"
    else:
        level = "Very Strong"

    if length < 12:
        recommendations.append("Increase password length to at least 12-16 characters.")
    if not has_upper:
        recommendations.append("Add uppercase letters (A-Z).")
    if not has_lower:
        recommendations.append("Add lowercase letters (a-z).")
    if not has_digit:
        recommendations.append("Include numeric digits (0-9).")
    if not has_symbol:
        recommendations.append("Include special symbols (!@#$%^&*).")
    if not recommendations and score >= 75:
        recommendations.append("Great password hygiene! Ensure it is unique to this account.")

    return {
        "score": score,
        "level": level,
        "entropy_bits": entropy_bits,
        "crack_time": _estimate_crack_time(entropy_bits),
        "checks": {
            "length_12": length >= 12,
            "uppercase": has_upper,
            "lowercase": has_lower,
            "digits": has_digit,
            "symbols": has_symbol,
            "no_common_pattern": penalties == 0,
        },
        "warnings": warnings,
        "recommendations": recommendations,
    }


def analyze_vault_health(decrypted_entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute vault-wide security metrics from decrypted entries (in RAM only)."""
    total = len(decrypted_entries)
    if total == 0:
        return {
            "total_count": 0,
            "strong_count": 0,
            "moderate_count": 0,
            "weak_count": 0,
            "reused_count": 0,
            "stale_count": 0,
            "insecure_url_count": 0,
            "overall_score": 100,
            "grade": "N/A",
            "category_counts": {},
            "weak_entries": [],
            "reused_groups": [],
            "stale_entries": [],
            "insecure_url_entries": [],
            "radar_metrics": {
                "length": 100,
                "diversity": 100,
                "uniqueness": 100,
                "freshness": 100,
                "https_hygiene": 100,
            },
        }

    strong_count = 0
    moderate_count = 0
    weak_count = 0
    stale_count = 0
    insecure_url_count = 0

    category_counts: dict[str, int] = defaultdict(int)
    password_map: dict[str, list[dict[str, Any]]] = defaultdict(list)

    weak_entries: list[dict[str, Any]] = []
    stale_entries: list[dict[str, Any]] = []
    insecure_url_entries: list[dict[str, Any]] = []

    length_scores = []
    diversity_scores = []

    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=90)

    for entry in decrypted_entries:
        pw = entry.get("password") or ""
        analysis = analyze_password(pw)
        score = analysis["score"]
        category = entry.get("category") or "Other"
        category_counts[category] += 1

        if score >= 75:
            strong_count += 1
        elif score >= 50:
            moderate_count += 1
        else:
            weak_count += 1
            weak_entries.append(
                {
                    "id": entry["id"],
                    "title": entry["title"],
                    "category": category,
                    "score": score,
                    "level": analysis["level"],
                    "reason": analysis["warnings"][0]
                    if analysis["warnings"]
                    else "Short or low character diversity",
                }
            )

        password_map[pw].append(
            {"id": entry["id"], "title": entry["title"], "category": category}
        )

        # Length & diversity radar metrics
        length_scores.append(min(100, int((len(pw) / 16) * 100)))
        checks = analysis["checks"]
        div = sum(
            [
                checks["uppercase"],
                checks["lowercase"],
                checks["digits"],
                checks["symbols"],
            ]
        )
        diversity_scores.append(div * 25)

        updated_at = entry.get("updated_at")
        if isinstance(updated_at, str):
            try:
                updated_dt = datetime.fromisoformat(updated_at.replace("Z", ""))
            except ValueError:
                updated_dt = None
        else:
            updated_dt = updated_at

        if updated_dt and updated_dt < cutoff:
            stale_count += 1
            stale_entries.append(
                {
                    "id": entry["id"],
                    "title": entry["title"],
                    "updated_at": updated_dt.strftime("%Y-%m-%d"),
                }
            )

        url = (entry.get("website_url") or "").strip().lower()
        if url.startswith("http://"):
            insecure_url_count += 1
            insecure_url_entries.append(
                {"id": entry["id"], "title": entry["title"], "website_url": entry.get("website_url")}
            )

    reused_groups = [
        {"count": len(group), "entries": group}
        for pw, group in password_map.items()
        if pw and len(group) > 1
    ]
    reused_count = sum(g["count"] for g in reused_groups)

    # Calculate weighted overall security score (0-100)
    avg_strength = (
        (strong_count * 100 + moderate_count * 65 + weak_count * 20) / total
    )
    reuse_penalty = (reused_count / total) * 35
    stale_penalty = (stale_count / total) * 10
    overall_score = max(0, min(100, round(avg_strength - reuse_penalty - stale_penalty)))

    if overall_score >= 92:
        grade = "A+"
    elif overall_score >= 85:
        grade = "A"
    elif overall_score >= 75:
        grade = "B"
    elif overall_score >= 60:
        grade = "C"
    elif overall_score >= 45:
        grade = "D"
    else:
        grade = "F"

    uniqueness_score = max(0, round(((total - reused_count) / total) * 100))
    freshness_score = max(0, round(((total - stale_count) / total) * 100))
    https_score = max(0, round(((total - insecure_url_count) / total) * 100))

    return {
        "total_count": total,
        "strong_count": strong_count,
        "moderate_count": moderate_count,
        "weak_count": weak_count,
        "reused_count": reused_count,
        "stale_count": stale_count,
        "insecure_url_count": insecure_url_count,
        "overall_score": overall_score,
        "grade": grade,
        "category_counts": dict(category_counts),
        "weak_entries": weak_entries,
        "reused_groups": reused_groups,
        "stale_entries": stale_entries,
        "insecure_url_entries": insecure_url_entries,
        "radar_metrics": {
            "length": round(sum(length_scores) / total),
            "diversity": round(sum(diversity_scores) / total),
            "uniqueness": uniqueness_score,
            "freshness": freshness_score,
            "https_hygiene": https_score,
        },
    }
