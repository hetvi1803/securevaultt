"""Cryptographically secure random password generator service."""

from __future__ import annotations

import secrets
import string

AMBIGUOUS_CHARS = set("0O1lI|`'\"")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/\\"


def generate_password(
    length: int = 16,
    include_upper: bool = True,
    include_lower: bool = True,
    include_digits: bool = True,
    include_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically random password using Python's `secrets` module."""
    try:
        length = int(length)
    except (TypeError, ValueError) as exc:
        raise ValueError("Password length must be an integer.") from exc

    if length < 8 or length > 64:
        raise ValueError("Password length must be between 8 and 64 characters.")

    pools: list[str] = []
    for enabled, chars in (
        (include_upper, string.ascii_uppercase),
        (include_lower, string.ascii_lowercase),
        (include_digits, string.digits),
        (include_symbols, SYMBOLS),
    ):
        if enabled:
            filtered = (
                "".join(c for c in chars if c not in AMBIGUOUS_CHARS)
                if exclude_ambiguous
                else chars
            )
            if filtered:
                pools.append(filtered)

    if not pools:
        raise ValueError("Select at least one character type to generate a password.")

    combined_pool = "".join(pools)

    # Guarantee at least one character from each enabled pool
    chars_out = [secrets.choice(pool) for pool in pools]
    while len(chars_out) < length:
        chars_out.append(secrets.choice(combined_pool))

    # Shuffle securely with SystemRandom
    secrets.SystemRandom().shuffle(chars_out)
    return "".join(chars_out[:length])
