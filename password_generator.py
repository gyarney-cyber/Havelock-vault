"""Generate strong random passwords for new vault entries."""

from __future__ import annotations

import secrets
import string


def generate_password(length: int = 16) -> str:
    """Generate an alphanumeric password with special characters."""
    if length < 6:
        raise ValueError("Generated passwords must be at least 6 characters long.")

    alphabet = string.ascii_letters + string.digits + string.punctuation
    required_characters = [
        secrets.choice(string.ascii_letters),
        secrets.choice(string.digits),
        secrets.choice(string.punctuation),
    ]
    remaining = [secrets.choice(alphabet) for _ in range(length - 3)]
    characters = required_characters + remaining
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)
