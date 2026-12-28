"""Tests for recovery key generation."""

from recovery_key import generate_recovery_key


def test_generate_recovery_key_returns_hyphenated_phrase() -> None:
    phrase = generate_recovery_key()

    parts = phrase.split("-")
    assert len(parts) == 6
    assert all(part.isalpha() for part in parts)
