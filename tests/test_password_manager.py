"""Tests for the course-required password manager classes."""

from password_manager import PasswordManager


def test_get_level_identifies_password_strength() -> None:
    manager = PasswordManager()

    assert manager.get_level("abcdef") == 0
    assert manager.get_level("123456") == 0
    assert manager.get_level("abc123") == 1
    assert manager.get_level("abc123!") == 2


def test_set_password_accepts_first_valid_password() -> None:
    manager = PasswordManager()

    assert manager.set_password("abcdef") is True
    assert manager.get_password() == "abcdef"


def test_set_password_rejects_short_passwords() -> None:
    manager = PasswordManager("abc123")

    assert manager.set_password("a1!") is False
    assert manager.get_password() == "abc123"


def test_set_password_requires_higher_level_until_highest_level() -> None:
    manager = PasswordManager("abcdef")

    assert manager.set_password("abc123") is True
    assert manager.get_password() == "abc123"
    assert manager.set_password("xyz789") is False
    assert manager.get_password() == "abc123"
    assert manager.set_password("xyz789!") is True
    assert manager.get_password() == "xyz789!"


def test_set_password_allows_highest_level_rotation() -> None:
    manager = PasswordManager("abc123!")

    assert manager.set_password("xyz789?") is True
    assert manager.get_password() == "xyz789?"
    assert manager.set_password("letters") is False
    assert manager.get_password() == "xyz789?"
