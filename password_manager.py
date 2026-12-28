"""Password policy classes required by the course project."""

from __future__ import annotations


class BasePasswordManager:
    """Track password history and validate the current password."""

    def __init__(self, initial_password: str | None = None) -> None:
        self.old_passwords: list[str] = []
        if initial_password is not None:
            self.old_passwords.append(initial_password)

    def get_password(self) -> str:
        """Return the user's current password."""
        if not self.old_passwords:
            return ""
        return self.old_passwords[-1]

    def is_correct(self, password: str) -> bool:
        """Return whether the supplied password matches the current password."""
        return password == self.get_password()


class PasswordManager(BasePasswordManager):
    """Apply project password-strength rules before changing passwords."""

    MIN_PASSWORD_LENGTH = 6
    HIGHEST_LEVEL = 2

    def set_password(self, password: str) -> bool:
        """Set a new password when it satisfies the project rules."""
        if not isinstance(password, str) or len(password) < self.MIN_PASSWORD_LENGTH:
            return False

        current_password = self.get_password()
        if not current_password:
            self.old_passwords.append(password)
            return True

        current_level = self.get_level()
        new_level = self.get_level(password)

        can_upgrade = new_level > current_level
        can_rotate_highest = (
            current_level == self.HIGHEST_LEVEL and new_level == self.HIGHEST_LEVEL
        )

        if can_upgrade or can_rotate_highest:
            self.old_passwords.append(password)
            return True
        return False

    def get_level(self, password: str | None = None) -> int:
        """Return the security level for the current or supplied password."""
        value = self.get_password() if password is None else password
        if not isinstance(value, str) or value == "":
            return 0

        has_alpha = any(character.isalpha() for character in value)
        has_digit = any(character.isdigit() for character in value)
        has_special = any(not character.isalnum() for character in value)

        if has_alpha and has_digit and has_special:
            return 2
        if has_alpha and has_digit:
            return 1
        return 0
