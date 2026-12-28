"""Email aliases stored inside the encrypted vault.

HAVELOCK generates a plus-address from an address the user already owns.
The alias is saved with the login. No mailbox provider receives the vault key.
"""

from __future__ import annotations


def plus_alias(base_email: str, label: str) -> str:
    """Return local+label@domain. The label is the site name, not a secret."""
    email = base_email.strip().lower()
    site = "".join(character for character in label.lower() if character.isalnum())
    if "@" not in email or not site:
        raise ValueError("An alias needs an email address and a site label.")
    local, domain = email.split("@", 1)
    local = local.split("+", 1)[0]
    return f"{local}+{site}@{domain}"
