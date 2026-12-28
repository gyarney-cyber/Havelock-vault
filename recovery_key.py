"""Recovery key generation for HAVELOCK Vault."""

from __future__ import annotations

import secrets

RECOVERY_WORDS = [
    "anchor",
    "bamboo",
    "canyon",
    "delta",
    "ember",
    "forest",
    "galaxy",
    "harbor",
    "island",
    "jungle",
    "kitten",
    "lantern",
    "meteor",
    "nectar",
    "oasis",
    "pebble",
    "quartz",
    "river",
    "summit",
    "thunder",
    "uplift",
    "velvet",
    "willow",
    "zephyr",
    "apricot",
    "beacon",
    "copper",
    "dawn",
    "evergreen",
    "falcon",
    "glacier",
    "hazel",
]


def generate_recovery_key(word_count: int = 6) -> str:
    """Return a hyphen-separated recovery phrase shown once at vault setup."""
    words = [secrets.choice(RECOVERY_WORDS) for _ in range(word_count)]
    return "-".join(words)


CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def generate_recovery_code() -> str:
    """Return one 128-bit recovery code in Crockford base32 groups."""
    value = int.from_bytes(secrets.token_bytes(16), "big")
    chars = []
    for _ in range(26):
        chars.append(CROCKFORD[value & 31])
        value >>= 5
    raw = "".join(reversed(chars))
    return "-".join(raw[index : index + 4] for index in range(0, 26, 4))


def generate_recovery_codes(count: int = 8) -> list[str]:
    """Return one-time recovery codes. Any unused code can unwrap the vault key."""
    return [generate_recovery_code() for _ in range(count)]


def normalize_recovery_code(value: str) -> str:
    compact = "".join(character for character in value.upper() if character.isalnum())
    compact = compact.replace("O", "0").replace("I", "1").replace("L", "1")
    return "-".join(compact[index : index + 4] for index in range(0, len(compact), 4))
