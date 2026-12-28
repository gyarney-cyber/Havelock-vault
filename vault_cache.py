"""Encrypted hv1 envelope cache for offline sync, matching the iOS VaultCache layout."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from device_store import device_key_path

_SAFE_EMAIL = re.compile(r"[^a-z0-9._+-]+")


def _cache_dir() -> Path:
    return device_key_path().parent


def _file_name(email: str) -> str:
    safe = _SAFE_EMAIL.sub("_", email.strip().lower())
    return f"vault-{safe}.hv1.json"


def save_envelope(email: str, envelope: dict[str, Any]) -> None:
    user_id = email.strip().lower()
    if not user_id:
        return
    directory = _cache_dir()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / _file_name(user_id)
    path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    path.chmod(0o600)
    revision = int(envelope.get("revision") or 0)
    rev_path = directory / f"{_file_name(user_id)}.revision"
    rev_path.write_text(str(revision), encoding="utf-8")
    rev_path.chmod(0o600)


def load_envelope(email: str) -> dict[str, Any] | None:
    user_id = email.strip().lower()
    if not user_id:
        return None
    path = _cache_dir() / _file_name(user_id)
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def cached_revision(email: str) -> int:
    user_id = email.strip().lower()
    if not user_id:
        return 0
    rev_path = _cache_dir() / f"{_file_name(user_id)}.revision"
    if rev_path.exists():
        try:
            return int(rev_path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pass
    envelope = load_envelope(user_id)
    if envelope is None:
        return 0
    return int(envelope.get("revision") or 0)