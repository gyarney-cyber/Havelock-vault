"""Web-compatible vault envelopes so the Mac app and browser share one vault.

The browser seals the vault with PBKDF2-SHA-256 and AES-GCM. This module speaks that
format. The local Mac vault file stays in its own format.
"""

from __future__ import annotations

import base64
import json
import secrets
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from models import AccountEntry, VaultData
from recovery_key import generate_recovery_key

ITERATIONS = 310_000


class SyncCryptoError(Exception):
    """Raised when a shared vault envelope cannot be opened."""


def create_shared_envelope(
    vault: dict[str, Any], user_id: str, master_password: str
) -> tuple[dict[str, Any], str, bytes]:
    """Seal a vault for the sync service. Returns the envelope, recovery phrase, and vault key."""
    vault_key = secrets.token_bytes(32)
    recovery = generate_recovery_key()
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    envelope = {
        "version": 1,
        "userId": user_id,
        "passwordWrappedKey": _wrap_key(vault_key, master_password),
        "recoveryWrappedKey": _wrap_key(vault_key, recovery),
        "vaultPayload": _encrypt(
            vault_key, json.dumps(vault, separators=(",", ":")).encode("utf-8")
        ),
        "revision": 1,
        "updatedAt": now,
    }
    return envelope, recovery, vault_key


def open_shared_vault(
    envelope: dict[str, Any], master_password: str
) -> tuple[dict[str, Any], bytes]:
    """Open a shared envelope with the master password. Returns the vault JSON and vault key."""
    try:
        vault_key = _unwrap_key(envelope["passwordWrappedKey"], master_password)
        payload = envelope["vaultPayload"]
        plaintext = AESGCM(vault_key).decrypt(
            _b64decode(payload["iv"]), _b64decode(payload["ciphertext"]), None
        )
        return json.loads(plaintext.decode("utf-8")), vault_key
    except SyncCryptoError:
        raise
    except Exception as exc:
        raise SyncCryptoError(
            "The master password does not open the shared vault."
        ) from exc


def reseal_shared_vault(
    envelope: dict[str, Any], vault_key: bytes, vault: dict[str, Any]
) -> dict[str, Any]:
    """Replace the sealed accounts and bump the revision. Wrapped keys stay the same."""
    updated = dict(envelope)
    updated["vaultPayload"] = _encrypt(
        vault_key, json.dumps(vault, separators=(",", ":")).encode("utf-8")
    )
    updated["revision"] = int(envelope.get("revision") or 0) + 1
    updated["updatedAt"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return updated


def desktop_to_shared(
    data: VaultData, preserved: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Map the Mac vault into the JSON shape the browser stores."""
    shared = dict(preserved or {})
    shared["version"] = 1
    shared["accounts"] = [_account_to_shared(account) for account in data.accounts]
    shared["tombstones"] = list(data.tombstones)
    shared["totpSecret"] = data.totp_secret
    shared["unlockCredentialId"] = str(shared.get("unlockCredentialId") or "")
    return shared


def shared_to_desktop(shared: dict[str, Any], current: VaultData) -> VaultData:
    """Map a shared vault onto the Mac vault, keeping Mac-only fields when the login matches."""
    current_by_id = {account.id: account for account in current.accounts}
    current_by_login = {
        _login_key(account.service, account.username): account
        for account in current.accounts
    }
    accounts: list[AccountEntry] = []
    for raw in shared.get("accounts") or []:
        if not isinstance(raw, dict):
            continue
        previous = current_by_id.get(str(raw.get("id") or ""))
        if previous is None:
            previous = current_by_login.get(
                _login_key(
                    str(raw.get("service") or ""), str(raw.get("username") or "")
                )
            )
        accounts.append(_account_from_shared(raw, previous))
    return current.model_copy(
        update={
            "accounts": accounts,
            "totp_secret": str(shared.get("totpSecret") or current.totp_secret or ""),
            "tombstones": list(shared.get("tombstones") or current.tombstones),
        }
    )


def merge_shared_accounts(
    left: list[dict[str, Any]], right: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Keep the newer copy of each login. Identity is the id, then service plus username."""
    chosen: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for account in [*left, *right]:
        key = str(account.get("id") or "") or _login_key(
            str(account.get("service") or ""), str(account.get("username") or "")
        )
        login = _login_key(
            str(account.get("service") or ""), str(account.get("username") or "")
        )
        existing_key = (
            key
            if key in chosen
            else next(
                (
                    item
                    for item, saved in chosen.items()
                    if _login_key(
                        str(saved.get("service") or ""),
                        str(saved.get("username") or ""),
                    )
                    == login
                ),
                "",
            )
        )
        target = existing_key or key
        if target not in chosen:
            order.append(target)
            chosen[target] = account
            continue
        if _stamp(account.get("updatedAt")) >= _stamp(chosen[target].get("updatedAt")):
            chosen[target] = account
    return [chosen[key] for key in order]


def _account_to_shared(account: AccountEntry) -> dict[str, Any]:
    updated = (
        account.updated_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    )
    return {
        "id": account.id,
        "service": account.service,
        "username": account.username,
        "password": account.password,
        "url": account.url,
        "uris": list(account.uris),
        "notes": account.notes,
        "totpSecret": account.totp_secret,
        "webauthn": [item.model_dump() for item in account.webauthn],
        "updatedAt": updated,
    }


def _account_from_shared(
    raw: dict[str, Any], previous: AccountEntry | None
) -> AccountEntry:
    base = previous.model_dump() if previous else {}
    updated = _parse_time(raw.get("updatedAt"))
    base.update(
        {
            "id": str(raw.get("id") or base.get("id") or ""),
            "service": str(raw.get("service") or ""),
            "username": str(raw.get("username") or ""),
            "password": str(raw.get("password") or ""),
            "url": str(raw.get("url") or ""),
            "uris": [str(item) for item in raw.get("uris") or []],
            "notes": str(raw.get("notes") or ""),
            "totp_secret": str(raw.get("totpSecret") or ""),
            "webauthn": raw.get("webauthn") or [],
            "updated_at": updated,
        }
    )
    return AccountEntry.model_validate(base)


def _login_key(service: str, username: str) -> str:
    return f"{service.strip().casefold()}\n{username.strip().casefold()}"


def _stamp(value: Any) -> float:
    try:
        return _parse_time(value).timestamp()
    except (TypeError, ValueError):
        return 0.0


def _parse_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _wrap_key(vault_key: bytes, secret: str) -> dict[str, Any]:
    salt = secrets.token_bytes(16)
    wrapping = _derive(secret, salt, ITERATIONS)
    encrypted = _encrypt(wrapping, vault_key)
    return {
        "salt": _b64encode(salt),
        "iv": encrypted["iv"],
        "ciphertext": encrypted["ciphertext"],
        "iterations": ITERATIONS,
        "kdf": "PBKDF2-SHA-256",
    }


def _unwrap_key(wrapped: dict[str, Any], secret: str) -> bytes:
    try:
        salt = _b64decode(str(wrapped["salt"]))
        iterations = int(wrapped["iterations"])
        wrapping = _derive(secret, salt, iterations)
        return AESGCM(wrapping).decrypt(
            _b64decode(str(wrapped["iv"])), _b64decode(str(wrapped["ciphertext"])), None
        )
    except Exception as exc:
        raise SyncCryptoError(
            "The master password does not open the shared vault."
        ) from exc


def _encrypt(key: bytes, plaintext: bytes) -> dict[str, str]:
    iv = secrets.token_bytes(12)
    token = AESGCM(key).encrypt(iv, plaintext, None)
    return {"iv": _b64encode(iv), "ciphertext": _b64encode(token)}


def _derive(secret: str, salt: bytes, iterations: int) -> bytes:
    if not secret:
        raise SyncCryptoError("Master password cannot be blank.")
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations
    ).derive(secret.encode("utf-8"))


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64decode(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"))
