"""Unwrap a legacy vault and rewrite it as hv1. Never overwrite on failure."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from crypto_service import CryptoService, VaultCryptoError
from hv1 import Hv1Error, create_envelope, is_hv1, open_with_password
from models import VaultData
from recovery_key import generate_recovery_codes
from sync_envelope import SyncCryptoError, open_shared_vault


class MigrationError(Exception):
    """Raised when a vault cannot be migrated without data loss."""


def load_json(payload: bytes) -> dict[str, Any]:
    try:
        envelope = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MigrationError("Vault file is not in a supported format.") from exc
    if not isinstance(envelope, dict):
        raise MigrationError("Vault file is not in a supported format.")
    return envelope


def decrypt_legacy_local(payload: bytes, master_password: str) -> dict[str, Any]:
    try:
        plaintext = CryptoService().decrypt(payload, master_password)
        data = VaultData.model_validate_json(plaintext.decode("utf-8"))
    except (VaultCryptoError, ValueError) as exc:
        raise MigrationError(
            "The master password does not open the local vault."
        ) from exc
    return json.loads(data.model_dump_json())


def decrypt_legacy_shared(
    envelope: dict[str, Any], master_password: str
) -> dict[str, Any]:
    try:
        vault, _key = open_shared_vault(envelope, master_password)
    except SyncCryptoError as exc:
        raise MigrationError(
            "The master password does not open the shared vault."
        ) from exc
    return vault


def merge_accounts(
    primary: list[dict[str, Any]], secondary: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Keep both copies when the same login disagrees. Never drop a password."""
    merged: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    seen: dict[str, dict[str, Any]] = {}

    def key_for(account: dict[str, Any]) -> str:
        return str(account.get("id") or "") or (
            f"{str(account.get('service') or '').strip().casefold()}\n"
            f"{str(account.get('username') or '').strip().casefold()}"
        )

    for account in [*primary, *secondary]:
        key = key_for(account)
        current = seen.get(key)
        if current is None:
            seen[key] = account
            merged.append(account)
            continue
        if current.get("password") != account.get("password"):
            conflicts.append({"kept": current, "other": account})
            clone = dict(account)
            clone["id"] = f"{account.get('id') or 'conflict'}-conflict"
            merged.append(clone)
    return merged, conflicts


def migrate_to_hv1(
    master_password: str,
    user_id: str,
    local_payload: bytes | None = None,
    shared_envelope: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[str], list[dict[str, Any]]]:
    sources: list[dict[str, Any]] = []
    if local_payload:
        local = load_json(local_payload)
        if is_hv1(local):
            try:
                vault, _uvk = open_with_password(local, master_password)
            except Hv1Error as exc:
                raise MigrationError(
                    "The master password does not open the local vault."
                ) from exc
            sources.append(vault)
        else:
            sources.append(decrypt_legacy_local(local_payload, master_password))
    if shared_envelope:
        if is_hv1(shared_envelope):
            vault, _uvk = open_with_password(shared_envelope, master_password)
            sources.append(vault)
        else:
            sources.append(decrypt_legacy_shared(shared_envelope, master_password))
    if not sources:
        raise MigrationError("There is no vault to migrate.")

    vault = dict(sources[0])
    conflicts: list[dict[str, Any]] = []
    for extra in sources[1:]:
        accounts, found = merge_accounts(
            list(vault.get("accounts") or []), list(extra.get("accounts") or [])
        )
        vault["accounts"] = accounts
        conflicts.extend(found)
        vault["totpSecret"] = (
            vault.get("totpSecret")
            or extra.get("totpSecret")
            or extra.get("totp_secret")
            or ""
        )
        vault["totp_secret"] = vault["totpSecret"]

    codes = generate_recovery_codes()
    envelope, _uvk = create_envelope(vault, master_password, codes, user_id)
    return envelope, codes, conflicts


def write_backup(path: Path, payload: bytes) -> Path:
    backup = path.with_suffix(path.suffix + ".pre-hv1")
    backup.write_bytes(payload)
    backup.chmod(0o600)
    return backup


def rollback_backup(path: Path) -> None:
    backup = path.with_suffix(path.suffix + ".pre-hv1")
    if not backup.exists():
        raise MigrationError("No pre-hv1 backup is available.")
    path.write_bytes(backup.read_bytes())
    path.chmod(0o600)
