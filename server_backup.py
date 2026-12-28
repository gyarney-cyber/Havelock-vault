"""Encrypted backups of the server ciphertext database."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from server_setup import backup_dir, database_path, load_or_create_secrets

FORMAT = "hv-backup-1"


class BackupError(Exception):
    """Raised when a server backup cannot be created or restored."""


def _backup_key(secret: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"havelock-server-backup",
        info=b"hv-backup-1",
    ).derive(secret.encode("utf-8"))


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


def snapshot_database(source: Path | None = None) -> Path:
    """Copy the live SQLite file before an upgrade or restore."""
    database = source or database_path()
    if not database.exists():
        raise BackupError("The server database does not exist yet.")
    backup_dir().mkdir(parents=True, exist_ok=True)
    target = backup_dir() / f"snapshot-{_stamp()}.sqlite3"
    shutil.copy2(database, target)
    target.chmod(0o600)
    return target


def create_encrypted_backup(
    secret: str | None = None,
    source: Path | None = None,
) -> Path:
    database = source or database_path()
    if not database.exists():
        raise BackupError("The server database does not exist yet.")
    key_secret = secret or load_or_create_secrets()["backupKey"]
    created = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    nonce = os.urandom(12)
    plaintext = database.read_bytes()
    associated = f"{FORMAT}|{created}".encode()
    ciphertext = AESGCM(_backup_key(key_secret)).encrypt(nonce, plaintext, associated)
    payload = {
        "format": FORMAT,
        "createdAt": created,
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
    }
    backup_dir().mkdir(parents=True, exist_ok=True)
    path = backup_dir() / f"havelock-{_stamp()}.hvbackup"
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)
    return path


def restore_encrypted_backup(
    backup_path: Path,
    secret: str | None = None,
    destination: Path | None = None,
) -> Path:
    try:
        payload = json.loads(backup_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BackupError("The backup file could not be read.") from exc
    if payload.get("format") != FORMAT:
        raise BackupError("The backup file is not an hv-backup-1 archive.")
    key_secret = secret or load_or_create_secrets()["backupKey"]
    associated = f"{FORMAT}|{payload.get('createdAt', '')}".encode()
    try:
        plaintext = AESGCM(_backup_key(key_secret)).decrypt(
            bytes.fromhex(str(payload["nonce"])),
            bytes.fromhex(str(payload["ciphertext"])),
            associated,
        )
    except Exception as exc:
        raise BackupError(
            "The backup key is wrong or the archive was tampered with."
        ) from exc
    target = destination or database_path()
    if target.exists():
        snapshot_database(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(plaintext)
    target.chmod(0o600)
    _assert_sqlite(target)
    return target


def latest_backup() -> Path | None:
    files = sorted(backup_dir().glob("*.hvbackup"))
    return files[-1] if files else None


def backup_status() -> dict[str, Any]:
    latest = latest_backup()
    return {
        "latestBackup": latest.name if latest else None,
        "backupCount": len(list(backup_dir().glob("*.hvbackup")))
        if backup_dir().exists()
        else 0,
        "databaseExists": database_path().exists(),
    }


def _assert_sqlite(path: Path) -> None:
    try:
        connection = sqlite3.connect(path)
        connection.execute("SELECT name FROM sqlite_master LIMIT 1")
        connection.close()
    except sqlite3.Error as exc:
        raise BackupError("The restored file is not a SQLite database.") from exc
