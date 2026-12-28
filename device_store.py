"""Local device key storage. Private keys stay on this computer."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from platformdirs import user_data_path

from device_crypto import fingerprint, generate_device_keys

KEYCHAIN_SERVICE = "HAVELOCKVault"
KEYCHAIN_ACCOUNT = "device-keys"


def device_key_path() -> Path:
    return user_data_path("HAVELOCKVault", "HAVELOCK").joinpath("device.json")


def share_state_path() -> Path:
    return device_key_path().with_name("shares.json")


def _use_keychain(path: Path | None) -> bool:
    if path is not None:
        return False
    if os.environ.get("HAVELOCK_USE_KEYCHAIN", "1") == "0":
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    return sys.platform == "darwin"


def _keychain_read() -> dict[str, str] | None:
    try:
        completed = subprocess.run(
            [
                "security",
                "find-generic-password",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                KEYCHAIN_ACCOUNT,
                "-w",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if completed.returncode != 0 or not completed.stdout.strip():
        return None
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _keychain_write(payload: dict[str, str]) -> bool:
    blob = json.dumps(payload)
    subprocess.run(
        [
            "security",
            "delete-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    completed = subprocess.run(
        [
            "security",
            "add-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
            blob,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    return completed.returncode == 0


def _write_file(target: Path, payload: dict[str, str]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    target.chmod(0o600)


def load_or_create_device(path: Path | None = None) -> dict[str, str]:
    target = path or device_key_path()
    if _use_keychain(path):
        stored = _keychain_read()
        if stored and stored.get("signPrivateKey") and stored.get("signPublicKey"):
            stored["fingerprint"] = fingerprint(stored["signPublicKey"])
            return stored
    if target.exists():
        payload = json.loads(target.read_text(encoding="utf-8"))
        if payload.get("signPrivateKey") and payload.get("signPublicKey"):
            payload["fingerprint"] = fingerprint(payload["signPublicKey"])
            if _use_keychain(path):
                _keychain_write(payload)
            return payload
    payload = generate_device_keys()
    payload["deviceName"] = "Desktop"
    payload["platform"] = "desktop"
    payload["fingerprint"] = fingerprint(payload["signPublicKey"])
    if _use_keychain(path) and _keychain_write(payload):
        return payload
    _write_file(target, payload)
    return payload


def save_device(payload: dict[str, str], path: Path | None = None) -> None:
    target = path or device_key_path()
    if _use_keychain(path) and _keychain_write(payload):
        return
    _write_file(target, payload)


def load_share_state(path: Path | None = None) -> dict:
    target = path or share_state_path()
    if not target.exists():
        return {}
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def save_share_state(payload: dict, path: Path | None = None) -> None:
    target = path or share_state_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    target.chmod(0o600)
