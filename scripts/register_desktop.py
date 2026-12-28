#!/usr/bin/env python3
"""Register this Mac as the first trusted device for a sync email."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from server_setup import (
    discover_server_data_dir,
    load_sync_email,
    remember_server_data_dir,
    remember_setup_token,
)
from vault_sync import VaultSyncError, list_trusted_devices, register_desktop_device


def main() -> int:
    email = (
        (sys.argv[1] if len(sys.argv) > 1 else "")
        or os.environ.get("HAVELOCK_SYNC_EMAIL", "").strip()
        or load_sync_email()
    ).lower()
    if not email:
        print("Usage: register_desktop.py you@example.com", file=sys.stderr)
        return 1

    discovered = discover_server_data_dir()
    if discovered is None:
        data = _ROOT / "data"
        if (data / "server-secrets.json").is_file():
            remember_server_data_dir(data)
            discovered = data
    if discovered is None:
        print("Could not find server-secrets.json. Run ./up.sh or set HAVELOCK_DATA_DIR.", file=sys.stderr)
        return 1

    token = json.loads((discovered / "server-secrets.json").read_text(encoding="utf-8")).get(
        "setupToken", ""
    )
    if not token:
        print("setupToken missing from server-secrets.json", file=sys.stderr)
        return 1
    remember_setup_token(str(token))

    try:
        device = register_desktop_device(email)
    except VaultSyncError as exc:
        print(f"Registration failed: {exc}", file=sys.stderr)
        return 1

    devices = list_trusted_devices(email)
    print(f"Registered {device.get('deviceId')} for {email}")
    print(f"{len(devices)} trusted device(s) on the server.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())