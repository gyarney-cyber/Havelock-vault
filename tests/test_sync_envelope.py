"""The Mac app and the browser can open the same sealed vault."""

from __future__ import annotations

import json
import os
import subprocess

from fastapi.testclient import TestClient

import api.main as main
from models import AccountEntry, VaultData
from sync_envelope import (
    create_shared_envelope,
    desktop_to_shared,
    merge_shared_accounts,
    open_shared_vault,
    shared_to_desktop,
)

_NODE_OPEN = r"""
import { webcrypto } from "node:crypto";

const crypto = webcrypto;
const envelope = JSON.parse(process.env.HAVELOCK_ENVELOPE);
const password = process.argv[1];
const bytes = (value) => Uint8Array.from(Buffer.from(value, "base64"));

const baseKey = await crypto.subtle.importKey(
  "raw",
  new TextEncoder().encode(password),
  "PBKDF2",
  false,
  ["deriveKey"]
);
const wrapped = envelope.passwordWrappedKey;
const wrappingKey = await crypto.subtle.deriveKey(
  { name: "PBKDF2", salt: bytes(wrapped.salt), iterations: wrapped.iterations, hash: "SHA-256" },
  baseKey,
  { name: "AES-GCM", length: 256 },
  false,
  ["decrypt"]
);
const rawVaultKey = await crypto.subtle.decrypt(
  { name: "AES-GCM", iv: bytes(wrapped.iv) },
  wrappingKey,
  bytes(wrapped.ciphertext)
);
const vaultKey = await crypto.subtle.importKey("raw", rawVaultKey, "AES-GCM", false, ["decrypt"]);
const plain = await crypto.subtle.decrypt(
  { name: "AES-GCM", iv: bytes(envelope.vaultPayload.iv) },
  vaultKey,
  bytes(envelope.vaultPayload.ciphertext)
);
const vault = JSON.parse(new TextDecoder().decode(plain));
process.stdout.write(vault.accounts[0].service);
"""


def test_newer_login_wins_when_the_same_account_is_saved_on_two_devices() -> None:
    older = {
        "id": "mac-1",
        "service": "T-Mobile",
        "username": "ada@gyarney.com",
        "password": "old",
        "updatedAt": "2026-12-20T00:00:00Z",
    }
    newer = {
        "id": "phone-1",
        "service": "T-Mobile",
        "username": "ada@gyarney.com",
        "password": "new",
        "updatedAt": "2026-12-21T00:00:00Z",
    }
    merged = merge_shared_accounts([older], [newer])
    assert len(merged) == 1
    assert merged[0]["password"] == "new"


def test_browser_can_open_a_vault_sealed_on_the_mac(monkeypatch) -> None:
    vault = desktop_to_shared(
        VaultData(
            accounts=[
                AccountEntry(service="T-Mobile", username="ada@gyarney.com", password="stored-locally")
            ]
        )
    )
    envelope, _recovery, _key = create_shared_envelope(vault, "ada@gyarney.com", "correct-horse-battery")
    monkeypatch.setenv("HAVELOCK_ENVELOPE", json.dumps(envelope))
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", _NODE_OPEN, "correct-horse-battery"],
        capture_output=True,
        text=True,
        timeout=60,
        env=os.environ.copy(),
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "T-Mobile"


def test_shared_vault_round_trips_through_the_api(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SELF_HOSTED", "true")
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    main.initialize_database()
    client = TestClient(main.app)
    vault = {
        "version": 1,
        "accounts": [
            {
                "id": "phone-1",
                "service": "T-Mobile",
                "username": "ada@gyarney.com",
                "password": "stored-locally",
                "url": "https://www.t-mobile.com",
                "uris": ["https://account.t-mobile.com/signin"],
                "notes": "",
                "totpSecret": "",
                "updatedAt": "2026-12-21T00:00:00Z",
            }
        ],
        "totpSecret": "",
        "unlockCredentialId": "",
    }
    envelope, _recovery, _key = create_shared_envelope(vault, "ada@gyarney.com", "correct-horse-battery")
    from tests.signed_client import bootstrap, signed_get, signed_put

    device = bootstrap(client, "ada@gyarney.com")
    stored = signed_put(client, device, "/vaults/ada@gyarney.com", envelope)
    assert stored.status_code == 200, stored.text
    fetched = signed_get(client, device, "/vaults/ada@gyarney.com")
    opened, _vault_key = open_shared_vault(fetched.json(), "correct-horse-battery")
    desktop = shared_to_desktop(opened, VaultData())
    assert desktop.accounts[0].service == "T-Mobile"
    assert desktop.accounts[0].uris == ["https://account.t-mobile.com/signin"]


def test_lock_and_close_apply_to_every_device(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    main.initialize_database()
    client = TestClient(main.app)

    from tests.signed_client import bootstrap, signed_get, signed_headers, signed_post

    device = bootstrap(client, "ada@gyarney.com")
    idle = signed_get(client, device, "/session/ada@gyarney.com")
    assert idle.status_code == 200
    assert idle.json()["revision"] == 0
    assert idle.json()["action"] is None

    locked = signed_post(client, device, "/session/ada@gyarney.com", {"action": "lock"})
    assert locked.status_code == 200
    assert locked.json()["revision"] == 1
    assert locked.json()["action"] == "lock"

    close_body = b'{"action":"close"}'
    close_headers = signed_headers(device, "POST", "/session/ada@gyarney.com", close_body)
    close_headers["Content-Type"] = "text/plain"
    closed = client.post(
        "/session/ada@gyarney.com",
        content=close_body,
        headers=close_headers,
    )
    assert closed.status_code == 200
    assert closed.json()["revision"] == 2
    assert closed.json()["action"] == "close"

    current = signed_get(client, device, "/session/ada@gyarney.com")
    assert current.json()["revision"] == 2
    assert current.json()["action"] == "close"

    rejected = signed_post(client, device, "/session/ada@gyarney.com", {"action": "unlock"})
    assert rejected.status_code == 400


def test_phone_origin_can_call_the_sync_api(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    client = TestClient(main.app)
    response = client.options(
        "/health",
        headers={
            "Origin": "http://10.0.0.174:5173",
            "Access-Control-Request-Method": "PUT",
        },
    )
    assert response.headers.get("access-control-allow-origin") == "http://10.0.0.174:5173"
