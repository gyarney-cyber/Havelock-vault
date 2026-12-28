"""Recovery still opens the vault after unlock TOTP and passkeys are removed."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from api import main
from hv1 import create_envelope
from models import AccountEntry
from recovery_key import generate_recovery_codes
from tests.signed_client import bootstrap, signed_get, signed_post
from vault_store import VaultStore


def test_recovery_reset_works_when_legacy_unlock_totp_is_present(tmp_path) -> None:
    vault_path = tmp_path / "vault.enc"
    store = VaultStore(vault_path=vault_path)
    _, recovery_codes = store.create("old-master-password")
    store.add_or_update(
        AccountEntry(
            service="Mail", username="ada@example.com", password="stored-locally"
        )
    )
    store.data.totp_secret = "LEGACYUNLOCKSECRET"
    store.save()

    reset = VaultStore(vault_path=vault_path)
    first_code = recovery_codes.splitlines()[0]
    reset.reset_master_password(first_code, "new-master-password")

    opened = VaultStore(vault_path=vault_path)
    opened.unlock("new-master-password")
    assert opened.data.accounts[0].password == "stored-locally"
    assert opened.data.totp_secret == ""
    payload = json.loads(vault_path.read_text())
    assert payload["format"] == "hv1"


def test_unlock_does_not_require_a_vault_totp_or_passkey(tmp_path) -> None:
    vault_path = tmp_path / "vault.enc"
    envelope, _uvk = create_envelope(
        {
            "accounts": [
                {
                    "id": "mail-1",
                    "service": "Mail",
                    "username": "ada@example.com",
                    "password": "stored-locally",
                }
            ],
            "totpSecret": "SHOULDNOTGATE",
            "unlockCredentialId": "legacy-passkey",
        },
        "master-password",
        generate_recovery_codes(2),
        "ada@example.com",
    )
    vault_path.write_text(json.dumps(envelope), encoding="utf-8")

    opened = VaultStore(vault_path=vault_path)
    opened.unlock("master-password")
    assert opened.data.accounts[0].password == "stored-locally"
    assert opened.data.totp_secret == ""


def test_device_list_and_revoke_require_a_trusted_signature(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("SELF_HOSTED", "true")
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    main.initialize_database()
    client = TestClient(main.app)
    desktop = bootstrap(client, "ada@example.com")

    denied = client.get("/devices", params={"email": "ada@example.com"})
    assert denied.status_code == 401

    listed = signed_get(client, desktop, "/devices?email=ada@example.com")
    assert listed.status_code == 200
    assert listed.json()["devices"][0]["deviceId"] == desktop["deviceId"]

    self_revoke = signed_post(
        client,
        desktop,
        f"/devices/{desktop['deviceId']}/revoke?email=ada@example.com",
    )
    assert self_revoke.status_code == 400
