"""HV-SPEC-1 envelope, migration, and hostile cases."""

from __future__ import annotations

import json

import pytest

from crypto_service import CryptoService
from hv1 import Hv1Error, create_envelope, open_with_password, open_with_recovery
from migrate_vault import MigrationError, migrate_to_hv1, rollback_backup
from models import AccountEntry, VaultData
from recovery_key import generate_recovery_codes
from vault_store import VaultStore

VAULT = {
    "accounts": [
        {
            "id": "acct-1",
            "service": "Mail",
            "username": "ada@example.com",
            "password": "stored-locally",
            "url": "",
            "uris": [],
            "notes": "",
            "totpSecret": "",
            "updatedAt": "2026-12-20T00:00:00Z",
        }
    ],
    "totpSecret": "",
    "unlockCredentialId": "",
}


def test_hv1_round_trip_hides_plaintext() -> None:
    codes = generate_recovery_codes(2)
    envelope, _uvk = create_envelope(VAULT, "master-password", codes, "ada@example.com")
    opened, _key = open_with_password(envelope, "master-password")

    assert envelope["format"] == "hv1"
    assert opened["accounts"][0]["password"] == "stored-locally"
    assert "stored-locally" not in json.dumps(envelope)
    recovered, _key = open_with_recovery(envelope, codes[1])
    assert recovered["accounts"][0]["service"] == "Mail"


def test_hv1_rejects_wrong_password_and_tampered_item() -> None:
    codes = generate_recovery_codes(1)
    envelope, _uvk = create_envelope(VAULT, "master-password", codes, "ada@example.com")
    with pytest.raises(Hv1Error):
        open_with_password(envelope, "wrong-password")

    tampered = json.loads(json.dumps(envelope))
    ciphertext = tampered["items"][0]["ciphertext"]
    tampered["items"][0]["ciphertext"] = (
        "A" if ciphertext[0] != "A" else "B"
    ) + ciphertext[1:]
    with pytest.raises(Hv1Error):
        open_with_password(tampered, "master-password")


def test_hv1_rejects_item_aad_swap() -> None:
    codes = generate_recovery_codes(1)
    envelope, _uvk = create_envelope(VAULT, "master-password", codes, "ada@example.com")
    envelope["items"][0]["revision"] = 99
    with pytest.raises(Hv1Error):
        open_with_password(envelope, "master-password")


def test_legacy_desktop_vault_migrates_without_losing_the_password(tmp_path) -> None:
    vault_path = tmp_path / "vault.enc"
    legacy = CryptoService().create_vault(
        VaultData(
            accounts=[
                AccountEntry(
                    service="Mail",
                    username="ada@example.com",
                    password="stored-locally",
                )
            ]
        )
        .model_dump_json()
        .encode("utf-8"),
        "master-password",
    )[0]
    vault_path.write_bytes(legacy)

    store = VaultStore(vault_path=vault_path)
    store.unlock("master-password")

    assert store.data.accounts[0].password == "stored-locally"
    assert json.loads(vault_path.read_text())["format"] == "hv1"
    assert store.migrated_recovery_codes
    store.rollback_migration()
    assert vault_path.read_bytes() == legacy


def test_migration_stops_when_the_password_cannot_unwrap(tmp_path) -> None:
    vault_path = tmp_path / "vault.enc"
    store = VaultStore(vault_path=vault_path)
    store.create("master-password")
    original = vault_path.read_bytes()

    with pytest.raises(MigrationError):
        migrate_to_hv1("wrong-password", "ada@example.com", local_payload=original)
    assert vault_path.read_bytes() == original


def test_rollback_requires_a_backup(tmp_path) -> None:
    with pytest.raises(MigrationError):
        rollback_backup(tmp_path / "missing.enc")
