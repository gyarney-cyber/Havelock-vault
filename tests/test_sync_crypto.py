"""Current shared-envelope cryptography used by desktop sync, web, and the extension."""

from __future__ import annotations

import pytest

from sync_envelope import (
    SyncCryptoError,
    create_shared_envelope,
    merge_shared_accounts,
    open_shared_vault,
    reseal_shared_vault,
)

VAULT = {
    "version": 1,
    "accounts": [
        {
            "id": "acct-1",
            "service": "Mail",
            "username": "ada@example.com",
            "password": "stored-locally",
            "updatedAt": "2026-12-20T00:00:00Z",
        }
    ],
    "totpSecret": "",
    "unlockCredentialId": "",
}


def test_shared_envelope_round_trip_hides_plaintext() -> None:
    envelope, recovery, vault_key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    opened, opened_key = open_shared_vault(envelope, "master-password")

    assert opened["accounts"][0]["password"] == "stored-locally"
    assert opened_key == vault_key
    assert recovery
    assert "stored-locally" not in str(envelope)
    assert envelope["passwordWrappedKey"]["kdf"] == "PBKDF2-SHA-256"
    assert envelope["passwordWrappedKey"]["iterations"] == 310_000


def test_shared_envelope_rejects_wrong_password() -> None:
    envelope, _recovery, _key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    with pytest.raises(SyncCryptoError):
        open_shared_vault(envelope, "wrong-password")


def test_shared_envelope_rejects_tampered_ciphertext() -> None:
    envelope, _recovery, _key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    ciphertext = envelope["vaultPayload"]["ciphertext"]
    envelope["vaultPayload"]["ciphertext"] = (
        "A" if ciphertext[0] != "A" else "B"
    ) + ciphertext[1:]

    with pytest.raises(SyncCryptoError):
        open_shared_vault(envelope, "master-password")


def test_reseal_increments_revision_and_keeps_wrapped_keys() -> None:
    envelope, _recovery, vault_key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    updated_vault = dict(VAULT)
    updated_vault["accounts"] = []
    resealed = reseal_shared_vault(envelope, vault_key, updated_vault)

    assert resealed["revision"] == envelope["revision"] + 1
    assert resealed["passwordWrappedKey"] == envelope["passwordWrappedKey"]
    opened, _key = open_shared_vault(resealed, "master-password")
    assert opened["accounts"] == []


def test_merge_currently_restores_a_login_missing_from_one_side() -> None:
    """A missing login is restored only when no tombstone exists."""
    kept = {
        "id": "acct-1",
        "service": "Mail",
        "username": "ada@example.com",
        "password": "stored-locally",
        "updatedAt": "2026-12-20T00:00:00Z",
    }
    merged = merge_shared_accounts([], [kept])
    assert merged == [kept]
