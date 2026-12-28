"""Current local-vault cryptography. These tests lock behaviour before format changes."""

from __future__ import annotations

import json

import pytest

from crypto_service import CryptoService, VaultCryptoError

PAYLOAD = b'{"accounts":[{"password":"stored-locally"}]}'


def test_v3_round_trip_hides_plaintext_and_records_argon2id() -> None:
    crypto = CryptoService()
    blob, recovery = crypto.create_vault(PAYLOAD, "master-password")
    envelope = json.loads(blob)

    assert envelope["version"] == 3
    assert envelope["kdf"] == "argon2id"
    assert envelope["cipher"] == "aes-256-gcm"
    assert b"stored-locally" not in blob
    assert crypto.decrypt(blob, "master-password") == PAYLOAD
    assert crypto.decrypt_with_recovery(blob, recovery) == PAYLOAD


def test_v3_rejects_wrong_password_and_wrong_recovery() -> None:
    crypto = CryptoService()
    blob, _recovery = crypto.create_vault(PAYLOAD, "master-password")

    with pytest.raises(VaultCryptoError):
        crypto.decrypt(blob, "wrong-password")
    with pytest.raises(VaultCryptoError):
        crypto.decrypt_with_recovery(blob, "wrong-recovery-phrase")


def test_v3_rejects_tampered_payload_ciphertext() -> None:
    crypto = CryptoService()
    blob, _recovery = crypto.create_vault(PAYLOAD, "master-password")
    envelope = json.loads(blob)
    ciphertext = envelope["vault_payload"]["ciphertext"]
    flipped = ("A" if ciphertext[0] != "A" else "B") + ciphertext[1:]
    envelope["vault_payload"]["ciphertext"] = flipped

    with pytest.raises(VaultCryptoError):
        crypto.decrypt(json.dumps(envelope).encode("utf-8"), "master-password")


def test_v3_password_reset_keeps_payload_and_recovery() -> None:
    crypto = CryptoService()
    blob, recovery = crypto.create_vault(PAYLOAD, "old-master")
    updated = crypto.reset_master_password(blob, recovery, "new-master")

    assert crypto.decrypt(updated, "new-master") == PAYLOAD
    assert crypto.decrypt_with_recovery(updated, recovery) == PAYLOAD
    with pytest.raises(VaultCryptoError):
        crypto.decrypt(updated, "old-master")


def test_v3_update_changes_payload_without_changing_wrapped_keys() -> None:
    crypto = CryptoService()
    blob, _recovery = crypto.create_vault(PAYLOAD, "master-password")
    before = json.loads(blob)
    updated = crypto.update_vault_payload(blob, "master-password", b'{"accounts":[]}')
    after = json.loads(updated)

    assert after["password_wrapped_key"] == before["password_wrapped_key"]
    assert after["recovery_wrapped_key"] == before["recovery_wrapped_key"]
    assert crypto.decrypt(updated, "master-password") == b'{"accounts":[]}'


def test_blank_master_password_is_rejected() -> None:
    crypto = CryptoService()
    with pytest.raises(VaultCryptoError):
        crypto.create_vault(PAYLOAD, "")
