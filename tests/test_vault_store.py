"""Tests for encrypted vault persistence."""

import pytest

from crypto_service import VaultCryptoError
from models import AccountEntry
from vault_store import VaultStore


def test_vault_store_round_trip(tmp_path) -> None:
    vault_path = tmp_path / "vault.enc"
    store = VaultStore(vault_path=vault_path)
    _, recovery_key = store.create("master-password")

    account = AccountEntry(
        service="Email",
        username="zara@example.com",
        password="abc123!",
        notes="Primary email account",
    )
    store.add_or_update(account)

    reloaded_store = VaultStore(vault_path=vault_path)
    reloaded_store.unlock("master-password")

    assert recovery_key
    assert len(reloaded_store.data.accounts) == 1
    assert reloaded_store.data.accounts[0].service == "Email"
    assert reloaded_store.data.accounts[0].password == "abc123!"
    assert b"abc123!" not in vault_path.read_bytes()
    assert vault_path.stat().st_mode & 0o777 == 0o600


def test_vault_store_rejects_wrong_master_password(tmp_path) -> None:
    vault_path = tmp_path / "vault.enc"
    store = VaultStore(vault_path=vault_path)
    store.create("correct-password")

    locked_store = VaultStore(vault_path=vault_path)

    with pytest.raises(VaultCryptoError):
        locked_store.unlock("wrong-password")


def test_vault_store_deletes_account(tmp_path) -> None:
    vault_path = tmp_path / "vault.enc"
    store = VaultStore(vault_path=vault_path)
    store.create("master-password")
    account = AccountEntry(
        service="Bank",
        username="zara",
        password="Bank123!",
    )
    store.add_or_update(account)

    assert store.delete(account.id) is True
    assert store.data.accounts == []


def test_vault_store_resets_master_password_with_recovery_key(tmp_path) -> None:
    vault_path = tmp_path / "vault.enc"
    store = VaultStore(vault_path=vault_path)
    _, recovery_key = store.create("old-master-password")
    account = AccountEntry(
        service="Email",
        username="owner@example.com",
        password="Secret123!",
    )
    store.add_or_update(account)

    reset_store = VaultStore(vault_path=vault_path)
    reset_store.reset_master_password(recovery_key, "new-master-password")

    unlocked_store = VaultStore(vault_path=vault_path)
    unlocked_store.unlock("new-master-password")

    assert unlocked_store.data.accounts[0].password == "Secret123!"

    with pytest.raises(VaultCryptoError):
        unlocked_store.unlock("old-master-password")


def test_vault_store_rejects_wrong_recovery_key(tmp_path) -> None:
    vault_path = tmp_path / "vault.enc"
    store = VaultStore(vault_path=vault_path)
    store.create("master-password")

    reset_store = VaultStore(vault_path=vault_path)

    with pytest.raises(VaultCryptoError):
        reset_store.reset_master_password("wrong-recovery-key", "new-password")
