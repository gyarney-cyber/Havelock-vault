"""Sync merge keeps deletions, conflicts, and rejects rolled-back revisions."""

from __future__ import annotations

import pytest

from models import AccountEntry
from vault_merge import SyncRollbackError, merge_vaults, reject_rollback
from vault_store import VaultStore


def test_tombstone_stops_a_deleted_login_from_coming_back() -> None:
    kept = {
        "id": "acct-1",
        "service": "Mail",
        "username": "ada@example.com",
        "password": "stored-locally",
        "updatedAt": "2026-12-20T00:00:00Z",
    }
    merged = merge_vaults(
        {"accounts": [], "tombstones": [{"id": "acct-1", "deleted": True}]},
        {"accounts": [kept], "tombstones": []},
    )
    assert merged["accounts"] == []
    assert merged["tombstones"][0]["id"] == "acct-1"


def test_conflict_keeps_both_passwords() -> None:
    local = {
        "id": "acct-1",
        "service": "Mail",
        "username": "ada@example.com",
        "password": "local-secret",
        "updatedAt": "2026-12-21T00:00:00Z",
    }
    remote = {
        "id": "acct-1",
        "service": "Mail",
        "username": "ada@example.com",
        "password": "remote-secret",
        "updatedAt": "2026-12-22T00:00:00Z",
    }
    merged = merge_vaults({"accounts": [local]}, {"accounts": [remote]})
    passwords = {account["password"] for account in merged["accounts"]}
    assert passwords == {"local-secret", "remote-secret"}
    assert any(
        str(account["service"]).endswith("(conflict)") for account in merged["accounts"]
    )


def test_rollback_revision_is_rejected() -> None:
    with pytest.raises(SyncRollbackError):
        reject_rollback(2, 5)


def test_deleted_item_is_saved_as_a_tombstone(tmp_path) -> None:
    store = VaultStore(vault_path=tmp_path / "vault.enc")
    store.create("master-password")
    account = AccountEntry(
        service="Mail", username="ada@example.com", password="stored-locally"
    )
    store.add_or_update(account)
    assert store.delete(account.id) is True
    reopened = VaultStore(vault_path=tmp_path / "vault.enc")
    reopened.unlock("master-password")
    assert reopened.data.accounts == []
    assert reopened.data.tombstones[0]["id"] == account.id
