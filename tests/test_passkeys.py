"""Create, assert, counter, and multi-device use of stored passkeys."""

from __future__ import annotations

import pytest

from models import AccountEntry, WebAuthnCredential
from passkey_service import (
    PasskeyError,
    assert_passkey,
    create_passkey,
    verify_assertion,
)
from vault_store import VaultStore


def test_created_passkey_asserts_and_keeps_counter_zero() -> None:
    credential = create_passkey("example.com", "ada@example.com")
    challenge = b"challenge-one"
    assertion = assert_passkey(credential, challenge, "example.com")
    verify_assertion(credential, challenge, "example.com", assertion)
    assert assertion["signCount"] == 0
    assert credential.sign_count == 0
    again = assert_passkey(credential, b"challenge-two", "example.com")
    assert again["signCount"] == 0


def test_assert_rejects_wrong_site_and_missing_private_key() -> None:
    credential = create_passkey("example.com", "ada@example.com")
    with pytest.raises(PasskeyError):
        assert_passkey(credential, b"challenge", "evil.example")
    public_only = WebAuthnCredential(
        credential_id="cred-1",
        public_key=credential.public_key,
        rp_id="example.com",
    )
    with pytest.raises(PasskeyError):
        assert_passkey(public_only, b"challenge", "example.com")


def test_two_devices_can_assert_the_same_stored_passkey(tmp_path) -> None:
    store = VaultStore(vault_path=tmp_path / "vault.enc")
    store.create("master-password")
    credential = create_passkey("mail.example", "ada@example.com")
    store.add_or_update(
        AccountEntry(
            service="Mail",
            username="ada@example.com",
            password="stored-locally",
            url="https://mail.example",
            webauthn=[credential],
        )
    )

    first = VaultStore(vault_path=tmp_path / "vault.enc")
    first.unlock("master-password")
    second = VaultStore(vault_path=tmp_path / "vault.enc")
    second.unlock("master-password")
    challenge = b"shared-challenge"
    left = assert_passkey(first.data.accounts[0].webauthn[0], challenge, "mail.example")
    right = assert_passkey(
        second.data.accounts[0].webauthn[0], challenge, "mail.example"
    )
    verify_assertion(
        first.data.accounts[0].webauthn[0], challenge, "mail.example", left
    )
    verify_assertion(
        second.data.accounts[0].webauthn[0], challenge, "mail.example", right
    )
    assert left["signCount"] == 0
    assert right["signCount"] == 0
    assert b"BEGIN" not in (tmp_path / "vault.enc").read_bytes()
    assert credential.private_key.encode() not in (tmp_path / "vault.enc").read_bytes()
