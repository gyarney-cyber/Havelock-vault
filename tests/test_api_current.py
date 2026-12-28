"""Sync API behaviour after device signatures became mandatory."""

from __future__ import annotations

from fastapi.testclient import TestClient

from api import main
from sync_envelope import create_shared_envelope
from tests.signed_client import bootstrap, signed_get, signed_post, signed_put

VAULT = {
    "version": 1,
    "accounts": [],
    "totpSecret": "",
    "unlockCredentialId": "",
}


def _client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setenv("SELF_HOSTED", "true")
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    main.initialize_database()
    return TestClient(main.app)


def test_unauthenticated_download_is_rejected(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    envelope, _recovery, _key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    device = bootstrap(client, "ada@example.com")
    stored = signed_put(client, device, "/vaults/ada@example.com", envelope)
    assert stored.status_code == 200, stored.text

    fetched = client.get("/vaults/ada@example.com")
    assert fetched.status_code == 401


def test_equal_revision_rejects_different_ciphertext(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    device = bootstrap(client, "ada@example.com")
    first, _recovery, vault_key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    assert (
        signed_put(client, device, "/vaults/ada@example.com", first).status_code == 200
    )

    replacement = dict(first)
    replacement["updatedAt"] = "2026-12-27T00:00:00Z"
    overwritten = signed_put(client, device, "/vaults/ada@example.com", replacement)
    assert overwritten.status_code == 409
    assert (
        signed_get(client, device, "/vaults/ada@example.com").json()["updatedAt"]
        == first["updatedAt"]
    )
    assert vault_key


def test_equal_revision_accepts_an_identical_retry(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    device = bootstrap(client, "ada@example.com")
    first, _recovery, _key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    assert (
        signed_put(client, device, "/vaults/ada@example.com", first).status_code == 200
    )
    retry = signed_put(client, device, "/vaults/ada@example.com", first)
    assert retry.status_code == 200


def test_older_revision_is_rejected(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    device = bootstrap(client, "ada@example.com")
    envelope, _recovery, _key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    envelope["revision"] = 2
    assert (
        signed_put(client, device, "/vaults/ada@example.com", envelope).status_code
        == 200
    )

    older = dict(envelope)
    older["revision"] = 1
    rejected = signed_put(client, device, "/vaults/ada@example.com", older)
    assert rejected.status_code == 409


def test_unauthenticated_session_lock_is_rejected(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    locked = client.post("/session/ada@example.com", json={"action": "lock"})
    assert locked.status_code == 401


def test_signed_session_lock_is_accepted(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    device = bootstrap(client, "ada@example.com")
    locked = signed_post(client, device, "/session/ada@example.com", {"action": "lock"})
    assert locked.status_code == 200
    assert locked.json()["action"] == "lock"


def test_cloud_mode_download_requires_a_device_not_a_payment(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("SELF_HOSTED", "false")
    monkeypatch.setenv("DEPLOYMENT_MODE", "cloud")
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    main.initialize_database()
    client = TestClient(main.app)
    envelope, _recovery, _key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    device = bootstrap(client, "ada@example.com")

    denied = signed_put(client, device, "/vaults/ada@example.com", envelope)
    assert denied.status_code == 402

    missing = signed_get(client, device, "/vaults/ada@example.com")
    assert missing.status_code == 404
