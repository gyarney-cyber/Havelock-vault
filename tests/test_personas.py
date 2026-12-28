"""Walk Community, Personal, Families, and Teams through the API and local tools."""

from __future__ import annotations

import json
import sqlite3
import time

from fastapi.testclient import TestClient

import api.main as main
from alias_service import plus_alias
from crypto_service import CryptoService
from havelock_cli import export_env
from passkey_service import credential_from_registration, registration_options


def _client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setenv("SELF_HOSTED", "false")
    monkeypatch.setenv("DEPLOYMENT_MODE", "cloud")
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    return TestClient(main.app)


def _activate(database, email: str, plan: str) -> None:
    connection = sqlite3.connect(database)
    connection.execute(
        """
        INSERT INTO users (
            email, created_at, plan, subscription_status, current_period_end
        ) VALUES (?, ?, ?, 'active', ?)
        """,
        (email, time.time(), plan, time.time() + 3600),
    )
    connection.execute(
        """
        INSERT INTO organizations (
            id, name, kind, owner_email, quantity, plan, subscription_status, current_period_end
        ) VALUES (?, ?, 'team', ?, 3, ?, 'active', ?)
        """,
        (f"org_{email}", email, email, plan, time.time() + 3600),
    )
    connection.commit()
    connection.close()


def test_alias_and_passkey_stay_on_the_client() -> None:
    assert plus_alias("Ada@Example.com", "Git Hub") == "ada+github@example.com"
    options = registration_options("havelock.local", "ada@example.com")
    assert options["rp"]["name"] == "HAVELOCK Vault"
    credential = credential_from_registration("cred-1", "pk", ["usb"])
    assert credential.transports == ["usb"]


def test_local_cli_prints_env_without_a_server(tmp_path) -> None:
    vault = tmp_path / "vault.enc"
    payload = json.dumps({"accounts": [{"service": "Example Mail", "password": "secret-1"}]}).encode()
    blob, _phrase = CryptoService().create_vault(payload, "correct horse")
    vault.write_bytes(blob)
    assert export_env(str(vault), "correct horse") == 0


def test_community_cannot_buy_features_and_teams_can_fetch_ciphertext(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    main.initialize_database()
    database = tmp_path / "vault.sqlite3"
    denied = client.post(
        "/items/item-1/attachments?actor_email=ada@example.com",
        json={"id": "att-1", "byte_size": 12, "ciphertext": "aabb", "nonce": "cc"},
    )
    assert denied.status_code == 402

    _activate(database, "ada@example.com", "personal")
    stored = client.post(
        "/items/item-1/attachments?actor_email=ada@example.com",
        json={"id": "att-1", "byte_size": 12, "ciphertext": "aabb", "nonce": "cc"},
    )
    assert stored.status_code == 201
    blocked_cli = client.post(
        "/orgs/org_ada@example.com/tokens",
        json={"actor_email": "ada@example.com"},
    )
    assert blocked_cli.status_code == 402

    _activate(database, "team@example.com", "teams")
    issued = client.post(
        "/orgs/org_team@example.com/tokens",
        json={"actor_email": "team@example.com"},
    )
    assert issued.status_code == 201
    token = issued.json()["token"]
    created = client.post(
        "/orgs/org_team@example.com/collections",
        json={"actor_email": "team@example.com", "name": "Engineering"},
    )
    assert created.status_code == 201
    collection_id = created.json()["id"]
    saved = client.put(
        f"/collections/{collection_id}/items",
        json={
            "id": "item-9",
            "revision": 1,
            "ciphertext": "sealed",
            "nonce": "n",
            "updated_at": "2026-12-20T00:00:00Z",
        },
    )
    assert saved.status_code == 200
    fetched = client.get("/cli/secrets", headers={"Authorization": f"Bearer {token}"})
    assert fetched.status_code == 200
    assert fetched.json()["items"][0]["ciphertext"] == "sealed"
    assert "secret" not in fetched.text
