"""Device bootstrap, pairing, replay, and approval binding."""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from api import main
from device_crypto import generate_device_keys, sign_approval
from sync_envelope import create_shared_envelope
from tests.signed_client import bootstrap, signed_get, signed_post, signed_put

VAULT = {"version": 1, "accounts": [], "totpSecret": "", "unlockCredentialId": ""}


def _client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setenv("SELF_HOSTED", "true")
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    main.initialize_database()
    return TestClient(main.app)


def test_vault_download_requires_a_trusted_device(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    denied = client.get("/vaults/ada@example.com")
    assert denied.status_code == 401


def test_bootstrap_without_setup_token_is_rejected(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    keys = generate_device_keys()
    denied = client.post(
        "/devices/bootstrap",
        json={
            "email": "ada@example.com",
            "deviceName": "Desktop",
            "platform": "desktop",
            "signPublicKey": keys["signPublicKey"],
            "hpkePublicKey": keys["hpkePublicKey"],
            "setupToken": "wrong-setup-token",
        },
    )
    assert denied.status_code == 401


def test_bootstrap_then_signed_vault_round_trip(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    device = bootstrap(client, "ada@example.com")
    envelope, _recovery, _key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    stored = signed_put(client, device, "/vaults/ada@example.com", envelope)
    assert stored.status_code == 200, stored.text
    fetched = signed_get(client, device, "/vaults/ada@example.com")
    assert fetched.status_code == 200
    assert fetched.json()["userId"] == "ada@example.com"


def test_replayed_device_request_is_rejected(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    device = bootstrap(client, "ada@example.com")
    envelope, _recovery, _key = create_shared_envelope(
        VAULT, "ada@example.com", "master-password"
    )
    assert (
        signed_put(client, device, "/vaults/ada@example.com", envelope).status_code
        == 200
    )
    from tests.signed_client import signed_headers

    headers = signed_headers(device, "GET", "/vaults/ada@example.com")
    first = client.get("/vaults/ada@example.com", headers=headers)
    second = client.get("/vaults/ada@example.com", headers=headers)
    assert first.status_code == 200
    assert second.status_code == 401


def test_pairing_requires_matching_approval_and_rejects_replay(
    tmp_path, monkeypatch
) -> None:
    client = _client(tmp_path, monkeypatch)
    desktop = bootstrap(client, "ada@example.com")
    started = signed_post(client, desktop, "/pair/start?email=ada@example.com")
    assert started.status_code == 200, started.text
    ticket = started.json()

    phone = generate_device_keys()
    claimed = client.post(
        "/pair/claim",
        json={
            "ticketId": ticket["ticketId"],
            "secret": ticket["secret"],
            "deviceName": "Phone",
            "platform": "ios",
            "signPublicKey": phone["signPublicKey"],
            "hpkePublicKey": phone["hpkePublicKey"],
        },
    )
    assert claimed.status_code == 200, claimed.text
    phone_id = claimed.json()["deviceId"]

    challenge = {
        "server": "https://vault.example",
        "sessionId": ticket["ticketId"],
        "requestDevice": phone_id,
        "action": "pair",
        "expiresAt": ticket["expiresAt"],
        "nonce": "nonce-1",
        "matchCode": ticket["matchCode"],
    }
    approved = signed_post(
        client,
        desktop,
        "/pair/approve?email=ada@example.com",
        {
            "ticketId": ticket["ticketId"],
            "signature": sign_approval(desktop["signPrivateKey"], challenge),
            **challenge,
        },
    )
    assert approved.status_code == 200, approved.text

    replay = signed_post(
        client,
        desktop,
        "/pair/approve?email=ada@example.com",
        {
            "ticketId": ticket["ticketId"],
            "signature": sign_approval(desktop["signPrivateKey"], challenge),
            **challenge,
        },
    )
    assert replay.status_code == 401

    status = client.get(
        f"/pair/{ticket['ticketId']}", params={"secret": ticket["secret"]}
    )
    assert status.json()["trusted"] is True


def test_approval_rejects_a_swapped_device_id(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    desktop = bootstrap(client, "ada@example.com")
    ticket = signed_post(client, desktop, "/pair/start?email=ada@example.com").json()
    phone = generate_device_keys()
    claimed = client.post(
        "/pair/claim",
        json={
            "ticketId": ticket["ticketId"],
            "secret": ticket["secret"],
            "deviceName": "Phone",
            "platform": "android",
            "signPublicKey": phone["signPublicKey"],
            "hpkePublicKey": phone["hpkePublicKey"],
        },
    ).json()
    challenge = {
        "server": "https://vault.example",
        "sessionId": ticket["ticketId"],
        "requestDevice": "dev_attacker",
        "action": "pair",
        "expiresAt": ticket["expiresAt"],
        "nonce": "nonce-2",
        "matchCode": ticket["matchCode"],
    }
    rejected = signed_post(
        client,
        desktop,
        "/pair/approve?email=ada@example.com",
        {
            "ticketId": ticket["ticketId"],
            "signature": sign_approval(desktop["signPrivateKey"], challenge),
            **challenge,
        },
    )
    assert rejected.status_code == 401
    assert claimed["deviceId"] != "dev_attacker"


def test_expired_pairing_ticket_cannot_be_claimed(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    desktop = bootstrap(client, "ada@example.com")
    ticket = signed_post(client, desktop, "/pair/start?email=ada@example.com").json()
    monkeypatch.setattr(time, "time", lambda: ticket["expiresAt"] + 5)
    phone = generate_device_keys()
    claimed = client.post(
        "/pair/claim",
        json={
            "ticketId": ticket["ticketId"],
            "secret": ticket["secret"],
            "deviceName": "Phone",
            "platform": "ios",
            "signPublicKey": phone["signPublicKey"],
            "hpkePublicKey": phone["hpkePublicKey"],
        },
    )
    assert claimed.status_code == 401
