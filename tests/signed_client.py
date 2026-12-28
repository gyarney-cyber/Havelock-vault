"""Helpers for signed device requests in API tests."""

from __future__ import annotations

import json
import secrets
import time
from typing import Any

from fastapi.testclient import TestClient

from device_crypto import generate_device_keys, sign_request


def bootstrap(client: TestClient, email: str) -> dict[str, str]:
    keys = generate_device_keys()
    response = client.post(
        "/devices/bootstrap",
        json={
            "email": email,
            "deviceName": "Test desktop",
            "platform": "desktop",
            "signPublicKey": keys["signPublicKey"],
            "hpkePublicKey": keys["hpkePublicKey"],
            "setupToken": "test-setup-token",
        },
    )
    assert response.status_code == 201, response.text
    keys["deviceId"] = response.json()["deviceId"]
    keys["email"] = email
    return keys


def signed_headers(
    device: dict[str, str], method: str, path: str, body: bytes = b""
) -> dict[str, str]:
    timestamp = str(time.time())
    nonce = secrets.token_hex(16)
    path = path.split("?", 1)[0]
    return {
        "X-Havelock-Device": device["deviceId"],
        "X-Havelock-Timestamp": timestamp,
        "X-Havelock-Nonce": nonce,
        "X-Havelock-Signature": sign_request(
            device["signPrivateKey"], method, path, timestamp, nonce, body
        ),
    }


def signed_get(client: TestClient, device: dict[str, str], path: str) -> Any:
    return client.get(path, headers=signed_headers(device, "GET", path))


def signed_put(
    client: TestClient, device: dict[str, str], path: str, payload: dict
) -> Any:
    body = json.dumps(payload).encode("utf-8")
    headers = signed_headers(device, "PUT", path, body)
    headers["Content-Type"] = "application/json"
    return client.put(path, content=body, headers=headers)


def signed_post(
    client: TestClient, device: dict[str, str], path: str, payload: dict | None = None
) -> Any:
    body = json.dumps(payload or {}).encode("utf-8")
    headers = signed_headers(device, "POST", path, body)
    headers["Content-Type"] = "application/json"
    return client.post(path, content=body, headers=headers)
