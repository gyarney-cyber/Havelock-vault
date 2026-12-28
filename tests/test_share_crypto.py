"""HPKE sharing, signed membership, and hostile cases."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from api import main
from device_crypto import generate_device_keys
from share_crypto import (
    ShareCryptoError,
    new_collection_key,
    new_item_key,
    open_item,
    seal_item,
    sign_membership,
    sign_write,
    unwrap_collection_key,
    unwrap_item_key,
    verify_membership,
    wrap_collection_key,
    wrap_item_key,
)
from tests.signed_client import bootstrap, signed_get, signed_headers, signed_post


def _client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setenv("SELF_HOSTED", "true")
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    main.initialize_database()
    return TestClient(main.app)


def _register(client: TestClient, email: str) -> dict[str, str]:
    keys = generate_device_keys()
    response = client.post(
        "/devices/bootstrap",
        json={
            "email": email,
            "deviceName": email,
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


def test_hpke_wrap_round_trip_and_wrong_key_fails() -> None:
    owner = generate_device_keys()
    stranger = generate_device_keys()
    collection_key = new_collection_key()
    wrapped = wrap_collection_key(collection_key, owner["hpkePublicKey"])
    assert unwrap_collection_key(wrapped, owner["hpkePrivateKey"]) == collection_key
    try:
        unwrap_collection_key(wrapped, stranger["hpkePrivateKey"])
        raise AssertionError("wrong HPKE key must fail")
    except ShareCryptoError:
        pass


def test_item_key_and_ciphertext_round_trip() -> None:
    collection_key = new_collection_key()
    item_key = new_item_key()
    wrapped = wrap_item_key(item_key, collection_key)
    assert unwrap_item_key(wrapped, collection_key) == item_key
    sealed = seal_item(item_key, {"password": "shared-secret"}, "item-1", 1)
    assert "shared-secret" not in json.dumps(sealed)
    assert open_item(item_key, sealed, "item-1", 1)["password"] == "shared-secret"


def test_signed_share_rejects_swapped_key_removed_member_and_viewer_write(
    tmp_path, monkeypatch
) -> None:
    client = _client(tmp_path, monkeypatch)
    owner = bootstrap(client, "ada@example.com")
    member = _register(client, "bea@example.com")
    collection_key = new_collection_key()
    share_id = "shr_family1"
    membership = {
        "shareId": share_id,
        "memberEmail": "ada@example.com",
        "role": "owner",
        "hpkePublicKey": owner["hpkePublicKey"],
        "signPublicKey": owner["signPublicKey"],
        "revision": 1,
    }
    created = signed_post(
        client,
        owner,
        "/shares?email=ada@example.com",
        {
            "id": share_id,
            "name": "Family",
            "wrappedKey": wrap_collection_key(collection_key, owner["hpkePublicKey"]),
            "membershipSignature": sign_membership(owner["signPrivateKey"], membership),
            "hpkePublicKey": owner["hpkePublicKey"],
            "signPublicKey": owner["signPublicKey"],
        },
    )
    assert created.status_code == 201, created.text

    swapped = generate_device_keys()
    bad_member = {
        "shareId": share_id,
        "memberEmail": "bea@example.com",
        "role": "viewer",
        "hpkePublicKey": swapped["hpkePublicKey"],
        "signPublicKey": member["signPublicKey"],
        "revision": 2,
    }
    rejected = signed_post(
        client,
        owner,
        f"/shares/{share_id}/members?email=ada@example.com",
        {
            "email": "bea@example.com",
            "role": "viewer",
            "wrappedKey": wrap_collection_key(collection_key, swapped["hpkePublicKey"]),
            "membershipSignature": sign_membership(owner["signPrivateKey"], bad_member),
            "hpkePublicKey": swapped["hpkePublicKey"],
            "signPublicKey": member["signPublicKey"],
            "revision": 2,
        },
    )
    assert rejected.status_code == 401

    good_member = {
        "shareId": share_id,
        "memberEmail": "bea@example.com",
        "role": "viewer",
        "hpkePublicKey": member["hpkePublicKey"],
        "signPublicKey": member["signPublicKey"],
        "revision": 2,
    }
    added = signed_post(
        client,
        owner,
        f"/shares/{share_id}/members?email=ada@example.com",
        {
            "email": "bea@example.com",
            "role": "viewer",
            "wrappedKey": wrap_collection_key(collection_key, member["hpkePublicKey"]),
            "membershipSignature": sign_membership(
                owner["signPrivateKey"], good_member
            ),
            "hpkePublicKey": member["hpkePublicKey"],
            "signPublicKey": member["signPublicKey"],
            "revision": 2,
        },
    )
    assert added.status_code == 200, added.text

    item_key = new_item_key()
    sealed = seal_item(item_key, {"password": "shared-secret"}, "item-1", 1)
    write = {
        "shareId": share_id,
        "itemId": "item-1",
        "revision": 1,
        "ciphertext": sealed["ciphertext"],
    }
    wrapped_item = json.dumps(wrap_item_key(item_key, collection_key))
    viewer_payload = {
        "id": "item-1",
        "revision": 1,
        "ciphertext": sealed["ciphertext"],
        "nonce": sealed["nonce"],
        "wrappedItemKey": wrapped_item,
        "signature": sign_write(member["signPrivateKey"], write),
    }
    viewer_body = json.dumps(viewer_payload).encode()
    viewer_write = signed_headers(
        member,
        "PUT",
        f"/shares/{share_id}/items",
        viewer_body,
    )
    viewer_write["Content-Type"] = "application/json"
    denied = client.put(
        f"/shares/{share_id}/items?email=bea@example.com",
        content=viewer_body,
        headers=viewer_write,
    )
    assert denied.status_code == 403

    owner_body = json.dumps(
        {
            "id": "item-1",
            "revision": 1,
            "ciphertext": sealed["ciphertext"],
            "nonce": sealed["nonce"],
            "wrappedItemKey": wrapped_item,
            "signature": sign_write(owner["signPrivateKey"], write),
        }
    ).encode()
    owner_headers = signed_headers(
        owner, "PUT", f"/shares/{share_id}/items", owner_body
    )
    owner_headers["Content-Type"] = "application/json"
    saved = client.put(
        f"/shares/{share_id}/items?email=ada@example.com",
        content=owner_body,
        headers=owner_headers,
    )
    assert saved.status_code == 200, saved.text

    listed = signed_get(client, owner, "/shares?email=ada@example.com")
    assert listed.status_code == 200
    assert listed.json()["shares"][0]["id"] == share_id
    fetched = signed_get(client, member, f"/shares/{share_id}?email=bea@example.com")
    assert fetched.status_code == 200
    verify_membership(
        owner["signPublicKey"],
        fetched.json()["members"][1]["signature"],
        good_member,
    )
    opened_ck = unwrap_collection_key(
        fetched.json()["wrappedKey"], member["hpkePrivateKey"]
    )
    opened_ik = unwrap_item_key(
        json.loads(fetched.json()["items"][0]["wrappedItemKey"]), opened_ck
    )
    opened = open_item(
        opened_ik,
        {
            "nonce": fetched.json()["items"][0]["nonce"],
            "ciphertext": fetched.json()["items"][0]["ciphertext"],
        },
        "item-1",
        1,
    )
    assert opened["password"] == "shared-secret"

    removed = client.delete(
        f"/shares/{share_id}/members/bea@example.com?email=ada@example.com",
        headers=signed_headers(
            owner, "DELETE", f"/shares/{share_id}/members/bea@example.com"
        ),
    )
    assert removed.status_code == 200, removed.text
    assert removed.json()["needsRotation"] is True
    blocked = signed_get(client, member, f"/shares/{share_id}?email=bea@example.com")
    assert blocked.status_code == 403

    new_ck = new_collection_key()
    new_ik = new_item_key()
    resealed = seal_item(new_ik, {"password": "shared-secret"}, "item-1", 2)
    rotate_item = {
        "id": "item-1",
        "revision": 2,
        "ciphertext": resealed["ciphertext"],
        "nonce": resealed["nonce"],
        "wrappedItemKey": json.dumps(wrap_item_key(new_ik, new_ck)),
        "signature": sign_write(
            owner["signPrivateKey"],
            {
                "shareId": share_id,
                "itemId": "item-1",
                "revision": 2,
                "ciphertext": resealed["ciphertext"],
            },
        ),
    }
    rotate_body = json.dumps(
        {
            "revision": 3,
            "keys": {
                "ada@example.com": wrap_collection_key(new_ck, owner["hpkePublicKey"])
            },
            "items": [rotate_item],
        }
    ).encode()
    rotate_headers = signed_headers(
        owner, "PUT", f"/shares/{share_id}/rotate", rotate_body
    )
    rotate_headers["Content-Type"] = "application/json"
    rotated = client.put(
        f"/shares/{share_id}/rotate?email=ada@example.com",
        content=rotate_body,
        headers=rotate_headers,
    )
    assert rotated.status_code == 200, rotated.text
    owner_view = signed_get(client, owner, f"/shares/{share_id}?email=ada@example.com")
    assert owner_view.json()["needsRotation"] is False
    new_opened_ck = unwrap_collection_key(
        owner_view.json()["wrappedKey"], owner["hpkePrivateKey"]
    )
    assert new_opened_ck == new_ck
    assert new_opened_ck != opened_ck
