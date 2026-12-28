"""HPKE collection sharing and signed membership."""

from __future__ import annotations

import json
import secrets
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

from device_crypto import DeviceCryptoError, b64decode, b64encode

SUITE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
INFO = b"havelock-share-v1"


class ShareCryptoError(Exception):
    """Raised when a shared collection cannot be wrapped or verified."""


def hpke_fingerprint(hpke_public_key: str) -> str:
    import hashlib

    digest = hashlib.sha256(b64decode(hpke_public_key)).hexdigest()
    return " ".join(digest[index : index + 4] for index in range(0, 16, 4))


def wrap_collection_key(collection_key: bytes, hpke_public_key: str) -> str:
    public = X25519PublicKey.from_public_bytes(b64decode(hpke_public_key))
    return b64encode(SUITE.encrypt(collection_key, public, info=INFO))


def unwrap_collection_key(wrapped: str, hpke_private_key: str) -> bytes:
    private = X25519PrivateKey.from_private_bytes(b64decode(hpke_private_key))
    try:
        key = SUITE.decrypt(b64decode(wrapped), private, info=INFO)
    except Exception as exc:
        raise ShareCryptoError("The collection key could not be unwrapped.") from exc
    if len(key) != 32:
        raise ShareCryptoError("The collection key has the wrong length.")
    return key


def wrap_item_key(item_key: bytes, collection_key: bytes) -> dict[str, str]:
    nonce = secrets.token_bytes(12)
    token = AESGCM(collection_key).encrypt(nonce, item_key, b"hv1|share-item-key")
    return {"nonce": b64encode(nonce), "ciphertext": b64encode(token)}


def unwrap_item_key(wrapped: dict[str, str], collection_key: bytes) -> bytes:
    try:
        return AESGCM(collection_key).decrypt(
            b64decode(wrapped["nonce"]),
            b64decode(wrapped["ciphertext"]),
            b"hv1|share-item-key",
        )
    except Exception as exc:
        raise ShareCryptoError("The item key could not be unwrapped.") from exc


def seal_item(
    item_key: bytes, payload: dict[str, Any], item_id: str, revision: int
) -> dict[str, str]:
    nonce = secrets.token_bytes(12)
    aad = f"hv1|share-item|{item_id}|{revision}".encode()
    token = AESGCM(item_key).encrypt(
        nonce, json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(), aad
    )
    return {"nonce": b64encode(nonce), "ciphertext": b64encode(token)}


def open_item(
    item_key: bytes, sealed: dict[str, str], item_id: str, revision: int
) -> dict[str, Any]:
    aad = f"hv1|share-item|{item_id}|{revision}".encode()
    try:
        raw = AESGCM(item_key).decrypt(
            b64decode(sealed["nonce"]), b64decode(sealed["ciphertext"]), aad
        )
    except Exception as exc:
        raise ShareCryptoError("The shared item could not be opened.") from exc
    payload = json.loads(raw.decode())
    if not isinstance(payload, dict):
        raise ShareCryptoError("The shared item is not valid.")
    return payload


def membership_message(payload: dict[str, Any]) -> bytes:
    bound = {
        "shareId": payload["shareId"],
        "memberEmail": payload["memberEmail"],
        "role": payload["role"],
        "hpkePublicKey": payload["hpkePublicKey"],
        "signPublicKey": payload["signPublicKey"],
        "revision": payload["revision"],
    }
    return json.dumps(bound, separators=(",", ":"), sort_keys=True).encode()


def sign_membership(sign_private_key: str, payload: dict[str, Any]) -> str:
    key = Ed25519PrivateKey.from_private_bytes(b64decode(sign_private_key))
    return b64encode(key.sign(membership_message(payload)))


def verify_membership(
    sign_public_key: str, signature: str, payload: dict[str, Any]
) -> None:
    key = Ed25519PublicKey.from_public_bytes(b64decode(sign_public_key))
    try:
        key.verify(b64decode(signature), membership_message(payload))
    except Exception as exc:
        raise ShareCryptoError("Membership signature was rejected.") from exc


def write_message(payload: dict[str, Any]) -> bytes:
    bound = {
        "shareId": payload["shareId"],
        "itemId": payload["itemId"],
        "revision": payload["revision"],
        "ciphertext": payload["ciphertext"],
    }
    return json.dumps(bound, separators=(",", ":"), sort_keys=True).encode()


def sign_write(sign_private_key: str, payload: dict[str, Any]) -> str:
    key = Ed25519PrivateKey.from_private_bytes(b64decode(sign_private_key))
    return b64encode(key.sign(write_message(payload)))


def verify_write(sign_public_key: str, signature: str, payload: dict[str, Any]) -> None:
    key = Ed25519PublicKey.from_public_bytes(b64decode(sign_public_key))
    try:
        key.verify(b64decode(signature), write_message(payload))
    except Exception as exc:
        raise ShareCryptoError("Write signature was rejected.") from exc


def new_collection_key() -> bytes:
    return secrets.token_bytes(32)


def new_item_key() -> bytes:
    return secrets.token_bytes(32)


def load_hpke_public(raw: str) -> X25519PublicKey:
    try:
        return X25519PublicKey.from_public_bytes(b64decode(raw))
    except (DeviceCryptoError, ValueError) as exc:
        raise ShareCryptoError("The member HPKE public key is not valid.") from exc
