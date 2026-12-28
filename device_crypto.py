"""Device signing helpers for Havelock Vault approval."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


class DeviceCryptoError(Exception):
    """Raised when a device signature cannot be created or verified."""


def b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64decode(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise DeviceCryptoError("Device key material is not valid base64.") from exc


def generate_device_keys() -> dict[str, str]:
    signing = Ed25519PrivateKey.generate()
    wrapping = X25519PrivateKey.generate()
    return {
        "signPrivateKey": b64encode(
            signing.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        ),
        "signPublicKey": b64encode(
            signing.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ),
        "hpkePrivateKey": b64encode(
            wrapping.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        ),
        "hpkePublicKey": b64encode(
            wrapping.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ),
    }


def fingerprint(sign_public_key: str) -> str:
    digest = hashlib.sha256(b64decode(sign_public_key)).hexdigest()
    return " ".join(digest[index : index + 4] for index in range(0, 16, 4))


def request_message(
    method: str, path: str, timestamp: str, nonce: str, body: bytes
) -> bytes:
    digest = hashlib.sha256(body).hexdigest()
    return f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{digest}".encode()


def sign_request(
    sign_private_key: str,
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> str:
    key = Ed25519PrivateKey.from_private_bytes(b64decode(sign_private_key))
    return b64encode(key.sign(request_message(method, path, timestamp, nonce, body)))


def verify_request(
    sign_public_key: str,
    signature: str,
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> None:
    key = Ed25519PublicKey.from_public_bytes(b64decode(sign_public_key))
    try:
        key.verify(
            b64decode(signature), request_message(method, path, timestamp, nonce, body)
        )
    except InvalidSignature as exc:
        raise DeviceCryptoError("Device signature was rejected.") from exc


def approval_message(payload: dict[str, Any]) -> bytes:
    bound = {
        "server": payload["server"],
        "sessionId": payload["sessionId"],
        "requestDevice": payload["requestDevice"],
        "action": payload["action"],
        "expiresAt": payload["expiresAt"],
        "nonce": payload["nonce"],
        "matchCode": payload["matchCode"],
    }
    return json.dumps(bound, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sign_approval(sign_private_key: str, payload: dict[str, Any]) -> str:
    key = Ed25519PrivateKey.from_private_bytes(b64decode(sign_private_key))
    return b64encode(key.sign(approval_message(payload)))


def verify_approval(
    sign_public_key: str, signature: str, payload: dict[str, Any]
) -> None:
    key = Ed25519PublicKey.from_public_bytes(b64decode(sign_public_key))
    try:
        key.verify(b64decode(signature), approval_message(payload))
    except InvalidSignature as exc:
        raise DeviceCryptoError("Approval signature was rejected.") from exc
