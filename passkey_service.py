"""Passkeys that Havelock Vault creates and holds.

Private keys stay inside the encrypted vault item. Synced passkeys keep a
signature counter of 0. A credential without a private key cannot be used.
"""

from __future__ import annotations

import hashlib
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from models import WebAuthnCredential


class PasskeyError(Exception):
    """Raised when a passkey cannot be created or asserted."""


def registration_options(rp_id: str, user_name: str) -> dict[str, object]:
    """Build a WebAuthn creation challenge. The browser or key completes it."""
    return {
        "rp": {"id": rp_id, "name": "HAVELOCK Vault"},
        "user": {
            "name": user_name,
            "displayName": user_name,
            "id": secrets.token_hex(16),
        },
        "challenge": secrets.token_urlsafe(32),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "authenticatorSelection": {
            "residentKey": "preferred",
            "userVerification": "preferred",
        },
    }


def credential_from_registration(
    credential_id: str, public_key: str, transports: list[str] | None = None
) -> WebAuthnCredential:
    """Keep a public credential only. Without a private key it cannot fill."""
    return WebAuthnCredential(
        credential_id=credential_id,
        public_key=public_key,
        transports=transports or [],
        sign_count=0,
    )


def create_passkey(rp_id: str, user_name: str) -> WebAuthnCredential:
    """Create a synced passkey whose private key Havelock stores encrypted."""
    if not rp_id.strip() or not user_name.strip():
        raise PasskeyError("A passkey needs a site and a username.")
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key()
    return WebAuthnCredential(
        credential_id=secrets.token_urlsafe(32),
        public_key=_b64(
            public.public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
        ),
        private_key=_b64(
            private.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        ),
        rp_id=rp_id.strip().lower(),
        user_name=user_name.strip(),
        sign_count=0,
        transports=["internal"],
    )


def assert_passkey(
    credential: WebAuthnCredential, challenge: bytes, rp_id: str
) -> dict[str, object]:
    """Sign a challenge with a stored passkey. The counter stays 0."""
    if not credential.private_key:
        raise PasskeyError("Havelock does not hold this passkey private key.")
    if credential.rp_id and credential.rp_id != rp_id.strip().lower():
        raise PasskeyError("This passkey belongs to another site.")
    private = serialization.load_der_private_key(
        _unb64(credential.private_key), password=None
    )
    if not isinstance(private, ec.EllipticCurvePrivateKey):
        raise PasskeyError("The stored passkey is not a P-256 key.")
    authenticator_data = _authenticator_data(rp_id, credential.sign_count)
    client_hash = hashlib.sha256(challenge).digest()
    signature = private.sign(
        authenticator_data + client_hash, ec.ECDSA(hashes.SHA256())
    )
    return {
        "credentialId": credential.credential_id,
        "authenticatorData": _b64(authenticator_data),
        "signature": _b64(signature),
        "signCount": 0,
    }


def verify_assertion(
    credential: WebAuthnCredential,
    challenge: bytes,
    rp_id: str,
    assertion: dict[str, object],
) -> None:
    public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), _unb64(credential.public_key)
    )
    authenticator_data = _unb64(str(assertion["authenticatorData"]))
    signature = _unb64(str(assertion["signature"]))
    if authenticator_data != _authenticator_data(rp_id, 0):
        raise PasskeyError("The assertion authenticator data did not match.")
    try:
        public.verify(
            signature,
            authenticator_data + hashlib.sha256(challenge).digest(),
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as exc:
        raise PasskeyError("The passkey assertion was rejected.") from exc
    if int(assertion.get("signCount") or 0) != 0:
        raise PasskeyError("Synced passkeys must keep a signature counter of 0.")


def connected_hardware_keys() -> list[str]:
    """Return paths of CTAP HID keys. An empty list means none are plugged in."""
    try:
        from fido2.hid import CtapHidDevice
    except ImportError:
        return []
    found: list[str] = []
    for device in CtapHidDevice.list_devices():
        path = getattr(device, "descriptor", None)
        raw = getattr(path, "path", b"")
        found.append(
            raw.decode("utf-8", errors="replace")
            if isinstance(raw, bytes)
            else str(raw)
        )
    return found


def _authenticator_data(rp_id: str, sign_count: int) -> bytes:
    rp_hash = hashlib.sha256(rp_id.strip().lower().encode()).digest()
    flags = bytes([0x05])  # user present, user verified
    counter = int(sign_count).to_bytes(4, "big")
    return rp_hash + flags + counter


def _b64(value: bytes) -> str:
    import base64

    return base64.b64encode(value).decode("ascii")


def _unb64(value: str) -> bytes:
    import base64

    try:
        return base64.b64decode(value.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise PasskeyError("Passkey key material is not valid base64.") from exc
