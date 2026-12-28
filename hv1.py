"""HV-SPEC-1 vault envelope.

Argon2id wraps a random user vault key. AES-256-GCM seals metadata and each
item. AAD binds format, object type, id, and revision. The server stores this
envelope as opaque JSON.
"""

from __future__ import annotations

import base64
import json
import secrets
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT = "hv1"
KDF_MEMORY_KIB = 65_536
KDF_TIME_COST = 3
KDF_PARALLELISM = 4
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32


class Hv1Error(Exception):
    """Raised when an hv1 envelope cannot be created or opened."""


def utc_stamp() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64decode(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise Hv1Error("Envelope field is not valid base64.") from exc


def aad(kind: str, object_id: str, revision: int) -> bytes:
    return f"{FORMAT}|{kind}|{object_id}|{revision}".encode()


def derive_wrapping_key(
    secret: str, salt: bytes, memory_kib: int, time_cost: int, parallelism: int
) -> bytes:
    if not secret:
        raise Hv1Error("Secret cannot be blank.")
    return hash_secret_raw(
        secret.encode("utf-8"),
        salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def seal(key: bytes, plaintext: bytes, associated: bytes) -> dict[str, str]:
    nonce = secrets.token_bytes(NONCE_SIZE)
    token = AESGCM(key).encrypt(nonce, plaintext, associated)
    return {"nonce": b64encode(nonce), "ciphertext": b64encode(token)}


def open_sealed(key: bytes, payload: dict[str, Any], associated: bytes) -> bytes:
    try:
        nonce = b64decode(str(payload["nonce"]))
        token = b64decode(str(payload["ciphertext"]))
        return AESGCM(key).decrypt(nonce, token, associated)
    except Hv1Error:
        raise
    except Exception as exc:
        raise Hv1Error("Ciphertext could not be decrypted.") from exc


def wrap_key(uvk: bytes, secret: str, vault_id: str, kind: str) -> dict[str, Any]:
    salt = secrets.token_bytes(SALT_SIZE)
    wrapping = derive_wrapping_key(
        secret, salt, KDF_MEMORY_KIB, KDF_TIME_COST, KDF_PARALLELISM
    )
    sealed = seal(wrapping, uvk, aad(kind, vault_id, 0))
    return {
        "kdf": "argon2id",
        "memoryKib": KDF_MEMORY_KIB,
        "timeCost": KDF_TIME_COST,
        "parallelism": KDF_PARALLELISM,
        "salt": b64encode(salt),
        "nonce": sealed["nonce"],
        "ciphertext": sealed["ciphertext"],
    }


def unwrap_key(wrapped: dict[str, Any], secret: str, vault_id: str, kind: str) -> bytes:
    try:
        salt = b64decode(str(wrapped["salt"]))
        memory_kib = int(wrapped["memoryKib"])
        time_cost = int(wrapped["timeCost"])
        parallelism = int(wrapped["parallelism"])
    except (KeyError, TypeError, ValueError) as exc:
        raise Hv1Error("Wrapped vault key is invalid.") from exc
    wrapping = derive_wrapping_key(secret, salt, memory_kib, time_cost, parallelism)
    uvk = open_sealed(wrapping, wrapped, aad(kind, vault_id, 0))
    if len(uvk) != KEY_SIZE:
        raise Hv1Error("Unwrapped vault key has the wrong length.")
    return uvk


def is_hv1(envelope: dict[str, Any] | bytes) -> bool:
    if isinstance(envelope, bytes):
        try:
            envelope = json.loads(envelope.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
    return isinstance(envelope, dict) and envelope.get("format") == FORMAT


def create_envelope(
    vault: dict[str, Any],
    master_password: str,
    recovery_codes: list[str],
    user_id: str,
    vault_id: str | None = None,
) -> tuple[dict[str, Any], bytes]:
    if not recovery_codes:
        raise Hv1Error("At least one recovery code is required.")
    vault_id = vault_id or uuid4().hex
    uvk = secrets.token_bytes(KEY_SIZE)
    envelope = {
        "format": FORMAT,
        "userId": user_id,
        "vaultId": vault_id,
        "revision": 1,
        "updatedAt": utc_stamp(),
        "passwordWrappedUvk": wrap_key(uvk, master_password, vault_id, "password-wrap"),
        "recoveryWrappedUvk": [
            {"id": uuid4().hex, **wrap_key(uvk, code, vault_id, "recovery-wrap")}
            for code in recovery_codes
        ],
        "collections": [],
        "devices": [],
        "auditHead": "",
    }
    return reseal(envelope, uvk, vault), uvk


def reseal(
    envelope: dict[str, Any], uvk: bytes, vault: dict[str, Any]
) -> dict[str, Any]:
    vault_id = str(envelope["vaultId"])
    revision = int(envelope.get("revision") or 1)
    meta = {
        "totpSecret": vault.get("totpSecret") or vault.get("totp_secret") or "",
        "unlockCredentialId": vault.get("unlockCredentialId") or "",
        "billingEmail": vault.get("billingEmail") or vault.get("billing_email") or "",
        "rotationDays": int(
            vault.get("rotationDays") or vault.get("rotation_days") or 90
        ),
    }
    items = []
    seen_ids: set[str] = set()
    for account in vault.get("accounts") or []:
        item_id = str(account.get("id") or uuid4().hex)
        item_revision = int(account.get("revision") or revision)
        deleted = bool(account.get("deleted"))
        payload = (
            b""
            if deleted
            else json.dumps(account, separators=(",", ":"), sort_keys=True).encode(
                "utf-8"
            )
        )
        sealed = seal(uvk, payload, aad("item", item_id, item_revision))
        items.append(
            {
                "id": item_id,
                "revision": item_revision,
                "deleted": deleted,
                "nonce": sealed["nonce"],
                "ciphertext": sealed["ciphertext"],
            }
        )
        seen_ids.add(item_id)
    for tombstone in vault.get("tombstones") or []:
        item_id = str(tombstone.get("id") or "")
        if not item_id or item_id in seen_ids:
            continue
        item_revision = int(tombstone.get("revision") or revision)
        sealed = seal(uvk, b"", aad("item", item_id, item_revision))
        items.append(
            {
                "id": item_id,
                "revision": item_revision,
                "deleted": True,
                "nonce": sealed["nonce"],
                "ciphertext": sealed["ciphertext"],
            }
        )
    updated = dict(envelope)
    updated["meta"] = seal(
        uvk,
        json.dumps(meta, separators=(",", ":"), sort_keys=True).encode("utf-8"),
        aad("meta", vault_id, revision),
    )
    updated["items"] = items
    updated["updatedAt"] = utc_stamp()
    return updated


def open_with_password(
    envelope: dict[str, Any], master_password: str
) -> tuple[dict[str, Any], bytes]:
    _require_hv1(envelope)
    uvk = unwrap_key(
        envelope["passwordWrappedUvk"],
        master_password,
        str(envelope["vaultId"]),
        "password-wrap",
    )
    return decrypt_vault(envelope, uvk), uvk


def open_with_recovery(
    envelope: dict[str, Any], recovery_code: str
) -> tuple[dict[str, Any], bytes]:
    _require_hv1(envelope)
    last_error: Exception | None = None
    candidates = [
        part.strip() for part in recovery_code.splitlines() if part.strip()
    ] or [recovery_code.strip()]
    for candidate in candidates:
        for wrapped in envelope.get("recoveryWrappedUvk") or []:
            try:
                uvk = unwrap_key(
                    wrapped, candidate, str(envelope["vaultId"]), "recovery-wrap"
                )
                return decrypt_vault(envelope, uvk), uvk
            except Hv1Error as exc:
                last_error = exc
    raise Hv1Error("Recovery code could not unlock this vault.") from last_error


def decrypt_vault(envelope: dict[str, Any], uvk: bytes) -> dict[str, Any]:
    _require_hv1(envelope)
    vault_id = str(envelope["vaultId"])
    revision = int(envelope.get("revision") or 1)
    meta = json.loads(
        open_sealed(uvk, envelope["meta"], aad("meta", vault_id, revision)).decode(
            "utf-8"
        )
    )
    accounts = []
    tombstones = []
    for item in envelope.get("items") or []:
        item_id = str(item["id"])
        item_revision = int(item["revision"])
        plaintext = open_sealed(uvk, item, aad("item", item_id, item_revision))
        if item.get("deleted"):
            tombstones.append(
                {"id": item_id, "revision": item_revision, "deleted": True}
            )
            continue
        account = json.loads(plaintext.decode("utf-8"))
        accounts.append(account)
    return {
        "version": 1,
        "accounts": accounts,
        "tombstones": tombstones,
        "totpSecret": str(meta.get("totpSecret") or ""),
        "unlockCredentialId": str(meta.get("unlockCredentialId") or ""),
        "billingEmail": str(meta.get("billingEmail") or ""),
        "rotationDays": int(meta.get("rotationDays") or 90),
    }


def reset_password(
    envelope: dict[str, Any], recovery_code: str, new_master_password: str
) -> dict[str, Any]:
    _vault, uvk = open_with_recovery(envelope, recovery_code)
    updated = dict(envelope)
    updated["passwordWrappedUvk"] = wrap_key(
        uvk, new_master_password, str(envelope["vaultId"]), "password-wrap"
    )
    updated["revision"] = int(envelope.get("revision") or 1) + 1
    updated["updatedAt"] = utc_stamp()
    vault = decrypt_vault(envelope, uvk)
    return reseal(updated, uvk, vault)


def bump_revision(
    envelope: dict[str, Any], uvk: bytes, vault: dict[str, Any]
) -> dict[str, Any]:
    updated = dict(envelope)
    updated["revision"] = int(envelope.get("revision") or 1) + 1
    return reseal(updated, uvk, vault)


def _require_hv1(envelope: dict[str, Any]) -> None:
    if not is_hv1(envelope):
        raise Hv1Error("Vault envelope is not hv1.")
    for field in (
        "userId",
        "vaultId",
        "passwordWrappedUvk",
        "recoveryWrappedUvk",
        "meta",
        "items",
    ):
        if field not in envelope:
            raise Hv1Error("Vault envelope is missing a required field.")
