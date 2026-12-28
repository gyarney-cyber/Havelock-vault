"""Encryption helpers for the local password vault."""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from recovery_key import generate_recovery_key


class VaultCryptoError(Exception):
    """Raised when encrypted vault data cannot be decrypted."""


@dataclass(frozen=True)
class CryptoService:
    """Encrypt and decrypt vault payloads with zero-knowledge key wrapping."""

    iterations: int = 390_000
    salt_size: int = 16
    argon2_time_cost: int = 3
    argon2_memory_kib: int = 65_536
    argon2_parallelism: int = 4

    def create_vault(
        self,
        plaintext: bytes,
        master_password: str,
        recovery_key: str | None = None,
    ) -> tuple[bytes, str]:
        """Create a v2 vault envelope and return serialized bytes plus recovery key."""
        phrase = recovery_key or generate_recovery_key()
        vault_key = secrets.token_bytes(32)
        envelope = {
            "version": 3,
            "kdf": "argon2id",
            "cipher": "aes-256-gcm",
            "password_wrapped_key": self._wrap_key_v3(vault_key, master_password),
            "recovery_wrapped_key": self._wrap_key_v3(vault_key, phrase),
            "vault_payload": self._seal(vault_key, plaintext),
        }
        return json.dumps(envelope, indent=2).encode("utf-8"), phrase

    def decrypt(self, encrypted_payload: bytes, master_password: str) -> bytes:
        """Decrypt a vault envelope using the master password."""
        envelope = self._load_envelope(encrypted_payload)
        version = envelope.get("version")
        if version == 3:
            vault_key = self._unwrap_key_v3(envelope["password_wrapped_key"], master_password)
            return self._open(vault_key, envelope["vault_payload"])
        if version == 2:
            vault_key = self._unwrap_key(envelope["password_wrapped_key"], master_password)
            return self._decrypt_payload(vault_key, envelope["vault_payload"])
        return self._decrypt_legacy(envelope, master_password)

    def decrypt_with_recovery(self, encrypted_payload: bytes, recovery_key: str) -> bytes:
        """Decrypt a v2 vault envelope using the recovery key phrase."""
        envelope = self._load_envelope(encrypted_payload)
        version = envelope.get("version")
        if version == 3:
            vault_key = self._unwrap_key_v3(envelope["recovery_wrapped_key"], recovery_key)
            return self._open(vault_key, envelope["vault_payload"])
        if version != 2:
            raise VaultCryptoError(
                "This vault was created before recovery keys were available.",
            )
        vault_key = self._unwrap_key(envelope["recovery_wrapped_key"], recovery_key)
        return self._decrypt_payload(vault_key, envelope["vault_payload"])

    def reset_master_password(
        self,
        encrypted_payload: bytes,
        recovery_key: str,
        new_master_password: str,
    ) -> bytes:
        """Replace only the password-wrapped key after recovery-key unlock."""
        envelope = self._load_envelope(encrypted_payload)
        version = envelope.get("version")
        if version == 3:
            vault_key = self._unwrap_key_v3(envelope["recovery_wrapped_key"], recovery_key)
            envelope["password_wrapped_key"] = self._wrap_key_v3(vault_key, new_master_password)
            return json.dumps(envelope, indent=2).encode("utf-8")
        if version != 2:
            raise VaultCryptoError(
                "This vault was created before recovery keys were available.",
            )

        vault_key = self._unwrap_key(envelope["recovery_wrapped_key"], recovery_key)
        envelope["password_wrapped_key"] = self._wrap_key(vault_key, new_master_password)
        return json.dumps(envelope, indent=2).encode("utf-8")

    def update_vault_payload(
        self,
        encrypted_payload: bytes,
        master_password: str,
        plaintext: bytes,
    ) -> bytes:
        """Re-encrypt vault data while keeping wrapped keys unchanged."""
        envelope = self._load_envelope(encrypted_payload)
        version = envelope.get("version")
        if version == 3:
            vault_key = self._unwrap_key_v3(envelope["password_wrapped_key"], master_password)
            envelope["vault_payload"] = self._seal(vault_key, plaintext)
            return json.dumps(envelope, indent=2).encode("utf-8")
        if version == 2:
            vault_key = self._unwrap_key(envelope["password_wrapped_key"], master_password)
            envelope["vault_payload"] = Fernet(vault_key).encrypt(plaintext).decode("ascii")
            return json.dumps(envelope, indent=2).encode("utf-8")
        return self._encrypt_legacy(plaintext, master_password)

    def supports_recovery(self, encrypted_payload: bytes) -> bool:
        """Return whether the vault file supports recovery-key reset."""
        try:
            envelope = self._load_envelope(encrypted_payload)
        except VaultCryptoError:
            return False
        return envelope.get("version") in {2, 3}

    def _argon2_key(self, secret: str, salt: bytes) -> bytes:
        if not secret:
            raise VaultCryptoError("Secret cannot be blank.")
        return hash_secret_raw(
            secret.encode("utf-8"),
            salt,
            time_cost=self.argon2_time_cost,
            memory_cost=self.argon2_memory_kib,
            parallelism=self.argon2_parallelism,
            hash_len=32,
            type=Type.ID,
        )

    def _wrap_key_v3(self, vault_key: bytes, secret: str) -> dict[str, Any]:
        salt = secrets.token_bytes(self.salt_size)
        nonce = secrets.token_bytes(12)
        token = AESGCM(self._argon2_key(secret, salt)).encrypt(nonce, vault_key, None)
        return {
            "kdf": "argon2id",
            "time_cost": self.argon2_time_cost,
            "memory_kib": self.argon2_memory_kib,
            "parallelism": self.argon2_parallelism,
            "salt": base64.urlsafe_b64encode(salt).decode("ascii"),
            "nonce": base64.urlsafe_b64encode(nonce).decode("ascii"),
            "token": base64.urlsafe_b64encode(token).decode("ascii"),
        }

    def _unwrap_key_v3(self, wrapped_key: dict[str, Any], secret: str) -> bytes:
        try:
            salt = base64.urlsafe_b64decode(wrapped_key["salt"].encode("ascii"))
            nonce = base64.urlsafe_b64decode(wrapped_key["nonce"].encode("ascii"))
            token = base64.urlsafe_b64decode(wrapped_key["token"].encode("ascii"))
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultCryptoError("Vault key wrapper is invalid.") from exc
        try:
            return AESGCM(self._argon2_key(secret, salt)).decrypt(nonce, token, None)
        except Exception as exc:
            raise VaultCryptoError("Recovery key or master password is incorrect.") from exc

    def _seal(self, vault_key: bytes, plaintext: bytes) -> dict[str, str]:
        nonce = secrets.token_bytes(12)
        token = AESGCM(vault_key).encrypt(nonce, plaintext, None)
        return {
            "nonce": base64.urlsafe_b64encode(nonce).decode("ascii"),
            "ciphertext": base64.urlsafe_b64encode(token).decode("ascii"),
        }

    def _open(self, vault_key: bytes, payload: dict[str, Any]) -> bytes:
        try:
            nonce = base64.urlsafe_b64decode(payload["nonce"].encode("ascii"))
            token = base64.urlsafe_b64decode(payload["ciphertext"].encode("ascii"))
            return AESGCM(vault_key).decrypt(nonce, token, None)
        except Exception as exc:
            raise VaultCryptoError("Vault payload could not be decrypted.") from exc

    def _wrap_key(self, vault_key: bytes, secret: str) -> dict[str, Any]:
        salt = secrets.token_bytes(self.salt_size)
        wrapper = self._fernet(secret, salt)
        return {
            "kdf": "PBKDF2HMAC-SHA256",
            "iterations": self.iterations,
            "salt": base64.urlsafe_b64encode(salt).decode("ascii"),
            "token": wrapper.encrypt(vault_key).decode("ascii"),
        }

    def _unwrap_key(self, wrapped_key: dict[str, Any], secret: str) -> bytes:
        try:
            salt = base64.urlsafe_b64decode(wrapped_key["salt"].encode("ascii"))
            token = wrapped_key["token"].encode("ascii")
            iterations = int(wrapped_key["iterations"])
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultCryptoError("Vault key wrapper is invalid.") from exc

        try:
            return self._fernet(secret, salt, iterations).decrypt(token)
        except InvalidToken as exc:
            raise VaultCryptoError("Recovery key or master password is incorrect.") from exc

    def _decrypt_payload(self, vault_key: bytes, payload_token: str) -> bytes:
        try:
            return Fernet(vault_key).decrypt(payload_token.encode("ascii"))
        except InvalidToken as exc:
            raise VaultCryptoError("Vault payload could not be decrypted.") from exc

    def _decrypt_legacy(self, envelope: dict[str, Any], master_password: str) -> bytes:
        try:
            salt = base64.urlsafe_b64decode(envelope["salt"].encode("ascii"))
            token = envelope["token"].encode("ascii")
            iterations = int(envelope["iterations"])
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultCryptoError("Vault file is not in a supported format.") from exc

        try:
            return self._fernet(master_password, salt, iterations).decrypt(token)
        except InvalidToken as exc:
            raise VaultCryptoError("Master password is incorrect.") from exc

    def _encrypt_legacy(self, plaintext: bytes, master_password: str) -> bytes:
        salt = secrets.token_bytes(self.salt_size)
        token = self._fernet(master_password, salt).encrypt(plaintext)
        envelope = {
            "version": 1,
            "kdf": "PBKDF2HMAC-SHA256",
            "iterations": self.iterations,
            "salt": base64.urlsafe_b64encode(salt).decode("ascii"),
            "token": token.decode("ascii"),
        }
        return json.dumps(envelope, indent=2).encode("utf-8")

    def _load_envelope(self, encrypted_payload: bytes) -> dict[str, Any]:
        try:
            envelope = json.loads(encrypted_payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCryptoError("Vault file is not in a supported format.") from exc
        if not isinstance(envelope, dict):
            raise VaultCryptoError("Vault file is not in a supported format.")
        return envelope

    def _fernet(
        self,
        secret: str,
        salt: bytes,
        iterations: int | None = None,
    ) -> Fernet:
        if not secret:
            raise VaultCryptoError("Secret cannot be blank.")

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations or self.iterations,
        )
        key = base64.urlsafe_b64encode(kdf.derive(secret.encode("utf-8")))
        return Fernet(key)
