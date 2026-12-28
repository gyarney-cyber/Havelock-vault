"""Encrypted vault persistence for password entries."""

from __future__ import annotations

import json
from pathlib import Path

from platformdirs import user_data_path

from crypto_service import CryptoService, VaultCryptoError
from hv1 import (
    Hv1Error,
    bump_revision,
    create_envelope,
    is_hv1,
    open_with_password,
    reset_password,
)
from migrate_vault import MigrationError, migrate_to_hv1, rollback_backup, write_backup
from models import AccountEntry, VaultData
from recovery_key import generate_recovery_codes


class VaultStoreError(Exception):
    """Raised when the vault cannot be loaded or saved."""


class VaultStore:
    """Load, save, and mutate the encrypted password vault."""

    def __init__(
        self,
        vault_path: Path | None = None,
        crypto_service: CryptoService | None = None,
    ) -> None:
        self.vault_path = vault_path or user_data_path(
            "HAVELOCKVault",
            "HAVELOCK",
        ).joinpath("vault.enc")
        self.crypto_service = crypto_service or CryptoService()
        self.data = VaultData()
        self._master_password: str | None = None
        self._envelope_bytes: bytes | None = None
        self._uvk: bytes | None = None
        self.migrated_recovery_codes: list[str] = []
        self.migration_conflicts: list[dict] = []

    @property
    def exists(self) -> bool:
        """Return whether a vault file already exists."""
        return self.vault_path.exists()

    @property
    def supports_recovery(self) -> bool:
        """Return whether the on-disk vault supports recovery-key reset."""
        if not self.exists:
            return False
        payload = self.vault_path.read_bytes()
        if is_hv1(payload):
            return True
        return self.crypto_service.supports_recovery(payload)

    def create(self, master_password: str) -> tuple[VaultData, str]:
        """Create a new encrypted vault and return data plus recovery codes."""
        self._require_master_password(master_password)
        self.data = VaultData()
        codes = generate_recovery_codes()
        envelope, uvk = create_envelope(
            json.loads(self.data.model_dump_json()),
            master_password,
            codes,
            user_id="local-vault",
        )
        envelope_bytes = json.dumps(envelope, indent=2).encode("utf-8")
        self._write_envelope(envelope_bytes)
        self._master_password = master_password
        self._envelope_bytes = envelope_bytes
        self._uvk = uvk
        return self.data, "\n".join(codes)

    def unlock(self, master_password: str) -> VaultData:
        """Load and decrypt the existing vault, migrating legacy files to hv1."""
        self._require_master_password(master_password)
        if not self.vault_path.exists():
            raise VaultStoreError("Vault does not exist yet.")

        try:
            envelope_bytes = self.vault_path.read_bytes()
            if is_hv1(envelope_bytes):
                vault, uvk = open_with_password(
                    json.loads(envelope_bytes.decode("utf-8")), master_password
                )
                self.data = self._vault_from_hv1(vault)
                self._uvk = uvk
            else:
                self._migrate_legacy(envelope_bytes, master_password)
                envelope_bytes = self.vault_path.read_bytes()
        except OSError as exc:
            raise VaultStoreError("Could not read vault file.") from exc
        except Hv1Error as exc:
            raise VaultCryptoError(
                "Recovery key or master password is incorrect."
            ) from exc
        except (ValueError, MigrationError) as exc:
            raise VaultStoreError(str(exc) or "Vault contents are invalid.") from exc

        self._master_password = master_password
        self._envelope_bytes = envelope_bytes
        return self.data

    def reset_master_password(
        self, recovery_key: str, new_master_password: str
    ) -> VaultData:
        """Reset the master password using a recovery code or legacy phrase."""
        self._require_master_password(new_master_password)
        if not self.vault_path.exists():
            raise VaultStoreError("Vault does not exist yet.")

        try:
            envelope_bytes = self.vault_path.read_bytes()
            if is_hv1(envelope_bytes):
                envelope = json.loads(envelope_bytes.decode("utf-8"))
                updated = reset_password(envelope, recovery_key, new_master_password)
                vault, uvk = open_with_password(updated, new_master_password)
                self.data = self._vault_from_hv1(vault)
                updated_bytes = json.dumps(updated, indent=2).encode("utf-8")
                self._uvk = uvk
            else:
                updated_bytes = self.crypto_service.reset_master_password(
                    envelope_bytes,
                    recovery_key.strip(),
                    new_master_password,
                )
                decrypted_payload = self.crypto_service.decrypt(
                    updated_bytes, new_master_password
                )
                self.data = VaultData.model_validate_json(
                    decrypted_payload.decode("utf-8")
                )
                self._write_envelope(updated_bytes)
                self._migrate_legacy(updated_bytes, new_master_password)
                updated_bytes = self.vault_path.read_bytes()
            self._write_envelope(updated_bytes)
        except Hv1Error as exc:
            raise VaultCryptoError(
                "Recovery key or master password is incorrect."
            ) from exc
        except VaultCryptoError:
            raise
        except OSError as exc:
            raise VaultStoreError("Could not update vault file.") from exc
        except ValueError as exc:
            raise VaultStoreError("Vault contents are invalid.") from exc

        self._master_password = new_master_password
        self._envelope_bytes = updated_bytes
        return self.data

    def save(self) -> None:
        """Encrypt and write the current vault data to disk."""
        if self._master_password is None or self._envelope_bytes is None:
            raise VaultStoreError("Unlock or create the vault before saving.")

        try:
            if is_hv1(self._envelope_bytes) and self._uvk is not None:
                envelope = json.loads(self._envelope_bytes.decode("utf-8"))
                vault = json.loads(self.data.model_dump_json())
                vault["totpSecret"] = ""
                vault["unlockCredentialId"] = ""
                self.data.totp_secret = ""
                vault["billingEmail"] = self.data.billing_email
                vault["rotationDays"] = self.data.rotation_days
                vault["tombstones"] = list(self.data.tombstones)
                updated = bump_revision(envelope, self._uvk, vault)
                encrypted_payload = json.dumps(updated, indent=2).encode("utf-8")
            else:
                payload = self.data.model_dump_json().encode("utf-8")
                encrypted_payload = self.crypto_service.update_vault_payload(
                    self._envelope_bytes,
                    self._master_password,
                    payload,
                )
            self._write_envelope(encrypted_payload)
            self._envelope_bytes = encrypted_payload
        except OSError as exc:
            raise VaultStoreError("Could not save vault file.") from exc

    def rollback_migration(self) -> None:
        """Restore the pre-hv1 backup of the local vault file."""
        rollback_backup(self.vault_path)
        self._master_password = None
        self._envelope_bytes = None
        self._uvk = None

    def add_or_update(self, entry: AccountEntry) -> None:
        """Add or update an account entry and persist the vault."""
        self.data.upsert_account(entry)
        self.save()

    def delete(self, account_id: str) -> bool:
        """Delete an account entry and persist when changed."""
        deleted = self.data.delete_account(account_id)
        if deleted:
            self.save()
        return deleted

    def get(self, account_id: str) -> AccountEntry | None:
        """Return an account by id."""
        return next(
            (account for account in self.data.accounts if account.id == account_id),
            None,
        )

    def _migrate_legacy(self, envelope_bytes: bytes, master_password: str) -> None:
        write_backup(self.vault_path, envelope_bytes)
        envelope, codes, conflicts = migrate_to_hv1(
            master_password,
            user_id="local-vault",
            local_payload=envelope_bytes,
        )
        vault, uvk = open_with_password(envelope, master_password)
        self.data = self._vault_from_hv1(vault)
        self._uvk = uvk
        self.migrated_recovery_codes = codes
        self.migration_conflicts = conflicts
        self._write_envelope(json.dumps(envelope, indent=2).encode("utf-8"))

    def _vault_from_hv1(self, vault: dict) -> VaultData:
        accounts = []
        for raw in vault.get("accounts") or []:
            accounts.append(
                AccountEntry.model_validate(
                    {
                        "id": raw.get("id"),
                        "service": raw.get("service"),
                        "username": raw.get("username"),
                        "password": raw.get("password"),
                        "url": raw.get("url") or "",
                        "uris": raw.get("uris") or [],
                        "email_alias": raw.get("email_alias")
                        or raw.get("emailAlias")
                        or "",
                        "notes": raw.get("notes") or "",
                        "totp_secret": raw.get("totp_secret")
                        or raw.get("totpSecret")
                        or "",
                        "webauthn": raw.get("webauthn") or [],
                        **(
                            {
                                "updated_at": raw.get("updated_at")
                                or raw.get("updatedAt")
                            }
                            if raw.get("updated_at") or raw.get("updatedAt")
                            else {}
                        ),
                    }
                )
            )
        return VaultData(
            accounts=accounts,
            totp_secret="",
            billing_email=str(
                vault.get("billingEmail") or vault.get("billing_email") or ""
            ),
            rotation_days=int(
                vault.get("rotationDays") or vault.get("rotation_days") or 90
            ),
            tombstones=list(vault.get("tombstones") or []),
        )

    def _write_envelope(self, envelope_bytes: bytes) -> None:
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        self.vault_path.write_bytes(envelope_bytes)
        self.vault_path.chmod(0o600)

    @staticmethod
    def _require_master_password(master_password: str) -> None:
        if not master_password:
            raise VaultStoreError("Master password cannot be blank.")
