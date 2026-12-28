"""Validated data models for saved password entries."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utc_now() -> datetime:
    """Return a timezone-aware timestamp for model defaults."""
    return datetime.now(timezone.utc)


class WebAuthnCredential(BaseModel):
    """A passkey stored inside the encrypted item. The server never sees this."""

    credential_id: str = Field(min_length=1, max_length=512)
    public_key: str = ""
    private_key: str = ""
    rp_id: str = ""
    user_name: str = ""
    sign_count: int = 0
    transports: list[str] = Field(default_factory=list)


class AccountEntry(BaseModel):
    """A single saved account in the encrypted vault."""

    model_config = ConfigDict(str_strip_whitespace=True)

    id: str = Field(default_factory=lambda: uuid4().hex)
    service: str = Field(min_length=1, max_length=120)
    username: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=1)
    url: str = ""
    uris: list[str] = Field(default_factory=list)
    email_alias: str = ""
    notes: str = ""
    totp_secret: str = ""
    webauthn: list[WebAuthnCredential] = Field(default_factory=list)
    last_opened: datetime | None = None
    password_set_at: datetime | None = None
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator("service", "username", "password")
    @classmethod
    def require_visible_text(cls, value: str) -> str:
        """Reject strings that contain only whitespace."""
        if not value.strip():
            raise ValueError("Field cannot be blank.")
        return value

    def with_updates(self, **changes: Any) -> "AccountEntry":
        """Return a validated copy with a refreshed timestamp."""
        return AccountEntry.model_validate(
            {**self.model_dump(), **changes, "updated_at": utc_now()},
        )


class VaultData(BaseModel):
    """Serializable payload stored inside the encrypted vault file."""

    version: int = 1
    accounts: list[AccountEntry] = Field(default_factory=list)
    totp_secret: str = ""
    billing_email: str = ""
    rotation_days: int = 90
    tombstones: list[dict] = Field(default_factory=list)

    def sorted_accounts(self) -> list[AccountEntry]:
        """Return accounts in a stable display order."""
        return sorted(
            self.accounts,
            key=lambda account: (
                account.last_opened is None,
                -(account.last_opened.timestamp() if account.last_opened else 0),
                account.service.lower(),
                account.username.lower(),
            ),
        )

    def upsert_account(self, entry: AccountEntry) -> None:
        """Insert or replace an account entry by id."""
        for index, existing in enumerate(self.accounts):
            if existing.id == entry.id:
                self.accounts[index] = entry
                return
        self.accounts.append(entry)

    def delete_account(self, account_id: str) -> bool:
        """Delete an account by id and return whether anything changed."""
        original_count = len(self.accounts)
        self.accounts = [
            account for account in self.accounts if account.id != account_id
        ]
        changed = len(self.accounts) != original_count
        if changed:
            self.tombstones = [
                stone for stone in self.tombstones if stone.get("id") != account_id
            ]
            self.tombstones.append({"id": account_id, "deleted": True})
        return changed
