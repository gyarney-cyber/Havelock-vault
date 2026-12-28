"""Zero-knowledge sync API for HAVELOCK Vault.

The API stores encrypted vault envelopes only. It must not receive master
passwords, plaintext account credentials, or decrypted vault keys.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, Header, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

try:
    from audit_log import append_event, ensure_audit_columns
    from billing import (
        PLAN_CATALOG,
        BillingConfigError,
        apply_stripe_event,
        create_checkout_session,
        create_portal_session,
        ensure_billing_tables,
        ensure_subscription_columns,
        entitlement_for,
        is_sync_entitled,
        verify_webhook,
    )
    from device_auth import (
        PAIR_TTL_SECONDS,
        device_count,
        ensure_device_tables,
        hash_secret,
        match_code,
        public_device,
        require_device,
    )
    from features import allows, deployment_mode

    from device_crypto import fingerprint
except ImportError:
    from api.audit_log import append_event, ensure_audit_columns
    from api.billing import (
        PLAN_CATALOG,
        BillingConfigError,
        apply_stripe_event,
        create_checkout_session,
        create_portal_session,
        ensure_billing_tables,
        ensure_subscription_columns,
        entitlement_for,
        is_sync_entitled,
        verify_webhook,
    )
    from api.device_auth import (
        PAIR_TTL_SECONDS,
        device_count,
        ensure_device_tables,
        hash_secret,
        match_code,
        public_device,
        require_device,
    )
    from api.features import allows, deployment_mode
    from device_crypto import fingerprint

try:
    from server_setup import database_path as _default_database_path
except ImportError:

    def _default_database_path() -> Path:
        return Path(__file__).with_name("havelock_sync.sqlite3")


DATABASE_PATH = Path(os.environ.get("HAVELOCK_DATABASE") or _default_database_path())
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_REQUESTS = 400

app = FastAPI(
    title="HAVELOCK Vault Sync API",
    description="Stores encrypted vault envelopes for zero-knowledge sync.",
    version="0.1.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://localhost:5173",
        "https://127.0.0.1:5173",
    ],
    allow_origin_regex=(
        r"https?://(localhost|127\.0\.0\.1|"
        r"10(?:\.\d{1,3}){3}|"
        r"192\.168(?:\.\d{1,3}){2}|"
        r"172\.(?:1[6-9]|2\d|3[0-1])(?:\.\d{1,3}){2})"
        r"(:\d+)?$"
    ),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

request_log: dict[str, deque[float]] = defaultdict(deque)


class WrappedVaultKey(BaseModel):
    """Encrypted vault key wrapper created by the client."""

    salt: str
    iv: str
    ciphertext: str
    iterations: int = Field(gt=0)
    kdf: str


class VaultPayload(BaseModel):
    """Encrypted vault contents created by the client."""

    iv: str
    ciphertext: str


class VaultEnvelope(BaseModel):
    """Encrypted sync payload. The API treats ciphertext as opaque data."""

    version: int = Field(ge=1)
    userId: str = Field(min_length=3, max_length=255)
    passwordWrappedKey: WrappedVaultKey
    recoveryWrappedKey: WrappedVaultKey
    vaultPayload: VaultPayload
    revision: int = Field(ge=1)
    updatedAt: str


class UserCreate(BaseModel):
    """Minimal account record for sync ownership."""

    email: str = Field(min_length=3, max_length=255)


class DeviceCreate(BaseModel):
    """Device registration metadata."""

    deviceName: str = Field(min_length=1, max_length=120)
    platform: str = Field(min_length=1, max_length=80)


def connect() -> sqlite3.Connection:
    """Open the SQLite database used by the development API."""
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    """Create development tables when they do not exist."""
    with connect() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                created_at REAL NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                user_email TEXT NOT NULL,
                device_name TEXT NOT NULL,
                platform TEXT NOT NULL,
                created_at REAL NOT NULL,
                FOREIGN KEY (user_email) REFERENCES users(email)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS vaults (
                user_email TEXT PRIMARY KEY,
                revision INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                FOREIGN KEY (user_email) REFERENCES users(email)
            )
            """
        )
        ensure_subscription_columns(connection)
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS organizations (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                owner_email TEXT NOT NULL UNIQUE,
                seat_limit INTEGER,
                quantity INTEGER NOT NULL DEFAULT 1,
                stripe_customer_id TEXT,
                subscription_id TEXT,
                plan TEXT,
                subscription_status TEXT,
                current_period_end REAL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS memberships (
                org_id TEXT NOT NULL,
                user_email TEXT NOT NULL,
                role TEXT NOT NULL,
                PRIMARY KEY (org_id, user_email)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS collections (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                name TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS collection_keys (
                collection_id TEXT NOT NULL,
                user_email TEXT NOT NULL,
                wrapped_key TEXT NOT NULL,
                PRIMARY KEY (collection_id, user_email)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS vault_items (
                id TEXT PRIMARY KEY,
                collection_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                ciphertext TEXT NOT NULL,
                nonce TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS api_tokens (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                scopes TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS attachments (
                id TEXT PRIMARY KEY,
                item_id TEXT NOT NULL,
                byte_size INTEGER NOT NULL,
                ciphertext TEXT NOT NULL,
                nonce TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS session_commands (
                user_email TEXT PRIMARY KEY,
                revision INTEGER NOT NULL,
                action TEXT NOT NULL,
                updated_at REAL NOT NULL,
                FOREIGN KEY (user_email) REFERENCES users(email)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_email TEXT,
                device_id TEXT,
                org_id TEXT,
                event_type TEXT NOT NULL,
                created_at REAL NOT NULL,
                prev_hash TEXT,
                row_hash TEXT
            )
            """
        )
        ensure_audit_columns(connection)
        ensure_device_tables(connection)
        share_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(shares)").fetchall()
        }
        if share_columns and "needs_rotation" not in share_columns:
            connection.execute(
                "ALTER TABLE shares ADD COLUMN needs_rotation INTEGER NOT NULL DEFAULT 0"
            )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS shares (
                id TEXT PRIMARY KEY,
                owner_email TEXT NOT NULL,
                name TEXT NOT NULL,
                revision INTEGER NOT NULL,
                needs_rotation INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS share_members (
                share_id TEXT NOT NULL,
                user_email TEXT NOT NULL,
                role TEXT NOT NULL,
                hpke_public_key TEXT NOT NULL,
                sign_public_key TEXT NOT NULL,
                membership_sig TEXT NOT NULL,
                revision INTEGER NOT NULL,
                PRIMARY KEY (share_id, user_email)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS share_keys (
                share_id TEXT NOT NULL,
                user_email TEXT NOT NULL,
                wrapped_key TEXT NOT NULL,
                PRIMARY KEY (share_id, user_email)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS share_items (
                id TEXT PRIMARY KEY,
                share_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                ciphertext TEXT NOT NULL,
                nonce TEXT NOT NULL,
                wrapped_item_key TEXT NOT NULL,
                signature TEXT NOT NULL,
                writer_email TEXT NOT NULL
            )
            """
        )


@app.on_event("startup")
def startup() -> None:
    """Prepare local development storage."""
    initialize_database()
    if (
        os.environ.get("HAVELOCK_DATA_DIR")
        or os.environ.get("HAVELOCK_IN_DOCKER") == "1"
    ):
        try:
            from server_backup import BackupError, create_encrypted_backup

            if DATABASE_PATH.exists():
                create_encrypted_backup(source=DATABASE_PATH)
        except (BackupError, OSError, ImportError):
            return


@app.middleware("http")
async def rate_limit(request: Request, call_next: Any) -> Response:
    """Apply lightweight per-IP rate limiting for the development API."""
    client = request.client.host if request.client else "unknown"
    now = time.time()
    events = request_log[client]
    while events and now - events[0] > RATE_LIMIT_WINDOW_SECONDS:
        events.popleft()
    if len(events) >= RATE_LIMIT_REQUESTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Try again shortly.",
        )
    events.append(now)
    return await call_next(request)


def audit(
    user_email: str | None,
    device_id: str | None,
    event_type: str,
    org_id: str | None = None,
) -> None:
    """Record a non-sensitive audit event on the hash chain."""
    with connect() as connection:
        append_event(
            connection,
            user_email=user_email,
            device_id=device_id,
            org_id=org_id,
            event_type=event_type,
        )


def plan_for(connection: sqlite3.Connection, email: str) -> str:
    """Return the stored plan code for an email."""
    summary = entitlement_for(connection, email)
    return str(summary.get("plan") or "community")


def require_feature(connection: sqlite3.Connection, email: str, feature: str) -> None:
    """Reject the request when the caller's active plan does not include the feature."""
    if deployment_mode() == "self_hosted":
        return
    summary = entitlement_for(connection, email)
    paid = bool(summary.get("cloudSync"))
    if not paid and feature not in {"vault", "totp_unlock"}:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=f"The current plan does not include {feature}.",
        )
    if not allows(str(summary.get("plan")), feature):
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=f"The current plan does not include {feature}.",
        )


@app.get("/health")
def health() -> dict[str, str]:
    """Return API health."""
    return {"status": "ok", "service": "havelock-vault-sync"}


def _setup_token() -> str:
    configured = os.environ.get("HAVELOCK_SETUP_TOKEN", "").strip()
    if configured:
        return configured
    try:
        from server_setup import load_or_create_secrets

        return load_or_create_secrets().get("setupToken", "")
    except (OSError, KeyError, ImportError, ValueError):
        return ""


def _admin_token() -> str:
    try:
        from server_setup import load_or_create_secrets

        return load_or_create_secrets()["adminToken"]
    except (OSError, KeyError, ImportError, ValueError):
        return os.environ.get("HAVELOCK_ADMIN_TOKEN", "")


def _require_admin(request: Request) -> None:
    expected = _admin_token()
    provided = request.headers.get("x-havelock-admin", "")
    if not expected or provided != expected:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin token required.",
        )


@app.get("/admin", response_class=HTMLResponse)
def admin_page() -> str:
    """Show TLS and backup status. This page cannot unlock a vault or approve a device."""
    try:
        from server_backup import backup_status
        from server_setup import public_url, tls_enabled
    except ImportError:
        from api.server_backup import backup_status  # type: ignore
        from api.server_setup import public_url, tls_enabled  # type: ignore
    status_payload = backup_status()
    tls = "on" if tls_enabled() else "off"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Havelock Vault server</title></head>
<body>
<h1>Havelock Vault server</h1>
<p>TLS: {tls}</p>
<p>Public URL: {public_url()}</p>
<p>Latest backup: {status_payload.get("latestBackup") or "none"}</p>
<p>Backup count: {status_payload.get("backupCount")}</p>
<p>This page cannot unlock a vault or approve a device.</p>
</body></html>"""


@app.get("/admin/status")
def admin_status(request: Request) -> dict[str, object]:
    _require_admin(request)
    from server_backup import backup_status
    from server_setup import public_url, tls_enabled

    with connect() as connection:
        events = connection.execute(
            "SELECT event_type, created_at FROM audit_events ORDER BY id DESC LIMIT 20"
        ).fetchall()
    return {
        "tls": tls_enabled(),
        "publicUrl": public_url(),
        "backup": backup_status(),
        "events": [
            {"type": row["event_type"], "createdAt": row["created_at"]}
            for row in events
        ],
    }


@app.post("/admin/backup")
def admin_backup(request: Request) -> dict[str, str]:
    _require_admin(request)
    from server_backup import create_encrypted_backup

    path = create_encrypted_backup(source=DATABASE_PATH)
    audit(None, None, "server.backup")
    return {"backup": path.name}


@app.post("/admin/restore")
def admin_restore(request: Request, backup: str) -> dict[str, str]:
    _require_admin(request)
    from server_backup import BackupError, restore_encrypted_backup
    from server_setup import backup_dir

    path = backup_dir() / Path(backup).name
    try:
        restore_encrypted_backup(path, destination=DATABASE_PATH)
    except BackupError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    initialize_database()
    audit(None, None, "server.restore")
    return {"restored": path.name}


class DeviceBootstrap(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    deviceName: str = Field(min_length=1, max_length=120)
    platform: str = Field(min_length=1, max_length=80)
    signPublicKey: str = Field(min_length=16)
    hpkePublicKey: str = Field(min_length=16)
    setupToken: str = Field(min_length=8, max_length=128)


class PairClaim(BaseModel):
    ticketId: str
    secret: str
    deviceName: str = Field(min_length=1, max_length=120)
    platform: str = Field(min_length=1, max_length=80)
    signPublicKey: str = Field(min_length=16)
    hpkePublicKey: str = Field(min_length=16)


class PairApprove(BaseModel):
    ticketId: str
    signature: str
    server: str
    sessionId: str
    requestDevice: str
    action: str
    expiresAt: float
    nonce: str
    matchCode: str


@app.post("/devices/bootstrap", status_code=status.HTTP_201_CREATED)
def bootstrap_device(payload: DeviceBootstrap) -> dict[str, str]:
    """Trust the first device for an account. Later devices need approval."""
    expected = _setup_token()
    provided = payload.setupToken.strip()
    if not expected or not secrets.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="The first device needs the server setup token.",
        )
    email = payload.email.strip().lower()
    device_id = f"dev_{secrets.token_hex(8)}"
    with connect() as connection:
        ensure_device_tables(connection)
        if device_count(connection, email) > 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This account already has a trusted device. Pair from that device.",
            )
        connection.execute(
            "INSERT OR IGNORE INTO users (email, created_at) VALUES (?, ?)",
            (email, time.time()),
        )
        connection.execute(
            """
            INSERT INTO trusted_devices (
                id, user_email, device_name, platform, sign_public_key,
                hpke_public_key, fingerprint, created_at, revoked
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                device_id,
                email,
                payload.deviceName,
                payload.platform,
                payload.signPublicKey,
                payload.hpkePublicKey,
                fingerprint(payload.signPublicKey),
                time.time(),
            ),
        )
    audit(email, device_id, "device.bootstrapped")
    return {"deviceId": device_id, "fingerprint": fingerprint(payload.signPublicKey)}


@app.post("/pair/start")
async def start_pair(request: Request, email: str) -> dict[str, object]:
    """Create a one-time pairing ticket for the first phone or a later device."""
    normalized = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        device = await require_device(request, connection, normalized)
        ticket_id = f"pair_{secrets.token_hex(8)}"
        secret = secrets.token_urlsafe(24)
        code = match_code()
        expires = time.time() + PAIR_TTL_SECONDS
        connection.execute(
            """
            INSERT INTO pairing_tickets (
                id, user_email, secret_hash, approver_device_id, match_code, expires_at, used
            ) VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (ticket_id, normalized, hash_secret(secret), device["id"], code, expires),
        )
    return {
        "ticketId": ticket_id,
        "secret": secret,
        "matchCode": code,
        "expiresAt": expires,
        "approverFingerprint": device["fingerprint"],
        "email": normalized,
    }


@app.post("/pair/claim")
def claim_pair(payload: PairClaim) -> dict[str, object]:
    """Record a phone that scanned the pairing ticket. Approval is still required."""
    with connect() as connection:
        ensure_device_tables(connection)
        ticket = connection.execute(
            "SELECT * FROM pairing_tickets WHERE id = ?",
            (payload.ticketId,),
        ).fetchone()
        if ticket is None or ticket["used"] or ticket["expires_at"] < time.time():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Pairing ticket is not valid.",
            )
        if ticket["secret_hash"] != hash_secret(payload.secret):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Pairing ticket is not valid.",
            )
        if ticket["claimed_device_id"]:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Pairing ticket was already claimed.",
            )
        device_id = f"dev_{secrets.token_hex(8)}"
        connection.execute(
            """
            INSERT INTO trusted_devices (
                id, user_email, device_name, platform, sign_public_key,
                hpke_public_key, fingerprint, created_at, revoked
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                device_id,
                ticket["user_email"],
                payload.deviceName,
                payload.platform,
                payload.signPublicKey,
                payload.hpkePublicKey,
                fingerprint(payload.signPublicKey),
                time.time(),
            ),
        )
        connection.execute(
            "UPDATE pairing_tickets SET claimed_device_id = ? WHERE id = ?",
            (device_id, payload.ticketId),
        )
    return {
        "deviceId": device_id,
        "fingerprint": fingerprint(payload.signPublicKey),
        "matchCode": ticket["match_code"],
        "status": "pending",
    }


@app.get("/pair/{ticket_id}")
def pair_status(ticket_id: str, secret: str) -> dict[str, object]:
    with connect() as connection:
        ensure_device_tables(connection)
        ticket = connection.execute(
            "SELECT * FROM pairing_tickets WHERE id = ?",
            (ticket_id,),
        ).fetchone()
        if ticket is None or ticket["secret_hash"] != hash_secret(secret):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Pairing ticket was not found.",
            )
        claimed = None
        if ticket["claimed_device_id"]:
            claimed = connection.execute(
                "SELECT * FROM trusted_devices WHERE id = ?",
                (ticket["claimed_device_id"],),
            ).fetchone()
        return {
            "ticketId": ticket_id,
            "matchCode": ticket["match_code"],
            "expiresAt": ticket["expires_at"],
            "used": bool(ticket["used"]),
            "claimed": public_device(claimed) if claimed else None,
            "trusted": bool(claimed and claimed["revoked"] == 0),
        }


@app.post("/pair/approve")
async def approve_pair(
    payload: PairApprove, request: Request, email: str
) -> dict[str, object]:
    """Approve a claimed phone. The signature must bind server, session, and device."""
    normalized = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        approver = await require_device(request, connection, normalized)
        ticket = connection.execute(
            "SELECT * FROM pairing_tickets WHERE id = ?",
            (payload.ticketId,),
        ).fetchone()
        if (
            ticket is None
            or ticket["user_email"] != normalized
            or ticket["used"]
            or ticket["expires_at"] < time.time()
            or not ticket["claimed_device_id"]
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Pairing ticket is not valid.",
            )
        if (
            payload.matchCode != ticket["match_code"]
            or payload.sessionId != ticket["id"]
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Approval challenge did not match.",
            )
        try:
            from device_crypto import verify_approval

            verify_approval(
                approver["sign_public_key"],
                payload.signature,
                {
                    "server": payload.server,
                    "sessionId": payload.sessionId,
                    "requestDevice": payload.requestDevice,
                    "action": payload.action,
                    "expiresAt": payload.expiresAt,
                    "nonce": payload.nonce,
                    "matchCode": payload.matchCode,
                },
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Approval signature was rejected.",
            ) from exc
        if payload.requestDevice != ticket["claimed_device_id"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Approval is bound to another device.",
            )
        connection.execute(
            "UPDATE trusted_devices SET revoked = 0 WHERE id = ?",
            (ticket["claimed_device_id"],),
        )
        connection.execute(
            "UPDATE pairing_tickets SET used = 1 WHERE id = ?",
            (ticket["id"],),
        )
    audit(normalized, ticket["claimed_device_id"], "device.paired")
    return {"deviceId": ticket["claimed_device_id"], "status": "trusted"}


@app.get("/devices")
async def list_devices(request: Request, email: str) -> dict[str, object]:
    """List trusted devices for this account."""
    normalized = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        await require_device(request, connection, normalized)
        rows = connection.execute(
            """
            SELECT * FROM trusted_devices
            WHERE user_email = ? AND revoked = 0
            ORDER BY created_at
            """,
            (normalized,),
        ).fetchall()
    return {"devices": [public_device(row) for row in rows]}


@app.post("/devices/{device_id}/revoke")
async def revoke_device(device_id: str, request: Request, email: str) -> dict[str, str]:
    """Revoke another trusted device. A device cannot revoke itself here."""
    normalized = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        actor = await require_device(request, connection, normalized)
        if actor["id"] == device_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Use another trusted device to revoke this one.",
            )
        target = connection.execute(
            """
            SELECT * FROM trusted_devices
            WHERE id = ? AND user_email = ? AND revoked = 0
            """,
            (device_id, normalized),
        ).fetchone()
        if target is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Trusted device was not found.",
            )
        connection.execute(
            "UPDATE trusted_devices SET revoked = 1 WHERE id = ?",
            (device_id,),
        )
    audit(normalized, device_id, "device.revoked")
    return {"deviceId": device_id, "status": "revoked"}


class ShareCreate(BaseModel):
    id: str = Field(min_length=3, max_length=80)
    name: str = Field(min_length=1, max_length=120)
    wrappedKey: str = Field(min_length=16)
    membershipSignature: str = Field(min_length=16)
    hpkePublicKey: str = Field(min_length=16)
    signPublicKey: str = Field(min_length=16)


class ShareMemberBody(BaseModel):
    email: str
    role: str = Field(pattern="^(owner|editor|viewer)$")
    wrappedKey: str = Field(min_length=16)
    membershipSignature: str = Field(min_length=16)
    hpkePublicKey: str = Field(min_length=16)
    signPublicKey: str = Field(min_length=16)
    revision: int = Field(ge=1)


class ShareItemBody(BaseModel):
    id: str
    revision: int = Field(ge=1)
    ciphertext: str
    nonce: str
    wrappedItemKey: str
    signature: str


def _owner_device(connection: sqlite3.Connection, share_id: str) -> sqlite3.Row:
    share = connection.execute(
        "SELECT * FROM shares WHERE id = ?", (share_id,)
    ).fetchone()
    if share is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Share was not found."
        )
    owner = connection.execute(
        """
        SELECT * FROM trusted_devices
        WHERE user_email = ? AND revoked = 0
        ORDER BY created_at
        """,
        (share["owner_email"],),
    ).fetchone()
    if owner is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Share owner is not trusted.",
        )
    return owner


@app.get("/share/directory/{email}")
async def share_directory(email: str, request: Request, actor: str) -> dict[str, str]:
    """Return a person's public keys so the owner can verify the fingerprint."""
    actor_email = actor.strip().lower()
    target = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        await require_device(request, connection, actor_email)
        row = connection.execute(
            """
            SELECT * FROM trusted_devices
            WHERE user_email = ? AND revoked = 0
            ORDER BY created_at
            """,
            (target,),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="That person has no trusted device.",
            )
        from share_crypto import hpke_fingerprint

        return {
            "email": target,
            "hpkePublicKey": row["hpke_public_key"],
            "signPublicKey": row["sign_public_key"],
            "fingerprint": hpke_fingerprint(row["hpke_public_key"]),
        }


@app.post("/shares", status_code=status.HTTP_201_CREATED)
async def create_share(
    payload: ShareCreate, request: Request, email: str
) -> dict[str, str]:
    owner = email.strip().lower()
    share_id = payload.id.strip()
    with connect() as connection:
        ensure_device_tables(connection)
        device = await require_device(request, connection, owner)
        from share_crypto import ShareCryptoError, verify_membership

        membership = {
            "shareId": share_id,
            "memberEmail": owner,
            "role": "owner",
            "hpkePublicKey": payload.hpkePublicKey,
            "signPublicKey": payload.signPublicKey,
            "revision": 1,
        }
        try:
            verify_membership(
                device["sign_public_key"], payload.membershipSignature, membership
            )
        except ShareCryptoError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
            ) from exc
        if payload.hpkePublicKey != device["hpke_public_key"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Owner HPKE key did not match.",
            )
        connection.execute(
            "INSERT INTO shares (id, owner_email, name, revision) VALUES (?, ?, ?, 1)",
            (share_id, owner, payload.name),
        )
        connection.execute(
            """
            INSERT INTO share_members (
                share_id, user_email, role, hpke_public_key, sign_public_key, membership_sig, revision
            ) VALUES (?, ?, 'owner', ?, ?, ?, 1)
            """,
            (
                share_id,
                owner,
                payload.hpkePublicKey,
                payload.signPublicKey,
                payload.membershipSignature,
            ),
        )
        connection.execute(
            "INSERT INTO share_keys (share_id, user_email, wrapped_key) VALUES (?, ?, ?)",
            (share_id, owner, payload.wrappedKey),
        )
    audit(owner, device["id"], "share.created")
    return {"id": share_id}


@app.post("/shares/{share_id}/members")
async def add_share_member(
    share_id: str, payload: ShareMemberBody, request: Request, email: str
) -> dict[str, str]:
    actor = email.strip().lower()
    member = payload.email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        device = await require_device(request, connection, actor)
        share = connection.execute(
            "SELECT * FROM shares WHERE id = ?", (share_id,)
        ).fetchone()
        if share is None or share["owner_email"] != actor:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the owner can change membership.",
            )
        from share_crypto import ShareCryptoError, verify_membership

        membership = {
            "shareId": share_id,
            "memberEmail": member,
            "role": payload.role,
            "hpkePublicKey": payload.hpkePublicKey,
            "signPublicKey": payload.signPublicKey,
            "revision": payload.revision,
        }
        try:
            verify_membership(
                device["sign_public_key"], payload.membershipSignature, membership
            )
        except ShareCryptoError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
            ) from exc
        directory = connection.execute(
            """
            SELECT * FROM trusted_devices
            WHERE user_email = ? AND revoked = 0
            ORDER BY created_at
            """,
            (member,),
        ).fetchone()
        if directory is None or directory["hpke_public_key"] != payload.hpkePublicKey:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Member public key did not match the trusted device.",
            )
        connection.execute(
            """
            INSERT INTO share_members (
                share_id, user_email, role, hpke_public_key, sign_public_key, membership_sig, revision
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(share_id, user_email) DO UPDATE SET
                role = excluded.role,
                hpke_public_key = excluded.hpke_public_key,
                sign_public_key = excluded.sign_public_key,
                membership_sig = excluded.membership_sig,
                revision = excluded.revision
            """,
            (
                share_id,
                member,
                payload.role,
                payload.hpkePublicKey,
                payload.signPublicKey,
                payload.membershipSignature,
                payload.revision,
            ),
        )
        connection.execute(
            """
            INSERT INTO share_keys (share_id, user_email, wrapped_key) VALUES (?, ?, ?)
            ON CONFLICT(share_id, user_email) DO UPDATE SET wrapped_key = excluded.wrapped_key
            """,
            (share_id, member, payload.wrappedKey),
        )
        connection.execute(
            "UPDATE shares SET revision = ? WHERE id = ?",
            (payload.revision, share_id),
        )
    audit(actor, device["id"], "share.member_added")
    return {"shareId": share_id, "email": member, "role": payload.role}


@app.delete("/shares/{share_id}/members/{member_email}")
async def remove_share_member(
    share_id: str, member_email: str, request: Request, email: str
) -> dict[str, object]:
    actor = email.strip().lower()
    member = member_email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        device = await require_device(request, connection, actor)
        share = connection.execute(
            "SELECT * FROM shares WHERE id = ?", (share_id,)
        ).fetchone()
        if share is None or share["owner_email"] != actor:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the owner can remove a member.",
            )
        if member == actor:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="The owner cannot remove themselves here.",
            )
        connection.execute(
            "DELETE FROM share_members WHERE share_id = ? AND user_email = ?",
            (share_id, member),
        )
        connection.execute(
            "DELETE FROM share_keys WHERE share_id = ? AND user_email = ?",
            (share_id, member),
        )
        connection.execute(
            "UPDATE shares SET needs_rotation = 1 WHERE id = ?",
            (share_id,),
        )
    audit(actor, device["id"], "share.member_removed")
    return {
        "shareId": share_id,
        "email": member,
        "status": "removed",
        "needsRotation": True,
    }


class ShareRotate(BaseModel):
    revision: int = Field(ge=1)
    keys: dict[str, str]
    items: list[ShareItemBody]


@app.put("/shares/{share_id}/rotate")
async def rotate_share(
    share_id: str, payload: ShareRotate, request: Request, email: str
) -> dict[str, object]:
    """Replace wrapped collection keys and items after a member is removed."""
    actor = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        device = await require_device(request, connection, actor)
        share = connection.execute(
            "SELECT * FROM shares WHERE id = ?", (share_id,)
        ).fetchone()
        if share is None or share["owner_email"] != actor:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the owner can rotate share keys.",
            )
        members = connection.execute(
            "SELECT user_email FROM share_members WHERE share_id = ?",
            (share_id,),
        ).fetchall()
        remaining = {row["user_email"] for row in members}
        provided = {key.strip().lower() for key in payload.keys}
        if remaining != provided:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Rotation must wrap the new key to every remaining member.",
            )
        from share_crypto import ShareCryptoError, verify_write

        for item in payload.items:
            try:
                verify_write(
                    device["sign_public_key"],
                    item.signature,
                    {
                        "shareId": share_id,
                        "itemId": item.id,
                        "revision": item.revision,
                        "ciphertext": item.ciphertext,
                    },
                )
            except ShareCryptoError as exc:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
                ) from exc
        connection.execute("DELETE FROM share_keys WHERE share_id = ?", (share_id,))
        for member_email, wrapped in payload.keys.items():
            connection.execute(
                "INSERT INTO share_keys (share_id, user_email, wrapped_key) VALUES (?, ?, ?)",
                (share_id, member_email.strip().lower(), wrapped),
            )
        for item in payload.items:
            connection.execute(
                """
                INSERT INTO share_items (
                    id, share_id, revision, ciphertext, nonce, wrapped_item_key, signature, writer_email
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    revision = excluded.revision,
                    ciphertext = excluded.ciphertext,
                    nonce = excluded.nonce,
                    wrapped_item_key = excluded.wrapped_item_key,
                    signature = excluded.signature,
                    writer_email = excluded.writer_email
                """,
                (
                    item.id,
                    share_id,
                    item.revision,
                    item.ciphertext,
                    item.nonce,
                    item.wrappedItemKey,
                    item.signature,
                    actor,
                ),
            )
        connection.execute(
            "UPDATE shares SET revision = ?, needs_rotation = 0 WHERE id = ?",
            (payload.revision, share_id),
        )
    audit(actor, device["id"], "share.rotated")
    return {"shareId": share_id, "revision": payload.revision, "needsRotation": False}


@app.put("/shares/{share_id}/items")
async def put_share_item(
    share_id: str, payload: ShareItemBody, request: Request, email: str
) -> dict[str, str]:
    actor = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        device = await require_device(request, connection, actor)
        member = connection.execute(
            "SELECT * FROM share_members WHERE share_id = ? AND user_email = ?",
            (share_id, actor),
        ).fetchone()
        if member is None or member["role"] == "viewer":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Viewers cannot write shared items.",
            )
        from share_crypto import ShareCryptoError, verify_write

        try:
            verify_write(
                device["sign_public_key"],
                payload.signature,
                {
                    "shareId": share_id,
                    "itemId": payload.id,
                    "revision": payload.revision,
                    "ciphertext": payload.ciphertext,
                },
            )
        except ShareCryptoError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
            ) from exc
        connection.execute(
            """
            INSERT INTO share_items (
                id, share_id, revision, ciphertext, nonce, wrapped_item_key, signature, writer_email
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                revision = excluded.revision,
                ciphertext = excluded.ciphertext,
                nonce = excluded.nonce,
                wrapped_item_key = excluded.wrapped_item_key,
                signature = excluded.signature,
                writer_email = excluded.writer_email
            """,
            (
                payload.id,
                share_id,
                payload.revision,
                payload.ciphertext,
                payload.nonce,
                payload.wrappedItemKey,
                payload.signature,
                actor,
            ),
        )
    return {"id": payload.id}


@app.get("/shares")
async def list_shares(request: Request, email: str) -> dict[str, object]:
    actor = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        await require_device(request, connection, actor)
        rows = connection.execute(
            """
            SELECT shares.id, shares.name, shares.owner_email, shares.revision,
                   shares.needs_rotation, share_members.role
            FROM share_members
            JOIN shares ON shares.id = share_members.share_id
            WHERE share_members.user_email = ?
            ORDER BY shares.name
            """,
            (actor,),
        ).fetchall()
    return {
        "shares": [
            {
                "id": row["id"],
                "name": row["name"],
                "ownerEmail": row["owner_email"],
                "revision": row["revision"],
                "needsRotation": bool(row["needs_rotation"]),
                "role": row["role"],
            }
            for row in rows
        ]
    }


@app.get("/shares/{share_id}")
async def get_share(share_id: str, request: Request, email: str) -> dict[str, object]:
    actor = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        await require_device(request, connection, actor)
        member = connection.execute(
            "SELECT * FROM share_members WHERE share_id = ? AND user_email = ?",
            (share_id, actor),
        ).fetchone()
        if member is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This device is not a member of the share.",
            )
        share = connection.execute(
            "SELECT * FROM shares WHERE id = ?", (share_id,)
        ).fetchone()
        wrapped = connection.execute(
            "SELECT wrapped_key FROM share_keys WHERE share_id = ? AND user_email = ?",
            (share_id, actor),
        ).fetchone()
        members = connection.execute(
            "SELECT * FROM share_members WHERE share_id = ?",
            (share_id,),
        ).fetchall()
        items = connection.execute(
            "SELECT * FROM share_items WHERE share_id = ?",
            (share_id,),
        ).fetchall()
        owner = _owner_device(connection, share_id)
    return {
        "id": share_id,
        "name": share["name"],
        "revision": share["revision"],
        "needsRotation": bool(share["needs_rotation"])
        if "needs_rotation" in share
        else False,
        "role": member["role"],
        "wrappedKey": wrapped["wrapped_key"] if wrapped else "",
        "ownerSignPublicKey": owner["sign_public_key"],
        "members": [
            {
                "email": row["user_email"],
                "role": row["role"],
                "hpkePublicKey": row["hpke_public_key"],
                "signPublicKey": row["sign_public_key"],
                "signature": row["membership_sig"],
                "revision": row["revision"],
            }
            for row in members
        ],
        "items": [
            {
                "id": row["id"],
                "revision": row["revision"],
                "ciphertext": row["ciphertext"],
                "nonce": row["nonce"],
                "wrappedItemKey": row["wrapped_item_key"],
                "signature": row["signature"],
                "writerEmail": row["writer_email"],
            }
            for row in items
        ],
    }


@app.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(payload: UserCreate) -> dict[str, str]:
    """Create or return a sync user record."""
    email = payload.email.strip().lower()
    with connect() as connection:
        connection.execute(
            "INSERT OR IGNORE INTO users (email, created_at) VALUES (?, ?)",
            (email, time.time()),
        )
    audit(email, None, "user.created_or_seen")
    return {"email": email}


@app.post("/users/{email}/devices", status_code=status.HTTP_201_CREATED)
def register_device(email: str, payload: DeviceCreate) -> dict[str, str]:
    """Register a device without storing any vault secret."""
    normalized_email = email.strip().lower()
    device_id = f"dev_{int(time.time() * 1000)}"
    with connect() as connection:
        connection.execute(
            "INSERT OR IGNORE INTO users (email, created_at) VALUES (?, ?)",
            (normalized_email, time.time()),
        )
        connection.execute(
            """
            INSERT INTO devices (id, user_email, device_name, platform, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                device_id,
                normalized_email,
                payload.deviceName,
                payload.platform,
                time.time(),
            ),
        )
    audit(normalized_email, device_id, "device.registered")
    return {"deviceId": device_id}


def session_state(connection: sqlite3.Connection, email: str) -> dict[str, object]:
    """Return the latest lock or close command for an account."""
    row = connection.execute(
        """
        SELECT revision, action, updated_at
        FROM session_commands
        WHERE user_email = ?
        """,
        (email,),
    ).fetchone()
    if row is None:
        return {"revision": 0, "action": None, "updatedAt": 0}
    return {
        "revision": int(row["revision"]),
        "action": row["action"],
        "updatedAt": row["updated_at"],
    }


@app.get("/session/{email}")
async def get_session(email: str, request: Request) -> dict[str, object]:
    """Return the newest lock or close shared across this account's devices."""
    normalized_email = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        await require_device(request, connection, normalized_email)
        return session_state(connection, normalized_email)


@app.post("/session/{email}")
async def post_session(email: str, request: Request) -> dict[str, object]:
    """Ask every open HAVELOCK app for this account to lock or close.

    The body is JSON. Clients may send it as text/plain so a tab close can
    deliver the command with sendBeacon.
    """
    normalized_email = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        await require_device(request, connection, normalized_email)
    try:
        payload = json.loads((await request.body()).decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = None
    action = payload.get("action") if isinstance(payload, dict) else None
    if action not in {"lock", "close"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Session action must be lock or close.",
        )
    now = time.time()
    with connect() as connection:
        connection.execute(
            "INSERT OR IGNORE INTO users (email, created_at) VALUES (?, ?)",
            (normalized_email, now),
        )
        current = session_state(connection, normalized_email)
        revision = int(current["revision"]) + 1
        connection.execute(
            """
            INSERT INTO session_commands (user_email, revision, action, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_email) DO UPDATE SET
                revision = excluded.revision,
                action = excluded.action,
                updated_at = excluded.updated_at
            """,
            (normalized_email, revision, action, now),
        )
        state = session_state(connection, normalized_email)
    audit(normalized_email, None, f"session.{action}")
    return state


def _envelope_identity(envelope: dict[str, Any]) -> tuple[str, int, str]:
    user_id = str(envelope.get("userId") or "").strip().lower()
    revision = int(envelope.get("revision") or 0)
    updated_at = str(envelope.get("updatedAt") or "")
    if envelope.get("format") == "hv1":
        if not user_id or revision < 1 or not envelope.get("vaultId"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="hv1 envelope is missing userId, vaultId, or revision.",
            )
        return user_id, revision, updated_at
    parsed = VaultEnvelope.model_validate(envelope)
    return parsed.userId.strip().lower(), parsed.revision, parsed.updatedAt


@app.get("/vaults/{email}", responses={404: {"description": "Vault not found"}})
async def get_vault(email: str, request: Request) -> dict[str, Any]:
    """Return the encrypted vault envelope for a user."""
    normalized_email = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        await require_device(request, connection, normalized_email)
        row = connection.execute(
            "SELECT envelope_json FROM vaults WHERE user_email = ?",
            (normalized_email,),
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Vault not found."
        )
    audit(normalized_email, None, "vault.downloaded")
    payload = json.loads(row["envelope_json"])
    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stored vault envelope is invalid.",
        )
    return payload


@app.put("/vaults/{email}")
async def put_vault(
    email: str,
    envelope: dict[str, Any],
    request: Request,
    x_device_id: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Store a newer encrypted vault envelope."""
    normalized_email = email.strip().lower()
    with connect() as connection:
        ensure_device_tables(connection)
        device = await require_device(request, connection, normalized_email)
        x_device_id = device["id"]
    user_id, revision, updated_at = _envelope_identity(envelope)
    if user_id != normalized_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Envelope userId must match the vault route.",
        )

    serialized = json.dumps(envelope, separators=(",", ":"))
    with connect() as connection:
        ensure_subscription_columns(connection)
        entitled = deployment_mode() == "self_hosted" or is_sync_entitled(
            connection, normalized_email
        )
        if not entitled:
            raise HTTPException(
                status_code=status.HTTP_402_PAYMENT_REQUIRED,
                detail=(
                    "HAVELOCK Vault Cloud sync requires an active Plus or Family "
                    "subscription. Local vaults stay free."
                ),
            )
        current = connection.execute(
            "SELECT revision FROM vaults WHERE user_email = ?",
            (normalized_email,),
        ).fetchone()
        if current and revision < int(current["revision"]):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A newer encrypted vault revision already exists.",
            )
        if current and revision == int(current["revision"]):
            stored = connection.execute(
                "SELECT envelope_json FROM vaults WHERE user_email = ?",
                (normalized_email,),
            ).fetchone()
            if stored and stored["envelope_json"] != serialized:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This revision is already stored with different ciphertext.",
                )
        connection.execute(
            "INSERT OR IGNORE INTO users (email, created_at) VALUES (?, ?)",
            (normalized_email, time.time()),
        )
        connection.execute(
            """
            INSERT INTO vaults (user_email, revision, updated_at, envelope_json)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_email) DO UPDATE SET
                revision = excluded.revision,
                updated_at = excluded.updated_at,
                envelope_json = excluded.envelope_json
            """,
            (normalized_email, revision, updated_at, serialized),
        )
    audit(normalized_email, x_device_id, "vault.uploaded")
    return envelope


class CheckoutRequest(BaseModel):
    """Start a HAVELOCK Vault Cloud subscription checkout."""

    email: str = Field(min_length=3, max_length=255)
    plan: str = Field(pattern="^(plus|family|personal|families|teams|enterprise)$")
    interval: str = Field(default="year", pattern="^(month|year)$")
    quantity: int = Field(default=1, ge=1, le=10000)


@app.get("/billing/{email}/features")
def billing_features(email: str) -> dict[str, object]:
    """Return feature flags for the caller's plan. No vault data."""
    with connect() as connection:
        ensure_subscription_columns(connection)
        summary = entitlement_for(connection, email)
    plan = summary.get("plan")
    return {
        "plan": plan,
        "deployment": deployment_mode(),
        "features": sorted(
            allows(str(plan), name) and name or ""
            for name in (
                "vault",
                "totp_unlock",
                "totp_items",
                "attachments",
                "emergency_access",
                "health",
                "aliases",
                "cloud_sync",
                "shared_collections",
                "family_admin",
                "rbac",
                "audit_log",
                "developer_api",
                "sso",
                "scim",
                "password_policy",
            )
            if allows(str(plan), name)
        ),
    }


@app.get("/billing/plans")
def billing_plans() -> dict[str, object]:
    """Describe HAVELOCK Vault plans and the published subscription prices."""
    return {
        "product": "HAVELOCK Vault",
        "plans": list(PLAN_CATALOG),
        "tax": (
            "Stripe Tax is not enabled in this build. Turn it on only after "
            "you have an active registration in each jurisdiction where you collect tax."
        ),
    }


@app.get("/billing/{email}")
def billing_status(email: str) -> dict[str, object]:
    """Return whether cloud sync is unlocked. Does not return vault data."""
    with connect() as connection:
        ensure_subscription_columns(connection)
        return entitlement_for(connection, email)


@app.post("/billing/checkout")
def billing_checkout(payload: CheckoutRequest) -> dict[str, str]:
    """Create a Stripe Checkout subscription session."""
    email = payload.email.strip().lower()
    with connect() as connection:
        ensure_subscription_columns(connection)
        row = connection.execute(
            "SELECT stripe_customer_id FROM users WHERE email = ?",
            (email,),
        ).fetchone()
    customer_id = row["stripe_customer_id"] if row else None
    try:
        url = create_checkout_session(
            email,
            payload.plan,
            payload.interval,
            payload.quantity,
            customer_id=customer_id,
        )
    except BillingConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    audit(email, None, "billing.checkout_started")
    return {"url": url}


@app.post("/billing/portal")
def billing_portal(payload: UserCreate) -> dict[str, str]:
    """Open the Stripe Customer Portal for an existing subscriber."""
    email = payload.email.strip().lower()
    with connect() as connection:
        ensure_subscription_columns(connection)
        row = connection.execute(
            "SELECT stripe_customer_id FROM users WHERE email = ?",
            (email,),
        ).fetchone()
    customer_id = row["stripe_customer_id"] if row else None
    if not customer_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No HAVELOCK Vault Cloud customer exists for that email yet.",
        )
    try:
        url = create_portal_session(customer_id)
    except BillingConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    return {"url": url}


@app.post("/billing/webhook")
async def billing_webhook(request: Request) -> dict[str, str]:
    """Fulfill subscriptions from verified Stripe events only."""
    payload = await request.body()
    signature = request.headers.get("stripe-signature")
    try:
        event = verify_webhook(payload, signature)
    except BillingConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook signature verification failed.",
        ) from exc

    with connect() as connection:
        ensure_billing_tables(connection)
        outcome = apply_stripe_event(connection, event)
    audit(None, None, f"billing.webhook.{outcome}")
    return {"received": "true"}


def _billing_page(title: str, message: str) -> str:
    """Return page after Stripe Checkout or the Customer Portal. Mobile and desktop share one card."""
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="theme-color" content="#09090b" />
  <title>{title} · HAVELOCK Vault</title>
  <style>
    body {{
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 24px;
      color: #fafafa;
      background:
        radial-gradient(700px 320px at 80% -10%, rgba(124, 108, 245, 0.28), transparent 60%),
        #09090b;
      font-family: Inter, ui-sans-serif, system-ui, sans-serif;
    }}
    .card {{
      width: min(480px, 100%);
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: 20px;
      padding: 28px 24px;
      background: rgba(17, 17, 19, 0.78);
      box-shadow: 0 24px 80px rgba(0, 0, 0, 0.35);
      backdrop-filter: blur(18px);
    }}
    .mark {{
      width: 12px;
      height: 9px;
      display: inline-block;
      margin-right: 8px;
      vertical-align: -1px;
      border: 2px solid #7c6cf5;
      border-radius: 3px;
      position: relative;
    }}
    .mark::before {{
      content: "";
      position: absolute;
      left: 1px;
      right: 1px;
      top: -7px;
      height: 6px;
      border: 2px solid #7c6cf5;
      border-bottom: 0;
      border-radius: 8px 8px 0 0;
    }}
    .brand {{
      margin: 0 0 18px;
      letter-spacing: 0.16em;
      font-size: 12px;
      font-weight: 800;
    }}
    h1 {{
      margin: 0 0 12px;
      font-size: clamp(1.8rem, 6vw, 2.4rem);
      letter-spacing: -0.04em;
    }}
    p {{ margin: 0; color: #a1a1aa; line-height: 1.5; }}
  </style>
</head>
<body>
  <main class="card">
    <p class="brand"><span class="mark"></span>HAVELOCK</p>
    <h1>{title}</h1>
    <p>{message}</p>
  </main>
</body>
</html>"""


@app.get("/billing/success", response_class=HTMLResponse)
def billing_success() -> str:
    """Checkout return page. Entitlement is granted by the webhook, not this page."""
    return _billing_page(
        "Checkout returned",
        "HAVELOCK confirms the subscription by webhook before cloud sync turns on. The server stores ciphertext only.",
    )


@app.get("/billing/cancel", response_class=HTMLResponse)
def billing_cancel() -> str:
    return _billing_page(
        "Checkout canceled",
        "No charge was completed. The local vault is unchanged.",
    )


ATTACHMENT_LIMIT_BYTES = 2 * 1024 * 1024 * 1024


class MemberCreate(BaseModel):
    actor_email: str
    email: str
    role: str = Field(pattern="^(owner|admin|member)$")


class CollectionCreate(BaseModel):
    actor_email: str
    name: str = Field(min_length=1, max_length=120)


class WrappedKeyBody(BaseModel):
    user_email: str
    wrapped_key: str = Field(min_length=1)


class ItemBody(BaseModel):
    id: str = Field(min_length=1, max_length=80)
    revision: int = Field(ge=1)
    ciphertext: str = Field(min_length=1)
    nonce: str = Field(min_length=1)
    updated_at: str


class AttachmentBody(BaseModel):
    id: str
    byte_size: int = Field(ge=1, le=ATTACHMENT_LIMIT_BYTES)
    ciphertext: str
    nonce: str


class TokenCreate(BaseModel):
    actor_email: str
    scopes: str = "secrets:read"


def _actor_can_manage(
    connection: sqlite3.Connection, org_id: str, actor_email: str
) -> bool:
    actor = actor_email.strip().lower()
    org = connection.execute(
        "SELECT owner_email FROM organizations WHERE id = ?",
        (org_id,),
    ).fetchone()
    if org is None:
        return False
    if org["owner_email"] == actor:
        return True
    row = connection.execute(
        "SELECT role FROM memberships WHERE org_id = ? AND user_email = ?",
        (org_id, actor),
    ).fetchone()
    return row is not None and row["role"] in {"owner", "admin"}


@app.post("/orgs/{org_id}/members", status_code=status.HTTP_201_CREATED)
def add_member(org_id: str, payload: MemberCreate) -> dict[str, str]:
    """Add a member. The client wraps the collection key to that member separately."""
    actor = payload.actor_email.strip().lower()
    member = payload.email.strip().lower()
    with connect() as connection:
        require_feature(connection, actor, "shared_collections")
        if not _actor_can_manage(connection, org_id, actor):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required."
            )
        connection.execute(
            """
            INSERT INTO memberships (org_id, user_email, role) VALUES (?, ?, ?)
            ON CONFLICT(org_id, user_email) DO UPDATE SET role = excluded.role
            """,
            (org_id, member, payload.role),
        )
    audit(actor, None, "membership.upserted", org_id)
    return {"orgId": org_id, "email": member, "role": payload.role}


@app.post("/orgs/{org_id}/collections", status_code=status.HTTP_201_CREATED)
def create_collection(org_id: str, payload: CollectionCreate) -> dict[str, str]:
    """Create a shared collection. Item plaintext is never sent here."""
    actor = payload.actor_email.strip().lower()
    collection_id = f"col_{secrets.token_hex(8)}"
    with connect() as connection:
        require_feature(connection, actor, "shared_collections")
        if not _actor_can_manage(connection, org_id, actor):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required."
            )
        connection.execute(
            "INSERT INTO collections (id, org_id, name) VALUES (?, ?, ?)",
            (collection_id, org_id, payload.name),
        )
    audit(actor, None, "collection.created", org_id)
    return {"id": collection_id}


@app.put("/collections/{collection_id}/keys")
def put_collection_key(collection_id: str, payload: WrappedKeyBody) -> dict[str, str]:
    """Store a collection key already encrypted to one member's public key."""
    email = payload.user_email.strip().lower()
    with connect() as connection:
        require_feature(connection, email, "shared_collections")
        connection.execute(
            """
            INSERT INTO collection_keys (collection_id, user_email, wrapped_key)
            VALUES (?, ?, ?)
            ON CONFLICT(collection_id, user_email) DO UPDATE SET wrapped_key = excluded.wrapped_key
            """,
            (collection_id, email, payload.wrapped_key),
        )
    audit(email, None, "collection.key_wrapped")
    return {"collectionId": collection_id, "email": email}


@app.put("/collections/{collection_id}/items")
def put_item(collection_id: str, payload: ItemBody) -> dict[str, str]:
    """Store one encrypted item. URIs and passkeys stay inside the ciphertext."""
    with connect() as connection:
        connection.execute(
            """
            INSERT INTO vault_items (id, collection_id, revision, ciphertext, nonce, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                revision = excluded.revision,
                ciphertext = excluded.ciphertext,
                nonce = excluded.nonce,
                updated_at = excluded.updated_at
            """,
            (
                payload.id,
                collection_id,
                payload.revision,
                payload.ciphertext,
                payload.nonce,
                payload.updated_at,
            ),
        )
    return {"id": payload.id}


@app.post("/items/{item_id}/attachments", status_code=status.HTTP_201_CREATED)
def put_attachment(
    item_id: str, payload: AttachmentBody, actor_email: str
) -> dict[str, int]:
    """Store an encrypted attachment. Personal tier, 2 GB maximum."""
    email = actor_email.strip().lower()
    with connect() as connection:
        require_feature(connection, email, "attachments")
        connection.execute(
            """
            INSERT INTO attachments (id, item_id, byte_size, ciphertext, nonce)
            VALUES (?, ?, ?, ?, ?)
            """,
            (payload.id, item_id, payload.byte_size, payload.ciphertext, payload.nonce),
        )
    audit(email, None, "attachment.stored")
    return {"byteSize": payload.byte_size}


@app.post("/orgs/{org_id}/tokens", status_code=status.HTTP_201_CREATED)
def create_api_token(org_id: str, payload: TokenCreate) -> dict[str, str]:
    """Issue a CLI token. The raw token is returned once and only its hash is stored."""
    actor = payload.actor_email.strip().lower()
    raw = secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    token_id = f"tok_{secrets.token_hex(6)}"
    with connect() as connection:
        require_feature(connection, actor, "developer_api")
        if not _actor_can_manage(connection, org_id, actor):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required."
            )
        connection.execute(
            """
            INSERT INTO api_tokens (id, org_id, token_hash, scopes, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (token_id, org_id, digest, payload.scopes, time.time()),
        )
    audit(actor, None, "token.created", org_id)
    return {"token": raw, "tokenId": token_id, "scopes": payload.scopes}


@app.get("/cli/secrets")
def cli_secrets(
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, list[dict[str, str]]]:
    """Return encrypted item blobs for a CLI token. The CLI decrypts them locally."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Bearer token required."
        )
    raw = authorization.split(" ", 1)[1].strip()
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    with connect() as connection:
        token = connection.execute(
            "SELECT org_id, scopes FROM api_tokens WHERE token_hash = ?",
            (digest,),
        ).fetchone()
        if token is None or "secrets:read" not in token["scopes"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Token was rejected."
            )
        org_id = token["org_id"]
        rows = connection.execute(
            """
            SELECT vault_items.id, vault_items.ciphertext, vault_items.nonce
            FROM vault_items
            JOIN collections ON collections.id = vault_items.collection_id
            WHERE collections.org_id = ?
            """,
            (org_id,),
        ).fetchall()
        items = [
            {"id": row["id"], "ciphertext": row["ciphertext"], "nonce": row["nonce"]}
            for row in rows
        ]
    audit(None, None, "cli.secrets_read", org_id)
    return {"items": items}


@app.get("/billing/portal-return", response_class=HTMLResponse)
def billing_portal_return() -> str:
    return _billing_page(
        "Back from the portal",
        "Subscription changes arrive through webhooks. You can return to HAVELOCK Vault.",
    )
