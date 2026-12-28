"""Trusted-device registry, pairing tickets, and signed-request checks."""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
from typing import Any

from fastapi import HTTPException, Request, status

from device_crypto import (
    DeviceCryptoError,
    fingerprint,
    verify_request,
)

PAIR_TTL_SECONDS = 120
REQUEST_SKEW_SECONDS = 60
APPROVAL_TTL_SECONDS = 120


def ensure_device_tables(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS trusted_devices (
            id TEXT PRIMARY KEY,
            user_email TEXT NOT NULL,
            device_name TEXT NOT NULL,
            platform TEXT NOT NULL,
            sign_public_key TEXT NOT NULL,
            hpke_public_key TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            created_at REAL NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS pairing_tickets (
            id TEXT PRIMARY KEY,
            user_email TEXT NOT NULL,
            secret_hash TEXT NOT NULL,
            approver_device_id TEXT NOT NULL,
            match_code TEXT NOT NULL,
            expires_at REAL NOT NULL,
            claimed_device_id TEXT,
            used INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS approval_requests (
            id TEXT PRIMARY KEY,
            user_email TEXT NOT NULL,
            requester_device_id TEXT NOT NULL,
            action TEXT NOT NULL,
            nonce TEXT NOT NULL,
            match_code TEXT NOT NULL,
            expires_at REAL NOT NULL,
            status TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS request_nonces (
            nonce TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            created_at REAL NOT NULL
        )
        """
    )


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def match_code() -> str:
    return f"{secrets.randbelow(1000000):06d}"


def trusted_device(
    connection: sqlite3.Connection, device_id: str
) -> sqlite3.Row | None:
    return connection.execute(
        """
        SELECT * FROM trusted_devices
        WHERE id = ? AND revoked = 0
        """,
        (device_id,),
    ).fetchone()


def device_count(connection: sqlite3.Connection, email: str) -> int:
    row = connection.execute(
        "SELECT COUNT(*) AS n FROM trusted_devices WHERE user_email = ? AND revoked = 0",
        (email,),
    ).fetchone()
    return int(row["n"] if row else 0)


async def require_device(
    request: Request, connection: sqlite3.Connection, email: str
) -> sqlite3.Row:
    device_id = request.headers.get("x-havelock-device", "")
    timestamp = request.headers.get("x-havelock-timestamp", "")
    nonce = request.headers.get("x-havelock-nonce", "")
    signature = request.headers.get("x-havelock-signature", "")
    if not device_id or not timestamp or not nonce or not signature:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Signed device request required.",
        )
    try:
        stamp = float(timestamp)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Signed device request required.",
        ) from exc
    if abs(time.time() - stamp) > REQUEST_SKEW_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Device request expired."
        )
    device = trusted_device(connection, device_id)
    if device is None or device["user_email"] != email:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Device is not trusted."
        )
    body = await request.body()
    try:
        verify_request(
            device["sign_public_key"],
            signature,
            request.method,
            request.url.path,
            timestamp,
            nonce,
            body,
        )
    except DeviceCryptoError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device signature was rejected.",
        ) from exc
    try:
        connection.execute(
            "INSERT INTO request_nonces (nonce, device_id, created_at) VALUES (?, ?, ?)",
            (nonce, device_id, time.time()),
        )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device request was replayed.",
        ) from exc
    connection.execute(
        "DELETE FROM request_nonces WHERE created_at < ?",
        (time.time() - REQUEST_SKEW_SECONDS * 2,),
    )
    return device


def public_device(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "deviceId": row["id"],
        "deviceName": row["device_name"],
        "platform": row["platform"],
        "fingerprint": row["fingerprint"] or fingerprint(row["sign_public_key"]),
        "signPublicKey": row["sign_public_key"],
        "hpkePublicKey": row["hpke_public_key"],
    }
