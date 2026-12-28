"""Hash-chained audit events. Payloads stay out of the log."""

from __future__ import annotations

import hashlib
import sqlite3
import time


def ensure_audit_columns(connection: sqlite3.Connection) -> None:
    """Add chain columns to an audit table created by an older build."""
    existing = {row[1] for row in connection.execute("PRAGMA table_info(audit_events)").fetchall()}
    for name, column_type in (
        ("org_id", "TEXT"),
        ("prev_hash", "TEXT"),
        ("row_hash", "TEXT"),
    ):
        if name not in existing:
            connection.execute(f"ALTER TABLE audit_events ADD COLUMN {name} {column_type}")


def row_hash(previous: str, email: str, event_type: str, created_at: float) -> str:
    """Bind this event to the previous row hash."""
    material = f"{previous}|{email}|{event_type}|{created_at:.6f}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def append_event(
    connection: sqlite3.Connection,
    *,
    user_email: str | None,
    device_id: str | None,
    org_id: str | None,
    event_type: str,
) -> str:
    """Insert one audit row and return its hash."""
    ensure_audit_columns(connection)
    previous_row = connection.execute(
        "SELECT row_hash FROM audit_events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    previous = previous_row["row_hash"] if previous_row and previous_row["row_hash"] else "genesis"
    created_at = time.time()
    digest = row_hash(previous, user_email or "", event_type, created_at)
    connection.execute(
        """
        INSERT INTO audit_events (
            user_email, device_id, org_id, event_type, created_at, prev_hash, row_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (user_email, device_id, org_id, event_type, created_at, previous, digest),
    )
    return digest
