"""Feature gates, audit chain, and opaque shared-item storage."""

from __future__ import annotations

import sqlite3

from api.audit_log import append_event
from api.features import allows


def test_personal_includes_attachments_and_not_the_developer_api() -> None:
    assert allows("personal", "attachments") is True
    assert allows("personal", "developer_api") is False
    assert allows("teams", "developer_api") is True
    assert allows("family", "shared_collections") is True


def test_audit_rows_chain() -> None:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        """
        CREATE TABLE audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_email TEXT,
            device_id TEXT,
            event_type TEXT NOT NULL,
            created_at REAL NOT NULL
        )
        """
    )
    first = append_event(
        connection,
        user_email="ada@example.com",
        device_id=None,
        org_id=None,
        event_type="vault.uploaded",
    )
    second = append_event(
        connection,
        user_email="ada@example.com",
        device_id=None,
        org_id=None,
        event_type="vault.downloaded",
    )
    rows = connection.execute(
        "SELECT prev_hash, row_hash FROM audit_events ORDER BY id"
    ).fetchall()
    assert rows[0]["prev_hash"] == "genesis"
    assert rows[0]["row_hash"] == first
    assert rows[1]["prev_hash"] == first
    assert rows[1]["row_hash"] == second
