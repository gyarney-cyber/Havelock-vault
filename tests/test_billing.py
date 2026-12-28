"""Entitlement updates for HAVELOCK Vault Cloud. No live Stripe calls."""

from __future__ import annotations

import sqlite3
import time

import pytest

from api.billing import (
    BillingConfigError,
    apply_stripe_event,
    billing_environment,
    entitlement_for,
    ensure_subscription_columns,
    is_sync_entitled,
    stripe_client,
)


def connection() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE users (
            email TEXT PRIMARY KEY,
            created_at REAL NOT NULL
        )
        """
    )
    ensure_subscription_columns(conn)
    return conn


def test_checkout_does_not_unlock_until_payment_is_paid() -> None:
    conn = connection()
    result = apply_stripe_event(
        conn,
        {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "mode": "subscription",
                    "payment_status": "unpaid",
                    "client_reference_id": "ada@example.com",
                    "customer": "cus_123",
                    "subscription": "sub_123",
                }
            },
        },
    )
    assert result == "pending"
    assert is_sync_entitled(conn, "ada@example.com") is False


def test_paid_checkout_and_cancellation() -> None:
    conn = connection()
    apply_stripe_event(
        conn,
        {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "mode": "subscription",
                    "payment_status": "paid",
                    "client_reference_id": "ada@example.com",
                    "customer": "cus_123",
                    "subscription": "sub_123",
                }
            },
        },
    )
    assert is_sync_entitled(conn, "ada@example.com") is True

    apply_stripe_event(
        conn,
        {
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_123",
                    "customer": "cus_123",
                    "status": "canceled",
                    "items": {"data": []},
                }
            },
        },
    )
    assert is_sync_entitled(conn, "ada@example.com") is False


def test_failed_invoice_removes_sync() -> None:
    conn = connection()
    apply_stripe_event(
        conn,
        {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "mode": "subscription",
                    "payment_status": "paid",
                    "customer_email": "ada@example.com",
                    "customer": "cus_123",
                    "subscription": "sub_123",
                }
            },
        },
    )
    apply_stripe_event(
        conn,
        {
            "type": "invoice.payment_failed",
            "data": {
                "object": {
                    "customer": "cus_123",
                    "subscription": "sub_123",
                }
            },
        },
    )
    assert is_sync_entitled(conn, "ada@example.com") is False


def test_expired_period_is_not_entitled() -> None:
    conn = connection()
    conn.execute(
        """
        INSERT INTO users (
            email, created_at, subscription_status, current_period_end
        ) VALUES (?, ?, ?, ?)
        """,
        ("ada@example.com", time.time(), "active", time.time() - 10),
    )
    assert is_sync_entitled(conn, "ada@example.com") is False


def test_paid_checkout_records_the_plan_from_metadata() -> None:
    conn = connection()
    apply_stripe_event(
        conn,
        {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "mode": "subscription",
                    "payment_status": "paid",
                    "client_reference_id": "ada@example.com",
                    "customer": "cus_123",
                    "subscription": "sub_123",
                    "metadata": {"plan": "family"},
                }
            },
        },
    )
    summary = entitlement_for(conn, "ada@example.com")
    assert summary["plan"] == "family"
    assert summary["cloudSync"] is True


def test_duplicate_stripe_event_is_applied_once() -> None:
    conn = connection()
    event = {
        "id": "evt_123",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "mode": "subscription",
                "payment_status": "paid",
                "client_reference_id": "ada@example.com",
                "customer": "cus_123",
                "subscription": "sub_123",
            }
        },
    }
    assert apply_stripe_event(conn, event) == "checkout"
    assert apply_stripe_event(conn, event) == "duplicate"
    assert is_sync_entitled(conn, "ada@example.com") is True


def test_subscription_period_end_can_come_from_the_item() -> None:
    conn = connection()
    conn.execute(
        """
        INSERT INTO users (email, created_at, stripe_customer_id, subscription_status)
        VALUES (?, ?, ?, ?)
        """,
        ("ada@example.com", time.time(), "cus_123", "active"),
    )
    apply_stripe_event(
        conn,
        {
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_123",
                    "customer": "cus_123",
                    "status": "active",
                    "items": {"data": [{"quantity": 1, "current_period_end": 1_900_000_000, "price": {"id": "price_x"}}]},
                }
            },
        },
    )
    row = conn.execute(
        "SELECT current_period_end FROM users WHERE email = ?",
        ("ada@example.com",),
    ).fetchone()
    assert row["current_period_end"] == 1_900_000_000


def test_development_refuses_a_live_restricted_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HAVELOCK_ENV", "development")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "rk_live_example")
    assert billing_environment() == "development"
    with pytest.raises(BillingConfigError, match="outside HAVELOCK_ENV=production"):
        stripe_client()


def test_production_refuses_a_full_access_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HAVELOCK_ENV", "production")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_example")
    with pytest.raises(BillingConfigError, match="restricted"):
        stripe_client()


def test_production_requires_public_https_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HAVELOCK_ENV", "production")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "rk_live_example")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_example")
    monkeypatch.setenv("HAVELOCK_PUBLIC_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("HAVELOCK_SUCCESS_URL", "https://vault.example/billing/success")
    monkeypatch.setenv("HAVELOCK_CANCEL_URL", "https://vault.example/billing/cancel")
    monkeypatch.setenv("HAVELOCK_PORTAL_RETURN_URL", "https://vault.example/billing/portal-return")
    with pytest.raises(BillingConfigError, match="https"):
        stripe_client()
