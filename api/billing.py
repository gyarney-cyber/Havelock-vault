"""Stripe Billing for HAVELOCK Vault Cloud.

Vault ciphertext never passes through these handlers. Billing stores only
the email, Stripe customer id, subscription id, plan code, and status.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import string
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pricing import LEGACY_PLAN_CODES, PLAN_CATALOG, PRICE_ENV_BY_PLAN, load_project_env

load_project_env()

ACTIVE_STATUSES = {"active", "trialing"}
PAID_PLANS = {"personal", "families", "teams", "enterprise", "plus", "family"}
PLAN_BY_ENV = {env_name: plan for (plan, _interval), env_name in PRICE_ENV_BY_PLAN.items()}


class BillingConfigError(Exception):
    """Raised when Stripe environment variables are missing."""


def billing_environment() -> str:
    """Return development unless HAVELOCK_ENV is set to production."""
    mode = os.environ.get("HAVELOCK_ENV", "development").strip().lower()
    return "production" if mode == "production" else "development"


def _https_public_url(name: str, value: str) -> None:
    """Require a public https address before a live key can create a charge."""
    lowered = value.strip().lower()
    if not lowered.startswith("https://"):
        raise BillingConfigError(f"{name} must be an https URL in production.")
    host = lowered.removeprefix("https://").split("/", 1)[0].split("@")[-1]
    hostname = host.split(":", 1)[0]
    if hostname in {"localhost", "127.0.0.1", "::1"} or hostname.endswith(".local"):
        raise BillingConfigError(f"{name} must be a public https URL in production.")


def require_production_billing() -> None:
    """Check live-key, webhook, and public URL requirements. Does not call Stripe."""
    if billing_environment() != "production":
        return
    secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()
    if not secret:
        raise BillingConfigError("Production requires STRIPE_WEBHOOK_SECRET.")
    for name in (
        "HAVELOCK_PUBLIC_URL",
        "HAVELOCK_SUCCESS_URL",
        "HAVELOCK_CANCEL_URL",
        "HAVELOCK_PORTAL_RETURN_URL",
    ):
        _https_public_url(name, os.environ.get(name, ""))


def stripe_client() -> Any:
    """Build a StripeClient from a restricted secret key."""
    secret = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    if not secret or secret.startswith("sk_"):
        raise BillingConfigError(
            "Set STRIPE_SECRET_KEY to a restricted Stripe secret key (rk_...), not a full-access sk_ key.",
        )
    if not secret.startswith("rk_"):
        raise BillingConfigError(
            "Set STRIPE_SECRET_KEY to a restricted Stripe secret key (rk_...).",
        )
    if billing_environment() != "production" and secret.startswith("rk_live_"):
        raise BillingConfigError(
            "Refusing a live Stripe key outside HAVELOCK_ENV=production.",
        )
    if billing_environment() == "production" and not secret.startswith("rk_live_"):
        raise BillingConfigError("Production requires a live restricted key (rk_live_).")
    require_production_billing()
    import stripe

    return stripe.StripeClient(secret)


def integration_identifier() -> str:
    """Tag Checkout sessions so flows can be compared in the Stripe Dashboard."""
    suffix = "".join(secrets.choice(string.ascii_lowercase) for _ in range(8))
    return f"havelockvault{suffix}"


def canonical_plan(plan: str | None) -> str:
    """Map legacy plan codes onto the five-tier catalog."""
    if not plan:
        return "community"
    return LEGACY_PLAN_CODES.get(plan, plan)


def price_id_for_plan(plan: str, interval: str = "year") -> str:
    """Return the Stripe Price id configured for a HAVELOCK plan."""
    resolved = plan if (plan, interval) in PRICE_ENV_BY_PLAN else canonical_plan(plan)
    if resolved in {"plus", "family"} or plan in {"plus", "family"}:
        interval = "month"
        resolved = plan
    env_name = PRICE_ENV_BY_PLAN.get((resolved, interval))
    if env_name is None:
        env_name = PRICE_ENV_BY_PLAN.get((resolved, "month"))
    if env_name is None:
        raise BillingConfigError("Choose a paid HAVELOCK plan and billing interval.")
    price_id = os.environ.get(env_name, "").strip()
    if not price_id:
        raise BillingConfigError(f"Set {env_name} to the Stripe Price id for that plan.")
    return price_id


def plan_code_for_price(price_id: str | None) -> str:
    """Map a Stripe Price id back to a HAVELOCK plan code."""
    if not price_id:
        return "unknown"
    for env_name, code in PLAN_BY_ENV.items():
        if os.environ.get(env_name, "").strip() == price_id:
            return code
    return "unknown"


def ensure_subscription_columns(connection: sqlite3.Connection) -> None:
    """Add billing columns without dropping existing user rows."""
    existing = {
        row[1] for row in connection.execute("PRAGMA table_info(users)").fetchall()
    }
    additions = {
        "stripe_customer_id": "TEXT",
        "subscription_id": "TEXT",
        "plan": "TEXT",
        "subscription_status": "TEXT",
        "current_period_end": "REAL",
    }
    for name, column_type in additions.items():
        if name not in existing:
            connection.execute(f"ALTER TABLE users ADD COLUMN {name} {column_type}")


def is_sync_entitled(connection: sqlite3.Connection, email: str) -> bool:
    """Return whether cloud sync uploads are unlocked for this email."""
    row = connection.execute(
        """
        SELECT subscription_status, current_period_end
        FROM users
        WHERE email = ?
        """,
        (email,),
    ).fetchone()
    if row is None:
        return False
    status_value = row["subscription_status"]
    period_end = row["current_period_end"]
    if status_value not in ACTIVE_STATUSES:
        return False
    if period_end is None:
        return True
    return float(period_end) > time.time()


def upsert_entitlement(
    connection: sqlite3.Connection,
    email: str,
    *,
    customer_id: str | None,
    subscription_id: str | None,
    plan: str | None,
    status_value: str | None,
    period_end: float | None,
) -> None:
    """Store subscription state for an email. Does not touch vault blobs."""
    normalized = email.strip().lower()
    connection.execute(
        "INSERT OR IGNORE INTO users (email, created_at) VALUES (?, ?)",
        (normalized, time.time()),
    )
    connection.execute(
        """
        UPDATE users
        SET stripe_customer_id = COALESCE(?, stripe_customer_id),
            subscription_id = COALESCE(?, subscription_id),
            plan = COALESCE(?, plan),
            subscription_status = COALESCE(?, subscription_status),
            current_period_end = COALESCE(?, current_period_end)
        WHERE email = ?
        """,
        (customer_id, subscription_id, plan, status_value, period_end, normalized),
    )


def entitlement_for(connection: sqlite3.Connection, email: str) -> dict[str, Any]:
    """Return the public subscription summary for an email."""
    row = connection.execute(
        """
        SELECT email, plan, subscription_status, current_period_end, stripe_customer_id
        FROM users
        WHERE email = ?
        """,
        (email.strip().lower(),),
    ).fetchone()
    if row is None:
        return {
            "email": email.strip().lower(),
            "plan": "local",
            "status": "none",
            "cloudSync": False,
        }
    return {
        "email": row["email"],
        "plan": row["plan"] or "local",
        "status": row["subscription_status"] or "none",
        "currentPeriodEnd": row["current_period_end"],
        "cloudSync": is_sync_entitled(connection, row["email"]),
        "customerPortal": bool(row["stripe_customer_id"]),
    }


def checkout_branding() -> dict[str, Any]:
    """Match Checkout to the HAVELOCK violet theme used by the Mac and web apps."""
    branding: dict[str, Any] = {
        "display_name": "HAVELOCK Vault",
        "background_color": "#09090b",
        "button_color": "#7c6cf5",
        "border_style": "rounded",
        "font_family": "inter",
    }
    logo = os.environ.get("STRIPE_BRAND_LOGO_FILE", "").strip()
    icon = os.environ.get("STRIPE_BRAND_ICON_FILE", "").strip()
    if logo:
        branding["logo"] = {"type": "file", "file": logo}
    if icon:
        branding["icon"] = {"type": "file", "file": icon}
    return branding


CROSS_SELL_PRICE = {
    "personal": "STRIPE_PRICE_FAMILIES_YEAR",
    "families": "STRIPE_PRICE_TEAMS_YEAR",
    "teams": "STRIPE_PRICE_ENTERPRISE_YEAR",
}


def cross_sell_items(plan: str) -> list[dict[str, Any]]:
    """Offer the next HAVELOCK plan as an optional Checkout item."""
    env_name = CROSS_SELL_PRICE.get(canonical_plan(plan))
    price_id = os.environ.get(env_name or "", "").strip()
    if not price_id:
        return []
    return [{"price": price_id, "quantity": 1}]


def create_checkout_session(
    email: str,
    plan: str,
    interval: str = "year",
    quantity: int = 1,
    customer_id: str | None = None,
) -> str:
    """Open a Stripe Checkout subscription session and return its URL."""
    client = stripe_client()
    public_success = os.environ.get(
        "HAVELOCK_SUCCESS_URL",
        "http://127.0.0.1:8000/billing/success",
    )
    public_cancel = os.environ.get(
        "HAVELOCK_CANCEL_URL",
        "http://127.0.0.1:8000/billing/cancel",
    )
    params: dict[str, Any] = {
            "mode": "subscription",
            "client_reference_id": email,
            "line_items": [{"price": price_id_for_plan(plan, interval), "quantity": max(1, quantity)}],
            "optional_items": cross_sell_items(plan),
            "branding_settings": checkout_branding(),
            "success_url": public_success + "?session_id={CHECKOUT_SESSION_ID}",
            "cancel_url": public_cancel,
            "subscription_data": {
                "trial_period_days": 14,
                "description": "HAVELOCK Vault subscription. Open source, zero-knowledge, and self-hosted.",
                "metadata": {
                    "seller": "HAVELOCK Vault",
                    "product": "HAVELOCK Vault",
                    "plan": canonical_plan(plan),
                    "interval": interval,
                    "quantity": str(max(1, quantity)),
                },
            },
            "metadata": {
                "seller": "HAVELOCK Vault",
                "product": "HAVELOCK Vault",
                "plan": plan,
            },
            "custom_text": {
                "submit": {
                    "message": "HAVELOCK Vault is open source, zero-knowledge, and self-hosted.",
                },
            },
            "integration_identifier": integration_identifier(),
    }
    if customer_id:
        params["customer"] = customer_id
    else:
        params["customer_email"] = email
    session = client.v1.checkout.sessions.create(params=params)
    url = session.url if hasattr(session, "url") else session["url"]
    if not url:
        raise BillingConfigError("Stripe did not return a Checkout URL.")
    return url


def create_portal_session(customer_id: str) -> str:
    """Open the Stripe Customer Portal for plan changes and cancellation."""
    client = stripe_client()
    return_url = os.environ.get(
        "HAVELOCK_PORTAL_RETURN_URL",
        "http://127.0.0.1:8000/billing/portal-return",
    )
    session = client.v1.billing_portal.sessions.create(
        params={"customer": customer_id, "return_url": return_url}
    )
    url = session.url if hasattr(session, "url") else session["url"]
    if not url:
        raise BillingConfigError("Stripe did not return a Customer Portal URL.")
    return url


def verify_webhook(payload: bytes, signature: str | None) -> dict[str, Any]:
    """Verify the Stripe webhook signature before any fulfillment."""
    secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()
    if not secret or not signature:
        raise BillingConfigError("Webhook signature verification failed.")
    client = stripe_client()
    event = client.construct_event(payload, signature, secret)
    if hasattr(event, "to_dict"):
        return event.to_dict()
    return dict(event)


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if hasattr(value, "to_dict"):
        return value.to_dict()
    return {}


def ensure_billing_tables(connection: sqlite3.Connection) -> None:
    """Add subscription columns and a processed-event table."""
    ensure_subscription_columns(connection)
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS stripe_events (
            id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            received_at REAL NOT NULL
        )
        """
    )


def claim_stripe_event(connection: sqlite3.Connection, event: dict[str, Any]) -> bool:
    """Return False when this Stripe event id was already applied."""
    event_id = event.get("id")
    if not isinstance(event_id, str) or not event_id:
        return True
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS stripe_events (
            id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            received_at REAL NOT NULL
        )
        """
    )
    try:
        connection.execute(
            "INSERT INTO stripe_events (id, event_type, received_at) VALUES (?, ?, ?)",
            (event_id, str(event.get("type") or ""), time.time()),
        )
    except sqlite3.IntegrityError:
        return False
    return True


def apply_stripe_event(connection: sqlite3.Connection, event: dict[str, Any]) -> str:
    """Update local entitlements from a verified Stripe event."""
    if not claim_stripe_event(connection, event):
        return "duplicate"
    event_type = event.get("type", "")
    data_object = _as_dict(event.get("data", {})).get("object", {})
    obj = _as_dict(data_object)

    if event_type in {
        "checkout.session.completed",
        "checkout.session.async_payment_succeeded",
    }:
        if obj.get("mode") != "subscription":
            return "ignored"
        if obj.get("payment_status") not in {"paid", "no_payment_required"}:
            return "pending"
        email = obj.get("client_reference_id") or obj.get("customer_email") or ""
        if not email:
            return "unmatched"
        metadata = _as_dict(obj.get("metadata"))
        plan = metadata.get("plan")
        if plan not in PAID_PLANS:
            plan = None
        upsert_entitlement(
            connection,
            email,
            customer_id=_id_of(obj.get("customer")),
            subscription_id=_id_of(obj.get("subscription")),
            plan=plan,
            status_value="active",
            period_end=None,
        )
        _upsert_organization(
            connection,
            email,
            customer_id=_id_of(obj.get("customer")),
            subscription_id=_id_of(obj.get("subscription")),
            plan=canonical_plan(plan) if plan else None,
            status_value="active",
            period_end=None,
            quantity=_quantity_from_metadata(metadata),
        )
        return "checkout"

    if event_type in {"customer.subscription.created", "customer.subscription.updated"}:
        _apply_subscription(connection, obj, canceled=False)
        return "subscription"

    if event_type == "customer.subscription.deleted":
        _apply_subscription(connection, obj, canceled=True)
        return "subscription"

    if event_type == "invoice.paid":
        _apply_invoice(connection, obj, status_value="active")
        return "invoice"

    if event_type == "invoice.payment_failed":
        _apply_invoice(connection, obj, status_value="past_due")
        return "invoice"

    if event_type in {
        "charge.dispute.created",
        "charge.refunded",
        "radar.early_fraud_warning.created",
    }:
        customer_id = _customer_from_risk(obj)
        if customer_id:
            connection.execute(
                """
                UPDATE users
                SET subscription_status = ?
                WHERE stripe_customer_id = ?
                """,
                ("review", customer_id),
            )
        return "risk"

    return "ignored"


def _apply_subscription(
    connection: sqlite3.Connection,
    subscription: dict[str, Any],
    *,
    canceled: bool,
) -> None:
    customer_id = _id_of(subscription.get("customer"))
    if not customer_id:
        return
    price_id = None
    quantity = 1
    period_end = subscription.get("current_period_end")
    items = _as_dict(subscription.get("items", {})).get("data") or []
    if items:
        first = _as_dict(items[0])
        price = _as_dict(first.get("price"))
        price_id = price.get("id")
        quantity = int(first.get("quantity") or 1)
        period_end = period_end or first.get("current_period_end")
    status_value = "canceled" if canceled else subscription.get("status")
    connection.execute(
        """
        UPDATE users
        SET subscription_id = ?,
            plan = ?,
            subscription_status = ?,
            current_period_end = ?
        WHERE stripe_customer_id = ?
        """,
        (
            subscription.get("id"),
            plan_code_for_price(price_id),
            status_value,
            float(period_end) if period_end else None,
            customer_id,
        ),
    )
    email_row = connection.execute(
        "SELECT email FROM users WHERE stripe_customer_id = ?",
        (customer_id,),
    ).fetchone()
    if email_row is not None:
        _upsert_organization(
            connection,
            email_row["email"],
            customer_id=customer_id,
            subscription_id=subscription.get("id"),
            plan=canonical_plan(plan_code_for_price(price_id)),
            status_value=status_value,
            period_end=float(period_end) if period_end else None,
            quantity=quantity,
        )


def _apply_invoice(
    connection: sqlite3.Connection,
    invoice: dict[str, Any],
    *,
    status_value: str,
) -> None:
    customer_id = _id_of(invoice.get("customer"))
    subscription_id = _id_of(invoice.get("subscription"))
    if not customer_id:
        return
    connection.execute(
        """
        UPDATE users
        SET subscription_status = ?,
            subscription_id = COALESCE(?, subscription_id)
        WHERE stripe_customer_id = ?
        """,
        (status_value, subscription_id, customer_id),
    )


def _table_exists(connection: sqlite3.Connection, name: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _quantity_from_metadata(metadata: dict[str, Any]) -> int:
    try:
        return max(1, int(metadata.get("quantity") or 1))
    except (TypeError, ValueError):
        return 1


def _upsert_organization(
    connection: sqlite3.Connection,
    email: str,
    *,
    customer_id: str | None,
    subscription_id: str | None,
    plan: str | None,
    status_value: str | None,
    period_end: float | None,
    quantity: int,
) -> None:
    """Mirror entitlement onto an organization when the tenancy tables exist."""
    if not _table_exists(connection, "organizations"):
        return
    normalized = email.strip().lower()
    kind = {
        "families": "family",
        "teams": "team",
        "enterprise": "team",
    }.get(plan or "", "personal")
    seat_limit = {"personal": 1, "families": 6, "family": 6, "plus": 1}.get(plan or "")
    connection.execute(
        """
        INSERT INTO organizations (
            id, name, kind, owner_email, seat_limit, quantity,
            stripe_customer_id, subscription_id, plan, subscription_status, current_period_end
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(owner_email) DO UPDATE SET
            stripe_customer_id = COALESCE(excluded.stripe_customer_id, organizations.stripe_customer_id),
            subscription_id = COALESCE(excluded.subscription_id, organizations.subscription_id),
            plan = COALESCE(excluded.plan, organizations.plan),
            subscription_status = COALESCE(excluded.subscription_status, organizations.subscription_status),
            current_period_end = COALESCE(excluded.current_period_end, organizations.current_period_end),
            quantity = excluded.quantity,
            seat_limit = excluded.seat_limit,
            kind = excluded.kind
        """,
        (
            f"org_{normalized}",
            normalized,
            kind,
            normalized,
            seat_limit,
            quantity,
            customer_id,
            subscription_id,
            plan,
            status_value,
            period_end,
        ),
    )


def _customer_from_risk(obj: dict[str, Any]) -> str | None:
    """Resolve the customer from the event, then from an embedded charge."""
    customer_id = _id_of(obj.get("customer"))
    if customer_id:
        return customer_id
    charge = obj.get("charge")
    if isinstance(charge, dict):
        return _id_of(charge.get("customer"))
    if billing_environment() != "production" or not isinstance(charge, str) or not charge:
        return None
    try:
        retrieved = stripe_client().v1.charges.retrieve(charge)
    except Exception:
        return None
    if isinstance(retrieved, dict):
        return _id_of(retrieved.get("customer"))
    return _id_of(getattr(retrieved, "customer", None))


def _id_of(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return value.get("id")
    return getattr(value, "id", None)
