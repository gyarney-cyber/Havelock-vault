"""Public HAVELOCK Vault subscription prices.

Stripe Price ids live in the environment, one per plan and interval.
Legacy STRIPE_PRICE_PLUS and STRIPE_PRICE_FAMILY still map to Personal
and Families so existing webhook fixtures keep resolving.
"""

from __future__ import annotations

import os
from pathlib import Path

# Annual unit amounts are the monthly price times 12.
PLAN_CATALOG = (
    {
        "code": "community",
        "name": "Community",
        "unitAmount": 0,
        "currency": "usd",
        "interval": None,
        "perSeat": False,
        "seatLimit": 1,
        "label": "Free",
        "cloudSync": False,
        "detail": "Unlimited local passwords, phone approval, and self-hosted Docker.",
    },
    {
        "code": "personal",
        "name": "Personal",
        "unitAmount": 200,
        "annualUnitAmount": 2400,
        "currency": "usd",
        "interval": "year",
        "perSeat": False,
        "seatLimit": 1,
        "label": "$2/month, billed annually",
        "cloudSync": True,
        "detail": "Item TOTP, 2 GB attachments, emergency access, health reports, aliases.",
    },
    {
        "code": "families",
        "name": "Families",
        "unitAmount": 450,
        "annualUnitAmount": 5400,
        "currency": "usd",
        "interval": "year",
        "perSeat": False,
        "seatLimit": 6,
        "label": "$4.50/month, billed annually",
        "cloudSync": True,
        "detail": "Personal features for up to 6 people, shared collections, family admin.",
    },
    {
        "code": "teams",
        "name": "Teams",
        "unitAmount": 450,
        "annualUnitAmount": 5400,
        "currency": "usd",
        "interval": "month",
        "perSeat": True,
        "seatLimit": None,
        "label": "$4.50/user/month",
        "cloudSync": True,
        "detail": "Organizations, RBAC, shared folders, audit log, CLI secrets.",
    },
    {
        "code": "enterprise",
        "name": "Enterprise",
        "unitAmount": 800,
        "annualUnitAmount": 9600,
        "currency": "usd",
        "interval": "month",
        "perSeat": True,
        "seatLimit": None,
        "label": "$8/user/month",
        "cloudSync": True,
        "detail": "Teams plus SSO, SCIM hooks, password policy, and a self-hosted license.",
    },
)

# Older desktop builds still send these plan codes.
LEGACY_PLAN_CODES = {
    "local": "community",
    "plus": "personal",
    "family": "families",
}

PRICE_ENV_BY_PLAN = {
    ("personal", "month"): "STRIPE_PRICE_PERSONAL_MONTH",
    ("personal", "year"): "STRIPE_PRICE_PERSONAL_YEAR",
    ("families", "month"): "STRIPE_PRICE_FAMILIES_MONTH",
    ("families", "year"): "STRIPE_PRICE_FAMILIES_YEAR",
    ("teams", "month"): "STRIPE_PRICE_TEAMS_MONTH",
    ("teams", "year"): "STRIPE_PRICE_TEAMS_YEAR",
    ("enterprise", "month"): "STRIPE_PRICE_ENTERPRISE_MONTH",
    ("enterprise", "year"): "STRIPE_PRICE_ENTERPRISE_YEAR",
    ("plus", "month"): "STRIPE_PRICE_PLUS",
    ("family", "month"): "STRIPE_PRICE_FAMILY",
}


def load_project_env() -> None:
    """Load KEY=VALUE pairs from the project .env without overriding the shell."""
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))
