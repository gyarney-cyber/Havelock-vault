"""Free-tier limits and HAVELOCK Vault Cloud entitlement checks."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from urllib.parse import quote

from pricing import PLAN_CATALOG

FREE_APPLICATION_LIMIT = 3


def api_base() -> str:
    """Return the HAVELOCK Vault API origin used for Stripe Checkout."""
    return os.environ.get("HAVELOCK_API_URL", "http://127.0.0.1:8000").strip().rstrip("/")


def current_plan(email: str) -> str:
    """Return local, plus, or family. A failed check stays on the free plan."""
    normalized = email.strip().lower()
    if not normalized:
        return "local"
    url = f"{api_base()}/billing/{quote(normalized)}"
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        return "local"
    if not payload.get("cloudSync"):
        return "local"
    plan = str(payload.get("plan") or "personal")
    allowed = {"plus", "family", "personal", "families", "teams", "enterprise"}
    return plan if plan in allowed else "personal"


def subscription_unlocks_more_apps(email: str) -> bool:
    """Return whether Stripe reports an active HAVELOCK Vault Cloud plan."""
    return current_plan(email) != "local"


def start_checkout(email: str, plan: str, interval: str = "year", quantity: int = 1) -> str:
    """Ask the API for a Stripe Checkout URL for a paid HAVELOCK plan."""
    request = urllib.request.Request(
        f"{api_base()}/billing/checkout",
        data=json.dumps(
            {
                "email": email.strip().lower(),
                "plan": plan,
                "interval": interval,
                "quantity": max(1, quantity),
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(detail or "Stripe Checkout could not be started.") from exc
    except (OSError, urllib.error.URLError, json.JSONDecodeError, TimeoutError) as exc:
        raise RuntimeError(
            "HAVELOCK Vault API is not reachable. Start it from the api folder."
        ) from exc
    url = payload.get("url")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise RuntimeError("Stripe did not return a Checkout URL.")
    return url
