"""Plan capacity and the single next offer that keeps a subscriber in HAVELOCK Vault."""

from __future__ import annotations

from datetime import datetime, timezone

PLAN_CAPACITY = {
    "local": None,
    "community": None,
    "plus": None,
    "personal": None,
    "family": None,
    "families": None,
    "teams": None,
    "enterprise": None,
}

PLAN_LADDER = ("local", "personal", "families", "teams", "enterprise")


def next_plan(plan: str) -> str | None:
    """Return the next commercial tier above this plan."""
    aliases = {"community": "local", "plus": "personal", "family": "families"}
    current = aliases.get(plan, plan)
    if current not in PLAN_LADDER:
        return "personal"
    index = PLAN_LADDER.index(current)
    if index + 1 >= len(PLAN_LADDER):
        return None
    return PLAN_LADDER[index + 1]


def password_is_due(set_at: datetime | None, rotation_days: int, now: datetime) -> bool:
    """Return whether a saved password has reached the user's reset interval."""
    if rotation_days <= 0 or set_at is None:
        return False
    start = set_at if set_at.tzinfo else set_at.replace(tzinfo=timezone.utc)
    current = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    return (current - start).days >= rotation_days


def capacity_for(plan: str) -> int | None:
    """Return the saved-login cap. None means unlimited."""
    return PLAN_CAPACITY.get(plan, PLAN_CAPACITY["local"])
