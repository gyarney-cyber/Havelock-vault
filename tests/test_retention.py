"""Next-plan offers for HAVELOCK Vault capacity."""

from datetime import datetime, timedelta, timezone

from retention import capacity_for, next_plan, password_is_due


def test_free_steps_through_the_open_core_tiers() -> None:
    assert next_plan("local") == "personal"
    assert next_plan("plus") == "families"
    assert next_plan("families") == "teams"
    assert next_plan("teams") == "enterprise"
    assert next_plan("enterprise") is None


def test_saved_logins_are_unlimited_on_every_tier() -> None:
    assert capacity_for("local") is None
    assert capacity_for("personal") is None
    assert capacity_for("enterprise") is None


def test_password_reset_follows_the_chosen_interval() -> None:
    now = datetime.now(timezone.utc)
    fresh = now - timedelta(days=10)
    stale = now - timedelta(days=90)
    assert password_is_due(stale, 90, now)
    assert not password_is_due(fresh, 90, now)
    assert not password_is_due(stale, 0, now)
    assert not password_is_due(None, 90, now)
