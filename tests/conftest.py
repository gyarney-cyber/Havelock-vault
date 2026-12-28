"""Shared pytest setup."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _setup_token(monkeypatch) -> None:
    monkeypatch.setenv("HAVELOCK_SETUP_TOKEN", "test-setup-token")
