"""Shared pytest setup."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


@pytest.fixture(autouse=True)
def _setup_token(monkeypatch) -> None:
    monkeypatch.setenv("HAVELOCK_SETUP_TOKEN", "test-setup-token")
