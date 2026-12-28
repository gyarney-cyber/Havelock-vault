"""Frozen hv1 vectors published for audit."""

from __future__ import annotations

import json
from pathlib import Path

from hv1 import open_with_password, open_with_recovery

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "audit" / "test-vectors.json").read_text()
)


def test_published_vector_opens_with_password_and_recovery() -> None:
    opened, uvk = open_with_password(VECTORS["envelope"], VECTORS["masterPassword"])
    recovered, recovered_key = open_with_recovery(
        VECTORS["envelope"], VECTORS["recoveryCodes"][0]
    )
    assert opened["accounts"][0]["password"] == "stored-locally"
    assert recovered["accounts"][0]["username"] == "ada@example.com"
    assert uvk == recovered_key
    assert "stored-locally" not in json.dumps(VECTORS["envelope"])
