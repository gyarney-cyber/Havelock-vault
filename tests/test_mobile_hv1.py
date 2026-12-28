"""The mobile hv1 client can open a vault sealed by Python."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from hv1 import create_envelope
from recovery_key import generate_recovery_codes

ROOT = Path(__file__).resolve().parents[1]
VAULT = {
    "accounts": [
        {
            "id": "acct-1",
            "service": "Mail",
            "username": "ada@example.com",
            "password": "stored-locally",
        }
    ]
}


def test_mobile_client_opens_a_python_hv1_vault() -> None:
    envelope, _uvk = create_envelope(
        VAULT, "master-password", generate_recovery_codes(1), "ada@example.com"
    )
    script = """
import { openHv1 } from './mobile/hv1.js';
const envelope = JSON.parse(process.env.HAVELOCK_ENVELOPE);
const opened = await openHv1(envelope, 'master-password');
if (opened.vault.accounts[0].password !== 'stored-locally') {
  throw new Error('mobile client could not read the password');
}
console.log('ok');
"""
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        env={
            **dict(**{key: value for key, value in __import__("os").environ.items()}),
            "HAVELOCK_ENVELOPE": json.dumps(envelope),
        },
    )
    assert completed.returncode == 0, completed.stderr
    assert "ok" in completed.stdout
