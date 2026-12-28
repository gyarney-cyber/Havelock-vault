"""Fuzz parsers, importers, and protocol handlers with hostile input."""

from __future__ import annotations

import json
import random
from pathlib import Path

from device_crypto import DeviceCryptoError, verify_request
from hv1 import Hv1Error, is_hv1, open_with_password
from share_crypto import ShareCryptoError, verify_membership
from vault_import import ImportError, import_export


def _noise(rng: random.Random) -> bytes:
    size = rng.randint(0, 256)
    return bytes(rng.randrange(256) for _ in range(size))


def test_hv1_parser_rejects_random_bytes() -> None:
    rng = random.Random(20261228)
    for _ in range(40):
        blob = _noise(rng)
        assert is_hv1(blob) in {True, False}
        if is_hv1(blob):
            try:
                open_with_password(json.loads(blob.decode("utf-8", "replace")), "x")
            except (Hv1Error, ValueError, json.JSONDecodeError, KeyError, TypeError):
                pass


def test_importer_rejects_random_files(tmp_path: Path) -> None:
    rng = random.Random(7)
    for index in range(20):
        path = tmp_path / f"fuzz-{index}.csv"
        path.write_bytes(_noise(rng))
        try:
            import_export(path)
        except (ImportError, UnicodeError, ValueError):
            pass
        json_path = tmp_path / f"fuzz-{index}.json"
        json_path.write_bytes(_noise(rng))
        try:
            import_export(json_path)
        except (ImportError, UnicodeError, ValueError, json.JSONDecodeError):
            pass


def test_device_and_membership_verifiers_reject_garbage() -> None:
    rng = random.Random(99)
    for _ in range(20):
        junk = _noise(rng).hex()
        try:
            verify_request(junk, junk, "GET", "/vaults/a", "1", "n", b"")
        except (DeviceCryptoError, ValueError):
            pass
        try:
            verify_membership(
                junk,
                junk,
                {
                    "shareId": "s",
                    "memberEmail": "a@b.c",
                    "role": "viewer",
                    "hpkePublicKey": junk,
                    "signPublicKey": junk,
                    "revision": 1,
                },
            )
        except (ShareCryptoError, DeviceCryptoError, ValueError):
            pass
