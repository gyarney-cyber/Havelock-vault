"""TLS client trusts the local self-hosted CA without strict X.509 checks."""

from __future__ import annotations

from pathlib import Path
from urllib.request import Request

import pytest

from server_setup import ensure_tls_certificates
from tls_client import open_url, ssl_context


def test_ssl_context_loads_local_ca(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HAVELOCK_DATA_DIR", str(tmp_path))
    ensure_tls_certificates()
    context = ssl_context()
    assert context is not None
    assert context.check_hostname is False