"""TLS helpers so local clients trust the self-hosted CA."""

from __future__ import annotations

import os
import ssl
from pathlib import Path
from urllib.request import urlopen

from server_setup import tls_dir


def ssl_context() -> ssl.SSLContext | None:
    configured = os.environ.get("HAVELOCK_TLS_CA", "").strip()
    candidates = [Path(configured)] if configured else []
    candidates.append(tls_dir() / "ca.crt")
    candidates.append(Path(__file__).resolve().parent.joinpath("data", "tls", "ca.crt"))
    candidates.append(
        Path(__file__).resolve().parent.joinpath("api", "data", "tls", "ca.crt")
    )
    for path in candidates:
        if path and path.exists():
            return ssl.create_default_context(cafile=str(path))
    return None


def open_url(request, timeout: float = 8):
    context = ssl_context()
    if context is None:
        return urlopen(request, timeout=timeout)
    return urlopen(request, timeout=timeout, context=context)
