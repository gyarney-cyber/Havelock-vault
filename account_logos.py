"""Site logos for saved logins. Falls back to the purple HAVELOCK lock."""

from __future__ import annotations

import io
from urllib.request import Request, urlopen

from PIL import Image

from account_links import host_for, icon_candidates
from brand_mark import app_icon

_CACHE: dict[str, Image.Image] = {}


def account_logo(url: str, service: str, size: int = 36) -> Image.Image:
    """Return a cached site icon, or the purple lock."""
    host = host_for(url)
    cached = _CACHE.get(host)
    if cached is not None:
        return cached.resize((size, size))
    return app_icon(size)


def remember_logo(host: str, image: Image.Image) -> None:
    """Store a downloaded logo for later list refreshes."""
    if host:
        _CACHE[host] = image.convert("RGBA")


def has_logo(host: str) -> bool:
    """Return whether this host's icon is already cached."""
    return bool(host) and host in _CACHE


def fetch_favicon(url: str) -> Image.Image | None:
    """Download the site icon from the site itself. Does not use a logo service."""
    host = host_for(url)
    if not host:
        return None
    page = _fetch_text(f"https://{host}/")
    for icon_url in icon_candidates(host, page):
        image = _fetch_image(icon_url)
        if image is not None:
            remember_logo(host, image)
            return image
    return None


def _https_only(url: str) -> bool:
    return url.startswith("https://")


def _fetch_text(url: str) -> str:
    if not _https_only(url):
        return ""
    request = Request(url, headers={"User-Agent": "HAVELOCKVault"})
    try:
        with urlopen(request, timeout=2) as response:
            payload = response.read(60_000)
        return payload.decode("utf-8", errors="ignore")
    except (OSError, ValueError):
        return ""


def _fetch_image(url: str) -> Image.Image | None:
    if not _https_only(url):
        return None
    request = Request(url, headers={"User-Agent": "HAVELOCKVault"})
    try:
        with urlopen(request, timeout=2) as response:
            payload = response.read(200_000)
        return Image.open(io.BytesIO(payload)).convert("RGBA")
    except (OSError, ValueError):
        return None
