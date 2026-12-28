"""Pages and icons attached to one saved login."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

_LINK = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
_ATTR = re.compile(r"""([a-zA-Z:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_SIGN_IN = ("login", "signin", "sign-in", "sign_in", "logon", "log-in")
_FALLBACK_ICONS = (
    "/favicon.ico",
    "/apple-touch-icon.png",
    "/apple-touch-icon-precomposed.png",
)


@dataclass(frozen=True)
class OpenTarget:
    """One page the user can open for a saved login."""

    label: str
    url: str
    host: str
    kind: str


def host_for(url: str) -> str:
    """Return the hostname of a saved address."""
    text = http_url(url)
    if not text:
        return ""
    return (urlparse(text).hostname or "").lower()


def http_url(value: str) -> str:
    """Return an http(s) address, or nothing for a blank or non-web value."""
    text = value.strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"https://{text}"
    parsed = urlparse(text)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    return text


def open_targets(url: str, uris: list[str], service: str = "") -> list[OpenTarget]:
    """List the website, My account page, and sign-in page saved on one login."""
    pages: list[str] = []
    primary = http_url(url)
    if primary:
        pages.append(primary)
    for uri in uris:
        page = http_url(uri)
        if page and page not in pages:
            pages.append(page)

    bases = [
        _base_label(_kind(page), service, host_for(page), index == 0)
        for index, page in enumerate(pages)
    ]
    counts: dict[str, int] = {}
    for base in bases:
        counts[base] = counts.get(base, 0) + 1

    seen: dict[str, int] = {}
    targets: list[OpenTarget] = []
    for page, base in zip(pages, bases, strict=True):
        host = host_for(page)
        seen[base] = seen.get(base, 0) + 1
        label = base if counts[base] == 1 else f"{base} ({host})"
        targets.append(OpenTarget(label=label, url=page, host=host, kind=_kind(page)))
    return targets


def preferred_target(targets: list[OpenTarget]) -> OpenTarget | None:
    """Prefer the sign-in page, then a My account page, then the website."""
    for kind in ("signin", "account", "site"):
        for target in targets:
            if target.kind == kind:
                return target
    return None


def icon_candidates(host: str, html: str = "") -> list[str]:
    """Return icon addresses for a host, page icons first, then the usual files."""
    if not host:
        return []
    found: list[str] = []
    for href in _icons_from_html(html):
        absolute = urljoin(f"https://{host}/", href)
        parsed = urlparse(absolute)
        if parsed.scheme in {"http", "https"} and not _is_svg(absolute):
            found.append(absolute)
    found.extend(f"https://{host}{path}" for path in _FALLBACK_ICONS)
    unique: list[str] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique


def _kind(url: str) -> str:
    parsed = urlparse(url)
    blob = f"{parsed.hostname or ''} {parsed.path}".casefold()
    if any(token in blob for token in _SIGN_IN):
        return "signin"
    if "account" in blob:
        return "account"
    return "site"


def _base_label(kind: str, service: str, host: str, primary: bool) -> str:
    if kind == "signin":
        return "Sign in"
    if kind == "account":
        return "My account"
    if primary and service.strip():
        return service.strip()
    return host or "Website"


def _icons_from_html(html: str) -> list[str]:
    hrefs: list[str] = []
    for tag in _LINK.finditer(html):
        attrs: dict[str, str] = {}
        for match in _ATTR.finditer(tag.group(0)):
            attrs[match.group(1).lower()] = match.group(2) if match.group(2) is not None else match.group(3)
        rel = attrs.get("rel", "").casefold()
        href = attrs.get("href", "").strip()
        if href and "icon" in rel and not _is_svg(href):
            hrefs.append(href)
    return hrefs


def _is_svg(value: str) -> bool:
    return value.split("?", 1)[0].casefold().endswith(".svg")
