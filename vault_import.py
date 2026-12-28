"""Import logins from local export files. Plaintext never leaves this computer."""

from __future__ import annotations

import csv
import json
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

from models import AccountEntry, WebAuthnCredential


class ImportError(Exception):
    """Raised when an export file cannot be read."""


@dataclass
class ImportReport:
    source: str
    imported: list[AccountEntry] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    def summary(self) -> str:
        lines = [
            f"Imported {len(self.imported)} login(s) from {self.source}.",
            f"{len(self.skipped)} row(s) did not transfer.",
            "Delete the export file after you confirm the vault.",
        ]
        lines.extend(self.skipped)
        return "\n".join(lines)


def import_export(path: Path) -> ImportReport:
    suffix = path.suffix.lower()
    if suffix == ".1pux":
        return _import_1pux(path)
    if suffix == ".json":
        return _import_json(path)
    if suffix == ".csv":
        return _import_csv(path)
    raise ImportError(
        "Use a Bitwarden CSV/JSON, 1Password CSV/1PUX, or Apple Passwords CSV file."
    )


def _import_csv(path: Path) -> ImportReport:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ImportError("The export file could not be read.") from exc
    reader = csv.DictReader(text.splitlines())
    if not reader.fieldnames:
        raise ImportError("The CSV file has no header row.")
    headers = {name.strip().lower(): name for name in reader.fieldnames if name}
    source = _csv_source(headers)
    report = ImportReport(source=source)
    for index, row in enumerate(reader, start=2):
        mapped = {_norm(key): (value or "").strip() for key, value in row.items()}
        _add_login(
            report,
            title=_first(mapped, "name", "title", "item name"),
            username=_first(mapped, "login_username", "username", "user name"),
            password=_first(mapped, "login_password", "password"),
            url=_first(mapped, "login_uri", "url", "website", "login url"),
            notes=_first(mapped, "notes", "note"),
            totp=_first(
                mapped, "login_totp", "otpauth", "otp", "one-time password", "totp"
            ),
            row_label=f"{source} row {index}",
        )
    return report


def _import_json(path: Path) -> ImportReport:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ImportError("The JSON export could not be read.") from exc
    if not isinstance(payload, dict):
        raise ImportError("The JSON export is not a Bitwarden vault.")
    if payload.get("encrypted") is True:
        raise ImportError(
            "Export an unencrypted Bitwarden JSON file. Encrypted exports stay closed."
        )
    report = ImportReport(source="Bitwarden JSON")
    for index, item in enumerate(payload.get("items") or [], start=1):
        if not isinstance(item, dict):
            report.skipped.append(f"Bitwarden JSON item {index}: not an object.")
            continue
        if int(item.get("type") or 0) != 1:
            report.skipped.append(
                f"Bitwarden JSON item {index} ({item.get('name') or 'untitled'}): not a login."
            )
            _report_passkeys(report, item, f"Bitwarden JSON item {index}")
            continue
        login = item.get("login") or {}
        uris = login.get("uris") or []
        url = ""
        if uris and isinstance(uris[0], dict):
            url = str(uris[0].get("uri") or "")
        entry = _add_login(
            report,
            title=str(item.get("name") or ""),
            username=str(login.get("username") or ""),
            password=str(login.get("password") or ""),
            url=url,
            notes=str(item.get("notes") or ""),
            totp=str(login.get("totp") or ""),
            row_label=f"Bitwarden JSON item {index}",
        )
        _attach_passkeys(report, entry, item, f"Bitwarden JSON item {index}")
    return report


def _import_1pux(path: Path) -> ImportReport:
    report = ImportReport(source="1Password 1PUX")
    try:
        with zipfile.ZipFile(path) as archive:
            raw = archive.read("export.data")
    except (OSError, KeyError, zipfile.BadZipFile) as exc:
        raise ImportError("The 1PUX file could not be read.") from exc
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ImportError("The 1PUX export data is not valid JSON.") from exc
    index = 0
    for account in payload.get("accounts") or []:
        for vault in account.get("vaults") or []:
            for item in vault.get("items") or []:
                index += 1
                _import_1pux_item(report, item, index)
    return report


def _import_1pux_item(report: ImportReport, item: dict[str, Any], index: int) -> None:
    overview = item.get("overview") or {}
    details = item.get("details") or {}
    title = str(overview.get("title") or item.get("title") or "")
    category = str(item.get("categoryUuid") or item.get("category") or "")
    if category and category not in {"001", "login", "Login"}:
        report.skipped.append(
            f"1Password 1PUX item {index} ({title or 'untitled'}): not a login."
        )
        _report_passkeys(report, item, f"1Password 1PUX item {index}")
        return
    username = ""
    password = str(details.get("password") or "")
    totp = ""
    for login_field in details.get("loginFields") or []:
        designation = str(login_field.get("designation") or "")
        value = str(login_field.get("value") or "")
        if designation == "username":
            username = value
        elif designation == "password" and not password:
            password = value
    for section in details.get("sections") or []:
        for section_field in section.get("fields") or []:
            value = section_field.get("value")
            if isinstance(value, dict) and value.get("totp"):
                totp = str(value.get("totp") or "")
    url = str(overview.get("url") or "")
    if not url:
        urls = overview.get("urls") or []
        if urls and isinstance(urls[0], dict):
            url = str(urls[0].get("url") or "")
    entry = _add_login(
        report,
        title=title,
        username=username,
        password=password,
        url=url,
        notes=str(details.get("notesPlain") or ""),
        totp=totp,
        row_label=f"1Password 1PUX item {index}",
    )
    _attach_passkeys(report, entry, item, f"1Password 1PUX item {index}")


def _add_login(
    report: ImportReport,
    *,
    title: str,
    username: str,
    password: str,
    url: str,
    notes: str,
    totp: str,
    row_label: str,
) -> AccountEntry | None:
    if not password:
        report.skipped.append(f"{row_label}: no password.")
        return None
    service = title or _host(url) or "Imported login"
    entry = AccountEntry(
        id=uuid4().hex,
        service=service[:120],
        username=(username or "unknown")[:160],
        password=password,
        url=url,
        uris=[url] if url else [],
        notes=notes,
        totp_secret=_totp_secret(totp),
    )
    report.imported.append(entry)
    return entry


def _attach_passkeys(
    report: ImportReport,
    entry: AccountEntry | None,
    item: dict[str, Any],
    row_label: str,
) -> None:
    credentials = item.get("fido2Credentials") or item.get("passkeys") or []
    if not credentials:
        return
    if entry is None:
        _report_passkeys(report, item, row_label)
        return
    kept: list[WebAuthnCredential] = []
    for cred in credentials:
        if not isinstance(cred, dict):
            report.skipped.append(f"{row_label}: passkey record was not readable.")
            continue
        private_key = str(
            cred.get("keyValue")
            or cred.get("privateKey")
            or cred.get("private_key")
            or ""
        )
        credential_id = str(
            cred.get("credentialId")
            or cred.get("credential_id")
            or cred.get("id")
            or ""
        )
        if not private_key or not credential_id:
            report.skipped.append(
                f"{row_label}: passkey did not include a private key and was not imported."
            )
            continue
        kept.append(
            WebAuthnCredential(
                credential_id=credential_id[:512],
                public_key=str(cred.get("publicKey") or cred.get("public_key") or ""),
                private_key=private_key,
                sign_count=0,
            )
        )
    entry.webauthn = kept


def _report_passkeys(
    report: ImportReport, item: dict[str, Any], row_label: str
) -> None:
    credentials = item.get("fido2Credentials") or item.get("passkeys") or []
    for _cred in credentials:
        report.skipped.append(
            f"{row_label}: passkey did not transfer with a usable login."
        )


def _csv_source(headers: dict[str, str]) -> str:
    if "login_username" in headers or "login_password" in headers:
        return "Bitwarden CSV"
    if "otpauth" in headers and "title" in headers and "url" in headers:
        return "Apple Passwords CSV"
    if "username" in headers and ("url" in headers or "website" in headers):
        return "1Password CSV"
    return "CSV export"


def _first(row: dict[str, str], *names: str) -> str:
    for name in names:
        if row.get(name):
            return row[name]
    return ""


def _norm(value: str) -> str:
    return value.strip().lower()


def _totp_secret(value: str) -> str:
    text = value.strip()
    if not text:
        return ""
    if text.lower().startswith("otpauth://"):
        parsed = urlparse(text)
        secret = parse_qs(parsed.query).get("secret", [""])[0]
        return secret.replace(" ", "").upper()
    return text.replace(" ", "").upper()


def _host(url: str) -> str:
    try:
        return urlparse(url if "://" in url else f"https://{url}").hostname or ""
    except ValueError:
        return ""
