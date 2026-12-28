"""Local import from Bitwarden, 1Password, and Apple Passwords."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from vault_import import ImportError, import_export
from vault_store import VaultStore


def test_apple_csv_imports_login_and_totp(tmp_path: Path) -> None:
    path = tmp_path / "apple.csv"
    path.write_text(
        "Title,URL,Username,Password,Notes,OTPAuth\n"
        "Mail,https://mail.example,ada@example.com,stored-locally,inbox,"
        "otpauth://totp/Mail:ada?secret=JBSWY3DPEHPK3PXP\n",
        encoding="utf-8",
    )
    report = import_export(path)
    assert report.source == "Apple Passwords CSV"
    assert report.imported[0].password == "stored-locally"
    assert report.imported[0].totp_secret == "JBSWY3DPEHPK3PXP"
    assert report.skipped == []


def test_bitwarden_csv_and_missing_password_are_reported(tmp_path: Path) -> None:
    path = tmp_path / "bitwarden.csv"
    path.write_text(
        "name,login_uri,login_username,login_password,login_totp,notes\n"
        "Bank,https://bank.example,ada,bank-secret,,\n"
        "Empty,https://empty.example,ada,,,\n",
        encoding="utf-8",
    )
    report = import_export(path)
    assert report.source == "Bitwarden CSV"
    assert len(report.imported) == 1
    assert any("no password" in row for row in report.skipped)


def test_bitwarden_json_imports_passkey_only_with_private_key(tmp_path: Path) -> None:
    path = tmp_path / "bitwarden.json"
    path.write_text(
        json.dumps(
            {
                "encrypted": False,
                "items": [
                    {
                        "type": 1,
                        "name": "Mail",
                        "login": {
                            "username": "ada@example.com",
                            "password": "stored-locally",
                            "uris": [{"uri": "https://mail.example"}],
                        },
                        "fido2Credentials": [
                            {"credentialId": "no-key"},
                            {"credentialId": "with-key", "keyValue": "private-bytes"},
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    report = import_export(path)
    assert report.imported[0].webauthn[0].credential_id == "with-key"
    assert report.imported[0].webauthn[0].private_key == "private-bytes"
    assert report.imported[0].webauthn[0].sign_count == 0
    assert any("private key" in row for row in report.skipped)


def test_encrypted_bitwarden_json_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "locked.json"
    path.write_text(json.dumps({"encrypted": True, "items": []}), encoding="utf-8")
    with pytest.raises(ImportError):
        import_export(path)


def test_onepassword_csv_and_1pux(tmp_path: Path) -> None:
    csv_path = tmp_path / "onepassword.csv"
    csv_path.write_text(
        "Title,Url,Username,Password,Notes\n"
        "Shop,https://shop.example,ada,shop-secret,vip\n",
        encoding="utf-8",
    )
    csv_report = import_export(csv_path)
    assert csv_report.source == "1Password CSV"
    assert csv_report.imported[0].service == "Shop"

    pux = tmp_path / "export.1pux"
    payload = {
        "accounts": [
            {
                "vaults": [
                    {
                        "items": [
                            {
                                "categoryUuid": "001",
                                "overview": {
                                    "title": "Forum",
                                    "url": "https://forum.example",
                                },
                                "details": {
                                    "loginFields": [
                                        {"designation": "username", "value": "ada"},
                                        {
                                            "designation": "password",
                                            "value": "forum-secret",
                                        },
                                    ],
                                    "notesPlain": "",
                                },
                            }
                        ]
                    }
                ]
            }
        ]
    }
    with zipfile.ZipFile(pux, "w") as archive:
        archive.writestr("export.data", json.dumps(payload))
    pux_report = import_export(pux)
    assert pux_report.imported[0].password == "forum-secret"


def test_imported_login_round_trips_through_the_vault(tmp_path: Path) -> None:
    path = tmp_path / "apple.csv"
    path.write_text(
        "Title,URL,Username,Password,Notes,OTPAuth\n"
        "Mail,https://mail.example,ada@example.com,stored-locally,,\n",
        encoding="utf-8",
    )
    store = VaultStore(vault_path=tmp_path / "vault.enc")
    store.create("master-password")
    for entry in import_export(path).imported:
        store.data.upsert_account(entry)
    store.save()
    reopened = VaultStore(vault_path=tmp_path / "vault.enc")
    reopened.unlock("master-password")
    assert reopened.data.accounts[0].password == "stored-locally"
    assert b"stored-locally" not in (tmp_path / "vault.enc").read_bytes()


def test_imported_passkey_survives_vault_reload(tmp_path: Path) -> None:
    path = tmp_path / "bitwarden.json"
    path.write_text(
        json.dumps(
            {
                "encrypted": False,
                "items": [
                    {
                        "type": 1,
                        "name": "Mail",
                        "login": {
                            "username": "ada@example.com",
                            "password": "stored-locally",
                            "uris": [{"uri": "https://mail.example"}],
                        },
                        "fido2Credentials": [
                            {"credentialId": "with-key", "keyValue": "private-bytes"}
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    store = VaultStore(vault_path=tmp_path / "vault.enc")
    store.create("master-password")
    for entry in import_export(path).imported:
        store.data.upsert_account(entry)
    store.save()
    reopened = VaultStore(vault_path=tmp_path / "vault.enc")
    reopened.unlock("master-password")
    assert reopened.data.accounts[0].webauthn[0].private_key == "private-bytes"
    assert b"private-bytes" not in (tmp_path / "vault.enc").read_bytes()
