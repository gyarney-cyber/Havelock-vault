"""Encrypted server backup, restore, TLS setup, and admin limits."""

from __future__ import annotations

import json
import sqlite3

from fastapi.testclient import TestClient

from api import main
from server_backup import BackupError, create_encrypted_backup, restore_encrypted_backup
from server_setup import ensure_tls_certificates, load_or_create_secrets, prepare_server


def test_prepare_server_creates_tls_and_secrets(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HAVELOCK_DATA_DIR", str(tmp_path))
    status = prepare_server()
    assert (tmp_path / "tls" / "server.crt").exists()
    assert (tmp_path / "tls" / "ca.crt").exists()
    assert (tmp_path / "server-secrets.json").exists()
    assert status["backupKey"]
    assert status["adminToken"]
    assert load_or_create_secrets()["setupToken"]
    certs = ensure_tls_certificates()
    assert certs["serverCert"].exists()


def test_encrypted_backup_round_trip_and_restore(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HAVELOCK_DATA_DIR", str(tmp_path))
    prepare_server()
    database = tmp_path / "havelock_sync.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE vaults (user_email TEXT, envelope_json TEXT)")
    connection.execute(
        "INSERT INTO vaults VALUES (?, ?)",
        ("ada@example.com", '{"format":"hv1","ciphertext":"sealed"}'),
    )
    connection.commit()
    connection.close()

    backup = create_encrypted_backup(source=database)
    payload = json.loads(backup.read_text())
    assert payload["format"] == "hv-backup-1"
    assert "ada@example.com" not in backup.read_text()
    assert "sealed" not in backup.read_text()

    connection = sqlite3.connect(database)
    connection.execute("DELETE FROM vaults")
    connection.commit()
    connection.close()

    restore_encrypted_backup(backup, destination=database)
    connection = sqlite3.connect(database)
    row = connection.execute("SELECT envelope_json FROM vaults").fetchone()
    connection.close()
    assert row[0] == '{"format":"hv1","ciphertext":"sealed"}'


def test_restore_rejects_wrong_key_and_tampering(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HAVELOCK_DATA_DIR", str(tmp_path))
    prepare_server()
    database = tmp_path / "havelock_sync.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE vaults (id TEXT)")
    connection.commit()
    connection.close()
    backup = create_encrypted_backup(source=database)

    try:
        restore_encrypted_backup(
            backup, secret="wrong-backup-key", destination=database
        )
        raise AssertionError("wrong key must fail")
    except BackupError:
        pass

    payload = json.loads(backup.read_text())
    payload["ciphertext"] = "00" + payload["ciphertext"][2:]
    backup.write_text(json.dumps(payload))
    try:
        restore_encrypted_backup(backup, destination=database)
        raise AssertionError("tampered backup must fail")
    except BackupError:
        pass


def test_admin_page_cannot_approve_or_unlock_and_backup_needs_token(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("HAVELOCK_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SELF_HOSTED", "true")
    monkeypatch.setattr(main, "DATABASE_PATH", tmp_path / "vault.sqlite3")
    prepare_server()
    main.initialize_database()
    client = TestClient(main.app)

    page = client.get("/admin")
    assert page.status_code == 200
    assert "cannot unlock a vault or approve a device" in page.text
    assert "master password" not in page.text.lower()

    denied = client.post("/admin/backup")
    assert denied.status_code == 401

    token = load_or_create_secrets()["adminToken"]
    created = client.post("/admin/backup", headers={"X-Havelock-Admin": token})
    assert created.status_code == 200
    assert created.json()["backup"].endswith(".hvbackup")
