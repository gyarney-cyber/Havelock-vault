"""Desktop discovery of self-hosted server data and authenticator parsing."""

from __future__ import annotations

import json

from server_setup import discover_server_data_dir, remember_server_data_dir
from totp_service import secret_from_input


def test_discover_server_data_dir_from_project_data(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("HAVELOCK_DATA_DIR", raising=False)
    marker_parent = tmp_path / "prefs"
    marker_parent.mkdir()
    monkeypatch.setattr(
        "server_setup.desktop_config_dir",
        lambda: marker_parent,
    )
    data = tmp_path / "data"
    data.mkdir()
    (data / "server-secrets.json").write_text(
        json.dumps({"setupToken": "setup-from-file"}),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    found = discover_server_data_dir()
    assert found == data
    assert (marker_parent / "server-data-dir").read_text(encoding="utf-8").strip() == str(
        data
    )


def test_remember_server_data_dir_accepts_secrets_file(tmp_path, monkeypatch) -> None:
    marker_parent = tmp_path / "prefs"
    marker_parent.mkdir()
    monkeypatch.setattr(
        "server_setup.desktop_config_dir",
        lambda: marker_parent,
    )
    data = tmp_path / "data"
    data.mkdir()
    secrets = data / "server-secrets.json"
    secrets.write_text(json.dumps({"setupToken": "x"}), encoding="utf-8")
    directory = remember_server_data_dir(secrets)
    assert directory == data


def test_secret_from_input_parses_otpauth() -> None:
    uri = "otpauth://totp/Havelock:Bank?secret=JBSWY3DPEHPK3PXP&issuer=Havelock"
    assert secret_from_input(uri) == "JBSWY3DPEHPK3PXP"