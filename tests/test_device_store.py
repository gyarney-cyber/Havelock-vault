"""Desktop device key files stay private and round-trip."""

from __future__ import annotations

from device_store import load_or_create_device, save_device


def test_device_file_is_private(tmp_path) -> None:
    path = tmp_path / "device.json"
    created = load_or_create_device(path)
    assert created["signPrivateKey"]
    assert path.stat().st_mode & 0o777 == 0o600
    loaded = load_or_create_device(path)
    assert loaded["signPublicKey"] == created["signPublicKey"]
    created["deviceId"] = "dev_test"
    save_device(created, path)
    assert load_or_create_device(path)["deviceId"] == "dev_test"
