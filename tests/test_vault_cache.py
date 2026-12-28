"""Desktop encrypted envelope cache used for offline sync."""

from vault_cache import cached_revision, load_envelope, save_envelope


def test_vault_cache_round_trip(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(
        "vault_cache.device_key_path",
        lambda: tmp_path / "device.json",
    )
    envelope = {"format": "hv1", "revision": 3, "ciphertext": "abc"}
    save_envelope("User@Example.com", envelope)
    loaded = load_envelope("user@example.com")
    assert loaded == envelope
    assert cached_revision("user@example.com") == 3