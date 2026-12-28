"""Saved-login logos fall back without contacting a site."""

from account_logos import account_logo, fetch_favicon, host_for


def test_logo_uses_the_site_host_and_falls_back_offline() -> None:
    assert host_for("example.com/login") == "example.com"
    assert host_for("") == ""
    image = account_logo("", "Mail", 36)
    assert image.size == (36, 36)
    assert fetch_favicon("") is None
