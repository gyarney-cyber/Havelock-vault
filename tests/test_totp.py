"""Two-factor code checks for HAVELOCK Vault."""

from totp_service import code_is_valid, new_totp_secret


def test_rejects_wrong_code() -> None:
    secret = new_totp_secret()
    assert code_is_valid(secret, "000000") is False


def test_qr_png_starts_with_png_header() -> None:
    from totp_service import provisioning_uri, qr_png

    secret = new_totp_secret()
    png = qr_png(provisioning_uri(secret, "local-vault"))
    assert png.startswith(b"\x89PNG")


def test_accepts_current_code() -> None:
    import pyotp

    secret = new_totp_secret()
    code = pyotp.TOTP(secret).now()
    assert code_is_valid(secret, code) is True
