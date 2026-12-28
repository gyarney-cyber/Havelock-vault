"""Authenticator-app codes for HAVELOCK Vault unlock."""

from __future__ import annotations

import io

import pyotp
import qrcode


def new_totp_secret() -> str:
    """Create a random base32 secret for an authenticator app."""
    return pyotp.random_base32()


def provisioning_uri(secret: str, account_name: str) -> str:
    """Return the otpauth URI the user can add to an authenticator app."""
    return pyotp.TOTP(secret).provisioning_uri(
        name=account_name or "vault",
        issuer_name="HAVELOCK Vault",
    )


def qr_png(uri: str) -> bytes:
    """Render an otpauth URI as a PNG QR code."""
    image = qrcode.make(uri, box_size=6, border=2)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def current_code(secret: str) -> str:
    """Return the current 6-digit code for a saved item secret."""
    if not secret:
        return ""
    return pyotp.TOTP(secret).now()


def code_is_valid(secret: str, code: str) -> bool:
    """Check a 6-digit code. Allows one 30-second step of clock drift."""
    digits = "".join(character for character in code if character.isdigit())
    if len(digits) != 6 or not secret:
        return False
    return bool(pyotp.TOTP(secret).verify(digits, valid_window=1))
