"""Paths to the Havelock Vault logos and UI export."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent
UI_PROJECT = ROOT / "Havelock Vault logos and UI-project"
ICON_KIT = UI_PROJECT / "havelock-vault-icons"
ASSETS = ROOT / "assets"
MASTER_PNG = ASSETS / "havelock-vault.png"
MASTER_ICNS = ASSETS / "havelock-vault.icns"


def icon_kit_available() -> bool:
    return (ICON_KIT / "ios" / "AppIcon-1024.png").is_file()