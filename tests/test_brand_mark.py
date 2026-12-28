"""Branded icons load from the UI kit when present."""

from brand_assets import ICON_KIT, icon_kit_available
from brand_mark import _master_icon, app_icon


def test_brand_kit_is_present() -> None:
    assert icon_kit_available()
    assert (ICON_KIT / "ios" / "AppIcon-1024.png").is_file()


def test_app_icon_uses_branded_master() -> None:
    master = _master_icon()
    assert master is not None
    assert master.size == (1024, 1024)
    sized = app_icon(64)
    assert sized.size == (64, 64)