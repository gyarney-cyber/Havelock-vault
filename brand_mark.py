"""HAVELOCK Vault mark: a rounded tile with a lock, drawn in code."""

from __future__ import annotations

import shutil
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

from brand_assets import ASSETS, ICON_KIT, MASTER_ICNS, MASTER_PNG
INK = (9, 9, 11, 255)
VIOLET = (124, 108, 245, 255)
TILE = (17, 17, 19, 255)
SHACKLE = (250, 250, 250, 255)


def _downscale(image: Image.Image, width: int, height: int) -> Image.Image:
    return image.resize((width, height), Image.Resampling.LANCZOS)


def _master_icon() -> Image.Image | None:
    if MASTER_PNG.is_file():
        with Image.open(MASTER_PNG) as source:
            return source.convert("RGBA")
    kit_icon = ICON_KIT / "ios" / "AppIcon-1024.png"
    if kit_icon.is_file():
        with Image.open(kit_icon) as source:
            return source.convert("RGBA")
    return None


def app_icon(size: int = 256) -> Image.Image:
    """Return the branded mark, or draw a fallback lock tile."""
    master = _master_icon()
    if master is not None:
        return master.resize((size, size), Image.Resampling.LANCZOS)
    scale = 4
    canvas = size * scale
    image = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    margin = int(canvas * 0.06)
    draw.rounded_rectangle(
        (margin, margin, canvas - margin, canvas - margin),
        radius=int(canvas * 0.22),
        fill=TILE,
    )

    cx = canvas // 2
    body_w = int(canvas * 0.30)
    body_h = int(canvas * 0.26)
    body_top = int(canvas * 0.46)
    body = (cx - body_w, body_top, cx + body_w, body_top + body_h)
    draw.rounded_rectangle(body, radius=int(canvas * 0.06), fill=VIOLET)

    outer_w = int(canvas * 0.20)
    inner_w = int(canvas * 0.10)
    shackle_top = int(canvas * 0.22)
    shackle_bottom = body_top + int(canvas * 0.04)
    mask = Image.new("L", (canvas, canvas), 0)
    mask_draw = ImageDraw.Draw(mask)
    mask_draw.pieslice(
        (cx - outer_w, shackle_top, cx + outer_w, shackle_top + outer_w * 2),
        start=180,
        end=360,
        fill=255,
    )
    mask_draw.pieslice(
        (cx - inner_w, shackle_top + (outer_w - inner_w), cx + inner_w, shackle_top + outer_w + inner_w),
        start=180,
        end=360,
        fill=0,
    )
    leg = outer_w - inner_w
    mask_draw.rectangle((cx - outer_w, shackle_top + outer_w, cx - outer_w + leg, shackle_bottom), fill=255)
    mask_draw.rectangle((cx + outer_w - leg, shackle_top + outer_w, cx + outer_w, shackle_bottom), fill=255)
    shackle = Image.new("RGBA", (canvas, canvas), VIOLET)
    image.paste(shackle, (0, 0), mask)
    draw.rounded_rectangle(body, radius=int(canvas * 0.06), fill=VIOLET)

    hole = int(canvas * 0.035)
    keyhole_top = body_top + int(body_h * 0.28)
    draw.ellipse((cx - hole, keyhole_top, cx + hole, keyhole_top + hole * 2), fill=INK)
    draw.rounded_rectangle(
        (cx - hole // 2, keyhole_top + hole, cx + hole // 2, keyhole_top + hole * 3),
        radius=hole // 3,
        fill=INK,
    )
    return _downscale(image, size, size)


def monogram(letter: str, size: int = 64) -> Image.Image:
    """Return a small rounded tile with the application's initial."""
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, size - 1, size - 1), radius=size // 4, fill=VIOLET)
    glyph = (letter or "?").strip()[:1].upper()
    draw.text((size // 2, size // 2), glyph, fill=SHACKLE, anchor="mm")
    return image


def write_icon_files() -> Path:
    """Write the PNG and the macOS icon set used by the Dock and the .app."""
    ASSETS.mkdir(parents=True, exist_ok=True)
    kit_icns = ICON_KIT / "macos" / "HavelockVault.icns"
    if kit_icns.is_file():
        shutil.copyfile(kit_icns, MASTER_ICNS)
    master = _master_icon()
    if master is None:
        master = app_icon(1024)
        master.save(MASTER_PNG, format="PNG")
    elif MASTER_PNG.is_file():
        with Image.open(MASTER_PNG) as saved:
            master = saved.convert("RGBA")
    else:
        master.save(MASTER_PNG, format="PNG")
    if master.size != (1024, 1024):
        master = master.resize((1024, 1024), Image.Resampling.LANCZOS)
    path = MASTER_PNG
    iconset = ASSETS / "HavelockVault.iconset"
    iconset.mkdir(parents=True, exist_ok=True)
    for stale in iconset.glob("*.png"):
        stale.unlink()
    for pixels in (16, 32, 128, 256, 512):
        master.resize((pixels, pixels), Image.Resampling.LANCZOS).save(iconset / f"icon_{pixels}x{pixels}.png")
        master.resize((pixels * 2, pixels * 2), Image.Resampling.LANCZOS).save(
            iconset / f"icon_{pixels}x{pixels}@2x.png"
        )
    return path


def lock_shell(width: int = 720, height: int = 920) -> Image.Image:
    """Return a smooth lock window. Pixels outside the lock are clear."""
    scale = 4
    canvas_w = width * scale
    canvas_h = height * scale
    image = Image.new("RGBA", (canvas_w, canvas_h), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    center = canvas_w // 2
    body_top = int(canvas_h * 0.16)
    body = (int(canvas_w * 0.035), body_top, canvas_w - int(canvas_w * 0.035), canvas_h - int(canvas_h * 0.02))
    radius = int(canvas_w * 0.16)
    draw.rounded_rectangle(body, radius=radius, fill=(17, 17, 19, 255))

    outer = int(canvas_w * 0.11)
    inner = int(canvas_w * 0.055)
    shackle_top = int(canvas_h * 0.025)
    mask = Image.new("L", (canvas_w, canvas_h), 0)
    mask_draw = ImageDraw.Draw(mask)
    mask_draw.pieslice(
        (center - outer, shackle_top, center + outer, shackle_top + outer * 2),
        start=180,
        end=360,
        fill=255,
    )
    mask_draw.pieslice(
        (center - inner, shackle_top + (outer - inner), center + inner, shackle_top + outer + inner),
        start=180,
        end=360,
        fill=0,
    )
    leg = outer - inner
    mask_draw.rectangle((center - outer, shackle_top + outer, center - outer + leg, body_top + radius), fill=255)
    mask_draw.rectangle((center + outer - leg, shackle_top + outer, center + outer, body_top + radius), fill=255)
    accent = Image.new("RGBA", (canvas_w, canvas_h), VIOLET)
    image.paste(accent, (0, 0), mask)
    draw.rounded_rectangle(body, radius=radius, fill=(17, 17, 19, 255))
    inset = int(canvas_w * 0.012)
    draw.rounded_rectangle(
        (body[0] + inset, body[1] + inset, body[2] - inset, body[3] - inset),
        radius=radius - inset,
        outline=(124, 108, 245, 90),
        width=max(3, scale),
    )
    alpha = image.getchannel("A").filter(ImageFilter.GaussianBlur(radius=1.4))
    image.putalpha(alpha)
    return _downscale(image, width, height)
