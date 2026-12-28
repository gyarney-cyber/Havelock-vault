"""Havelock does not use Pillow ImageMath, the CVE-2026-137940 sink."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_product_code_does_not_call_pillow_imagemath() -> None:
    skip = {".venv", "web", "dist", "build", "node_modules"}
    hits = []
    for path in ROOT.rglob("*.py"):
        if any(part in skip for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8")
        if "ImageMath" in text and path.name != "test_pillow_scope.py":
            hits.append(str(path.relative_to(ROOT)))
    assert hits == []
