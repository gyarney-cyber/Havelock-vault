"""Typography and shell styling for the modern desktop UI."""

from __future__ import annotations

import sys

import customtkinter as ctk

# Home / Mobile mockups use Inter + Space Grotesk; fall back to system UI fonts.
if sys.platform == "darwin":
    FONT_BODY = "SF Pro Text"
    FONT_DISPLAY = "SF Pro Display"
elif sys.platform == "win32":
    FONT_BODY = "Segoe UI"
    FONT_DISPLAY = "Segoe UI Semibold"
else:
    FONT_BODY = "Cantarell"
    FONT_DISPLAY = "Cantarell"

CORNER_PANEL = 18
CORNER_CONTROL = 14
WINDOW_ALPHA = 0.93
SHELL_INSET = 10
OUTER_BG = "#080612"


def body_font(size: int = 15, *, weight: str = "normal") -> ctk.CTkFont:
    return ctk.CTkFont(family=FONT_BODY, size=size, weight=weight)


def display_font(size: int = 26, *, weight: str = "bold") -> ctk.CTkFont:
    return ctk.CTkFont(family=FONT_DISPLAY, size=size, weight=weight)


def label_font(size: int = 13, *, weight: str = "normal") -> ctk.CTkFont:
    return ctk.CTkFont(family=FONT_BODY, size=size, weight=weight)