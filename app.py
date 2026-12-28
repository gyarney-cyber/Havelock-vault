"""Desktop GUI entry point for HAVELOCK Vault."""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
import re
import subprocess
import threading
import time
import webbrowser


def _name_macos_menu() -> None:
    """Show HAVELOCK Vault in the macOS menu bar instead of Python."""
    try:
        from Foundation import NSBundle
    except ImportError:
        return
    bundle = NSBundle.mainBundle()
    info = bundle.localizedInfoDictionary() or bundle.infoDictionary()
    if info is None:
        return
    info["CFBundleName"] = "HAVELOCK Vault"
    info["CFBundleDisplayName"] = "HAVELOCK Vault"
    info["CFBundleShortVersionString"] = "1.0.0"
    info["CFBundleVersion"] = "1.0.0"
    info["NSHumanReadableCopyright"] = "Zero-knowledge, self-hosted."


_name_macos_menu()

import tkinter as tk
from tkinter import filedialog, messagebox

from PIL import Image, ImageTk

import customtkinter as ctk
from pydantic import ValidationError

from account_links import http_url, open_targets, preferred_target
from account_logos import account_logo, fetch_favicon, has_logo, host_for
from identity import APP_VERSION, PRODUCT_SITE_NOTE
from brand_mark import app_icon, lock_shell, write_icon_files

from crypto_service import VaultCryptoError
from alias_service import plus_alias
from entitlements import current_plan, start_checkout, subscription_unlocks_more_apps
from models import AccountEntry, utc_now
from password_generator import generate_password
from password_manager import PasswordManager
from pricing import PLAN_CATALOG
from retention import capacity_for, next_plan, password_is_due
from local_handoff import clear_session
from vault_sync import (
    VaultSyncError,
    fetch_session_command,
    publish_session_command,
    sync_desktop_vault,
)
from totp_service import (
    current_code,
    new_totp_secret,
    provisioning_uri,
    qr_png,
    secret_from_input,
)
from ui_theme import (
    CORNER_CONTROL,
    CORNER_PANEL,
    OUTER_BG,
    SHELL_INSET,
    WINDOW_ALPHA,
    body_font,
    display_font,
    label_font,
)
from unlock_sound import play_close, play_key, play_open, play_unlock
from vault_store import VaultStore, VaultStoreError

BG = "#0F0B1A"
PANEL = "#150F24"
DETAIL_PANEL = "#1A1429"
FIELD = "#231B38"
TRACK = "#3A2F57"
ACCENT = "#7C3AED"
ACCENT_DIM = "#3B2A6B"
TEXT = "#F3F0FF"
MUTED = "#B9AFD6"
NAV_MUTED = "#C4B5FD"
DANGER = "#fb7185"
INK = "#FFFFFF"
FIELD_BORDER = "#6D5C99"
ACCENT_HOVER = "#A78BFA"
INPUT_BG = "#120D20"
BROWSER_APPS = {
    "safari",
    "google chrome",
    "firefox",
    "arc",
    "microsoft edge",
    "brave browser",
    "opera",
    "chromium",
    "orion",
    "vivaldi",
    "dia",
}

CLIPBOARD_CLEAR_MS = 30_000
IDLE_LOCK_MS = 120_000
MODERN_WINDOW_SIZE = (1180, 720)
LOCK_WINDOW_SIZE = (1100, 860)
NAV_WIDTH = 220
CHROME_HEIGHT = 52
DETAIL_MIN_WIDTH = 400

IGNORED_APPS = {
    "havelock vault",
    "python",
    "finder",
    "dock",
    "loginwindow",
    "system settings",
    "system preferences",
    "control center",
    "notification center",
    "spotlight",
    "window server",
    "universal control",
}


class PasswordManagerApp(ctk.CTk):
    """CustomTkinter desktop app for the encrypted password vault."""

    def __init__(self) -> None:
        super().__init__()
        self.title("HAVELOCK Vault")
        try:
            self.tk.call("tk", "appname", "HAVELOCK Vault")
        except tk.TclError:
            pass
        self._install_mac_about()
        self.protocol("WM_DELETE_WINDOW", self._close_app)
        self.resizable(False, False)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")
        self._icons: dict[str, ctk.CTkImage] = {}
        self._drag_armed = False
        self._use_lock_shell = False
        self._chrome_lock_btn: ctk.CTkButton | None = None
        self._more_menu_btn: ctk.CTkButton | None = None
        self._sync_footer_label: ctk.CTkLabel | None = None
        self._last_sync_summary = ""
        self._configure_shell()

        self.store = VaultStore()
        self._account_email = ""
        self._session_revision: int | None = None
        self._session_poll = False
        self._closing = False
        self._trust_started = time.time()
        self._sync_lock = threading.Lock()
        self._auto_sync = False
        self.failed_unlocks = 0
        self.locked_until = 0.0
        self.policy = PasswordManager()
        self.selected_account_id: str | None = None
        self.password_visible = False
        self.account_list: ctk.CTkScrollableFrame | None = None
        self.form_frame: ctk.CTkFrame | None = None
        self.password_entry: ctk.CTkEntry | None = None
        self.notes_text: ctk.CTkTextbox | None = None

        self.master_password_var = tk.StringVar()
        self.recovery_key_var = tk.StringVar()
        self.new_master_password_var = tk.StringVar()
        self.pending_recovery_key = ""
        self.service_var = tk.StringVar()
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.url_var = tk.StringVar()
        self.uris_var = tk.StringVar()
        self.item_totp_var = tk.StringVar()
        self.item_totp_live_var = tk.StringVar()
        self.search_var = tk.StringVar()
        self.status_var = tk.StringVar()
        self.strength_var = tk.StringVar(value="Weak")
        self.form_title_var = tk.StringVar(value="Add an account")
        self.open_choice = tk.StringVar(value="Add a URL first")
        self._open_targets: dict[str, str] = {}
        self.open_menu: ctk.CTkOptionMenu | None = None
        self.recovery_saved_var = tk.BooleanVar(value=False)
        self.password_var.trace_add("write", self._update_strength_label)
        self.search_var.trace_add("write", lambda *_args: self._refresh_account_list())
        for variable in (self.service_var, self.url_var, self.uris_var):
            variable.trace_add("write", lambda *_args: self._sync_open_menu())
        self._companion_popup: ctk.CTkToplevel | None = None
        self._prompted_apps: set[str] = set()
        self._capture_ready = False
        self._logo_fetches: set[str] = set()
        self._clipboard_job: str | None = None
        self._totp_job: str | None = None
        self._idle_job: str | None = None
        self._idle_bindings = False
        self.item_totp_var.trace_add("write", lambda *_args: self._schedule_totp_tick())
        self._apply_window_icon()

        self._show_unlock_screen()
        self.after(1500, self._watch_trust)
        self.after(2000, self._watch_frontmost)

    def _configure_shell(self) -> None:
        """Default to the full-window UI. Set HAVELOCK_LOCK_SHELL=1 for the lock frame."""
        if os.environ.get("HAVELOCK_LOCK_SHELL", "").strip() == "1":
            self._use_lock_shell = True
            self._shape_lock_shell()
            return
        self._shape_modern_shell()

    def _apply_window_geometry(self) -> None:
        width, height = LOCK_WINDOW_SIZE if self._use_lock_shell else MODERN_WINDOW_SIZE
        self.geometry(f"{width}x{height}")
        self.minsize(width, height)
        self.maxsize(width, height)

    def _apply_modern_window_effects(self) -> None:
        if sys.platform != "darwin":
            try:
                self.attributes("-alpha", WINDOW_ALPHA)
            except tk.TclError:
                pass
            return
        try:
            self.attributes("-alpha", WINDOW_ALPHA)
            self.tk.call(
                "tk::unsupported::MacWindowStyle",
                "style",
                self._w,
                "document",
                "closeBox collapseBox resizable",
            )
        except tk.TclError:
            pass

    def _shape_modern_shell(self) -> None:
        """Full dark window aligned with the Home mockup."""
        self.configure(fg_color=OUTER_BG)
        self._apply_modern_window_effects()
        chrome = ctk.CTkFrame(
            self,
            fg_color=PANEL,
            corner_radius=CORNER_PANEL,
            height=CHROME_HEIGHT,
            border_width=1,
            border_color=FIELD_BORDER,
        )
        chrome.pack(fill="x", side="top", padx=SHELL_INSET, pady=(SHELL_INSET, 6))
        chrome.pack_propagate(False)
        brand = ctk.CTkFrame(chrome, fg_color="transparent")
        brand.pack(side="left", fill="y", padx=14, pady=8)
        ctk.CTkLabel(
            brand,
            image=self._brand_mark("chrome-brand", (36, 36)),
            text="",
        ).pack(side="left", padx=(0, 10))
        titles = ctk.CTkFrame(brand, fg_color="transparent")
        titles.pack(side="left")
        ctk.CTkLabel(
            titles,
            text="Havelock Vault",
            font=display_font(18),
            text_color=TEXT,
        ).pack(anchor="w")
        ctk.CTkLabel(
            titles,
            text=f"v{APP_VERSION}  ·  unlock on this device",
            font=label_font(11),
            text_color=MUTED,
        ).pack(anchor="w")
        actions = ctk.CTkFrame(chrome, fg_color="transparent")
        actions.pack(side="right", padx=10, pady=8)
        self._more_menu_btn = self._btn(
            actions, "More", self._open_more_menu, width=68, height=30
        )
        self._more_menu_btn.pack(side="left", padx=3)
        self._btn(
            actions,
            "Pair phone",
            self._start_phone_pair,
            width=88,
            height=30,
        ).pack(side="left", padx=3)
        self._btn(
            actions,
            "Sync",
            self._sync_shared_vault,
            width=68,
            height=30,
        ).pack(side="left", padx=3)
        self._chrome_lock_btn = ctk.CTkButton(
            actions,
            text="Lock vault",
            width=96,
            height=30,
            command=self._lock_vault,
            fg_color=ACCENT_DIM,
            hover_color=ACCENT,
            text_color=ACCENT,
            state="disabled",
        )
        self._chrome_lock_btn.pack(side="left", padx=3)
        shell = ctk.CTkFrame(self, fg_color="transparent")
        shell.pack(
            fill="both",
            expand=True,
            padx=SHELL_INSET,
            pady=(0, SHELL_INSET),
        )
        self._page = ctk.CTkFrame(
            shell,
            fg_color=BG,
            corner_radius=CORNER_PANEL,
            border_width=1,
            border_color=FIELD_BORDER,
        )
        self._page.pack(fill="both", expand=True)
        self._apply_window_geometry()

    def _set_chrome_lock_enabled(self, enabled: bool) -> None:
        button = self._chrome_lock_btn
        if button is None or not button.winfo_exists():
            return
        button.configure(state="normal" if enabled else "disabled")

    def _shape_lock_shell(self) -> None:
        """Float a small translucent lock. Drag the shackle to move it."""
        self.overrideredirect(True)
        try:
            self.attributes("-alpha", 0.94)
        except tk.TclError:
            pass
        try:
            self.tk.call(
                "tk::unsupported::MacWindowStyle", "style", self._w, "plain", "none"
            )
            tk.Misc.configure(self, bg="systemTransparent")
            self.attributes("-transparent", True)
        except tk.TclError:
            self.configure(fg_color=BG)

        shell = lock_shell(1100, 860)
        self._lock_photo = ImageTk.PhotoImage(shell)
        self._lock_backdrop = tk.Label(
            self,
            image=self._lock_photo,
            bd=0,
            highlightthickness=0,
            bg="systemTransparent",
        )
        self._lock_backdrop.place(x=0, y=0, relwidth=1, relheight=1)
        self._lock_backdrop.bind("<ButtonPress-1>", self._begin_drag)
        self._lock_backdrop.bind("<B1-Motion>", self._drag_window)

        self._host = ctk.CTkFrame(
            self,
            fg_color=PANEL,
            corner_radius=46,
            border_width=0,
            width=940,
            height=620,
        )
        self._host.place(x=80, y=168)
        self._host.pack_propagate(False)
        self._page = ctk.CTkFrame(
            self._host, fg_color="transparent", corner_radius=0, border_width=0
        )
        self._install_chrome(self._host, "HAVELOCK", self.destroy)
        self._page.pack(fill="both", expand=True, padx=4, pady=(0, 6))
        self._bind_drag(self._lock_backdrop)
        self._host.lift()
        self._apply_window_geometry()

    def _bind_drag(self, widget: tk.Misc) -> None:
        widget.bind("<ButtonPress-1>", self._begin_drag)
        widget.bind("<B1-Motion>", self._drag_window)
        widget.bind(
            "<ButtonRelease-1>", lambda _event: setattr(self, "_drag_armed", False)
        )

    def _begin_drag(self, event: tk.Event) -> None:
        self._drag_armed = True
        self._drag_x = event.x_root - self.winfo_x()
        self._drag_y = event.y_root - self.winfo_y()

    def _drag_window(self, event: tk.Event) -> None:
        if not getattr(self, "_drag_armed", False):
            return
        self.geometry(f"+{event.x_root - self._drag_x}+{event.y_root - self._drag_y}")

    def _frontmost_app(self) -> str:
        """Return the front application name. Does not read its windows or keystrokes."""
        try:
            output = subprocess.check_output(
                ["lsappinfo", "front"], text=True, timeout=1
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        quoted = re.findall(r'"([^"]+)"', output)
        return quoted[-1].strip() if quoted else ""

    def _front_browser_url(self, app_name: str) -> str:
        """Read only the front tab URL. Page contents and passwords stay unread."""
        scripts = {
            "safari": 'tell application "Safari" to get URL of front document',
            "google chrome": 'tell application "Google Chrome" to get URL of active tab of front window',
            "chrome": 'tell application "Google Chrome" to get URL of active tab of front window',
            "microsoft edge": 'tell application "Microsoft Edge" to get URL of active tab of front window',
            "brave browser": 'tell application "Brave Browser" to get URL of active tab of front window',
            "arc": 'tell application "Arc" to get URL of active tab of front window',
            "orion": 'tell application "Orion" to get URL of front document',
        }
        script = scripts.get(app_name.casefold())
        if script is None:
            return ""
        try:
            output = subprocess.check_output(
                ["osascript", "-e", script],
                text=True,
                timeout=1,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        return output.strip()

    def _watch_frontmost(self) -> None:
        """Offer to save a login when a new app or website comes forward."""
        try:
            if (
                self._capture_ready
                and self.store._master_password
                and self._companion_popup is None
            ):
                name = self._frontmost_app()
                site_url = self._front_browser_url(name)
                host = host_for(site_url) if site_url else ""
                label = host or name
                key = label.casefold()
                if key and key not in IGNORED_APPS and key not in self._prompted_apps:
                    self._prompted_apps.add(key)
                    match = next(
                        (
                            account
                            for account in self.store.data.accounts
                            if account.service.casefold() == key
                            or host_for(account.url).casefold() == key
                            or any(
                                host_for(uri).casefold() == key for uri in account.uris
                            )
                        ),
                        None,
                    )
                    self._open_signup_popup(
                        application=label,
                        existing=match,
                        site_url=site_url,
                    )
        finally:
            self.after(2500, self._watch_frontmost)

    def _install_chrome(self, parent, title: str, close) -> ctk.CTkFrame:
        """A translucent bar you can drag, with a close control on the right."""
        bar = ctk.CTkFrame(parent, fg_color="transparent", height=34)
        bar.pack(fill="x", padx=14, pady=(6, 0))
        bar.pack_propagate(False)
        heading = ctk.CTkLabel(
            bar,
            text=title,
            text_color=TEXT,
            fg_color="transparent",
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        heading.pack(side="left", padx=(8, 0))
        button = ctk.CTkButton(
            bar,
            text="Close",
            width=72,
            height=28,
            corner_radius=16,
            fg_color=FIELD,
            hover_color=DANGER,
            text_color=TEXT,
            command=close,
        )
        button.pack(side="right")
        self._bind_drag(bar)
        self._bind_drag(heading)
        return bar

    def _style_popup(self, popup: ctk.CTkToplevel, title: str = "HAVELOCK") -> None:
        popup.configure(fg_color=PANEL)
        if self._use_lock_shell:
            popup.overrideredirect(True)
            try:
                popup.attributes("-alpha", 0.94)
                self.tk.call(
                    "tk::unsupported::MacWindowStyle", "style", popup._w, "plain", "none"
                )
            except tk.TclError:
                pass
            self._install_chrome(popup, title, popup.destroy)
            self.update_idletasks()
            popup.geometry(f"+{self.winfo_x() + 80}+{self.winfo_y() + 120}")
        else:
            popup.title(title)
            popup.geometry("640x520")
            popup.transient(self)
            try:
                popup.attributes("-alpha", WINDOW_ALPHA)
                popup.attributes("-topmost", True)
            except tk.TclError:
                pass

    def _btn(self, parent, text: str, command, role: str = "secondary", **extra):
        styles = {
            "primary": {
                "fg_color": ACCENT,
                "hover_color": ACCENT_HOVER,
                "text_color": INK,
                "corner_radius": CORNER_CONTROL,
                "font": body_font(14, weight="bold"),
            },
            "secondary": {
                "fg_color": FIELD,
                "hover_color": ACCENT_DIM,
                "text_color": TEXT,
                "border_width": 1,
                "border_color": FIELD_BORDER,
                "corner_radius": CORNER_CONTROL,
                "font": body_font(14),
            },
            "danger": {
                "fg_color": "transparent",
                "hover_color": "#3a1020",
                "text_color": DANGER,
                "border_width": 1,
                "border_color": "#5a2430",
            },
        }
        return ctk.CTkButton(
            parent, text=text, command=command, **{**styles[role], **extra}
        )

    def _field(self, parent, **extra) -> ctk.CTkEntry:
        options = {
            "fg_color": FIELD,
            "border_color": FIELD_BORDER,
            "corner_radius": CORNER_CONTROL,
            "text_color": TEXT,
            "placeholder_text_color": MUTED,
            "font": body_font(14),
        }
        options.update(extra)
        return ctk.CTkEntry(parent, **options)

    def _labeled_field(
        self, parent, title: str, variable: tk.StringVar, secret: bool = False
    ) -> None:
        ctk.CTkLabel(
            parent,
            text=title,
            text_color=ACCENT,
            font=ctk.CTkFont(size=13, weight="bold"),
        ).pack(anchor="w", padx=28, pady=(8, 2))
        self._field(
            parent,
            textvariable=variable,
            width=380,
            show="*" if secret else "",
        ).pack(padx=28)

    def _apply_window_icon(self) -> None:
        self._icons.clear()
        icon = app_icon(256)
        self._window_icon = ImageTk.PhotoImage(icon)
        self.iconphoto(True, self._window_icon)
        write_icon_files()

    def _brand_mark(self, key: str, size: tuple[int, int]) -> ctk.CTkImage:
        pixel = max(size) * 3
        self._icons.pop(key, None)
        return self._mark(key, app_icon(pixel), size)

    def _mark(self, key: str, image, size: tuple[int, int]) -> ctk.CTkImage:
        cached = self._icons.get(key)
        if cached is None:
            cached = ctk.CTkImage(light_image=image, dark_image=image, size=size)
            self._icons[key] = cached
        return cached

    def _clear_root(self) -> None:
        self._capture_ready = False
        inner = getattr(self._page, "_scrollable_frame", self._page)
        for child in inner.winfo_children():
            child.destroy()

    def _app_root(self) -> Path:
        return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))

    def _clipboard_sensitive(self, text: str, status: str) -> None:
        """Copy text and clear the clipboard after 30 seconds if unchanged."""
        if self._clipboard_job is not None:
            try:
                self.after_cancel(self._clipboard_job)
            except (tk.TclError, ValueError):
                pass
            self._clipboard_job = None
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status_var.set(status)
        captured = text

        def clear_clipboard() -> None:
            self._clipboard_job = None
            try:
                if self.clipboard_get() == captured:
                    self.clipboard_clear()
            except tk.TclError:
                pass

        self._clipboard_job = self.after(CLIPBOARD_CLEAR_MS, clear_clipboard)

    def _touch_activity(self, _event: object = None) -> None:
        self._reset_idle_lock()

    def _reset_idle_lock(self) -> None:
        if self._idle_job is not None:
            try:
                self.after_cancel(self._idle_job)
            except (tk.TclError, ValueError):
                pass
        if self.store._master_password and not self._closing:
            self._idle_job = self.after(IDLE_LOCK_MS, self._lock_vault)

    def _cancel_idle_lock(self) -> None:
        if self._idle_job is not None:
            try:
                self.after_cancel(self._idle_job)
            except (tk.TclError, ValueError):
                pass
            self._idle_job = None
        if self._idle_bindings:
            for sequence in ("<Key>", "<Button-1>", "<Motion>"):
                try:
                    self.unbind_all(sequence)
                except tk.TclError:
                    pass
            self._idle_bindings = False

    def _cancel_totp_tick(self) -> None:
        if self._totp_job is not None:
            try:
                self.after_cancel(self._totp_job)
            except (tk.TclError, ValueError):
                pass
            self._totp_job = None
        self.item_totp_live_var.set("")

    def _schedule_totp_tick(self) -> None:
        if self._totp_job is not None:
            try:
                self.after_cancel(self._totp_job)
            except (tk.TclError, ValueError):
                pass
            self._totp_job = None

        def tick() -> None:
            secret = secret_from_input(self.item_totp_var.get())
            code = current_code(secret) if secret else ""
            self.item_totp_live_var.set(code)
            if self.form_frame is not None and self.form_frame.winfo_exists():
                self._totp_job = self.after(1000, tick)

        if self.form_frame is not None and self.form_frame.winfo_exists():
            tick()

    def _show_unlock_screen(self) -> None:
        self._cancel_idle_lock()
        self._cancel_totp_tick()
        self._set_chrome_lock_enabled(False)
        self._clear_root()

        frame = ctk.CTkFrame(
            self._page,
            fg_color=PANEL if self._use_lock_shell else BG,
            border_width=0,
        )
        frame.pack(expand=True, fill="both", padx=24, pady=24)

        title = "Unlock" if self.store.exists else "Create vault"
        action = "Unlock" if self.store.exists else "Create"

        if self._use_lock_shell:
            ctk.CTkLabel(
                frame,
                image=self._brand_mark("unlock", (72, 72)),
                text="",
            ).pack(padx=48, pady=(28, 0))
        else:
            ctk.CTkLabel(
                frame,
                image=self._brand_mark("unlock-modern", (64, 64)),
                text="",
            ).pack(padx=48, pady=(20, 8))
        ctk.CTkLabel(
            frame,
            text="Havelock Vault",
            font=display_font(30),
            text_color=TEXT,
        ).pack(padx=48, pady=(12 if not self._use_lock_shell else 8, 4))
        ctk.CTkLabel(
            frame,
            text=title,
            font=body_font(18, weight="bold"),
            text_color=ACCENT,
        ).pack(padx=48, pady=(0, 8))
        ctk.CTkLabel(
            frame,
            text="Unlock happens on this Mac. The server stores ciphertext only.",
            font=body_font(14),
            text_color=MUTED,
            wraplength=480,
        ).pack(padx=8, pady=(0, 12))

        password_entry = self._field(
            frame,
            textvariable=self.master_password_var,
            show="*",
            width=340,
            placeholder_text="Master password",
        )
        password_entry.pack(padx=48, pady=(0, 16))
        password_entry.focus()
        password_entry.bind("<Return>", lambda _event: self._handle_unlock())
        password_entry.bind("<KeyRelease>", self._password_key)

        ctk.CTkButton(
            frame,
            text=f"{action} Vault",
            command=self._handle_unlock,
            width=180,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color=INK,
        ).pack(pady=(0, 16))

        if self.store.exists and self.store.supports_recovery:
            ctk.CTkButton(
                frame,
                text="Reset with a recovery code",
                command=self._show_recovery_screen,
                width=220,
                fg_color=FIELD,
                text_color=ACCENT,
            ).pack(pady=(0, 16))
        elif self.store.exists:
            ctk.CTkLabel(
                frame,
                text="This vault has no recovery key. Create a new vault to enable reset.",
                text_color=MUTED,
                wraplength=360,
            ).pack(padx=48, pady=(0, 16))

        ctk.CTkLabel(
            frame,
            textvariable=self.status_var,
            text_color=DANGER,
        ).pack(padx=48, pady=(0, 32))

    def _password_key(self, event: tk.Event) -> None:
        if event.char and event.char.isprintable():
            play_key()

    def _handle_unlock(self) -> None:
        if time.time() < self.locked_until:
            wait = int(self.locked_until - time.time()) + 1
            self.status_var.set(f"Too many attempts. Wait {wait} seconds.")
            return

        master_password = self.master_password_var.get()

        try:
            if self.store.exists:
                self.store.unlock(master_password)
                self.failed_unlocks = 0
                self.master_password_var.set("")
                self.status_var.set("")
                play_unlock()
                if self.store.migrated_recovery_codes:
                    self.pending_recovery_key = "\n".join(
                        self.store.migrated_recovery_codes
                    )
                    self._show_recovery_onboarding()
                    return
                self._open_unlocked_vault()
            else:
                _, recovery_key = self.store.create(master_password)
                self.pending_recovery_key = recovery_key
                self.master_password_var.set("")
                self.status_var.set("")
                play_unlock()
                self._show_recovery_onboarding()
        except (VaultStoreError, VaultCryptoError) as exc:
            self.failed_unlocks += 1
            if self.failed_unlocks >= 5:
                self.locked_until = time.time() + 30
                self.failed_unlocks = 0
                self.status_var.set("Too many attempts. Wait 30 seconds.")
                return
            self.status_var.set(str(exc))
            return

    def _show_recovery_onboarding(self) -> None:
        self._clear_root()

        frame = ctk.CTkFrame(self._page, fg_color="transparent")
        frame.pack(expand=True, fill="both", padx=12, pady=8)

        ctk.CTkLabel(
            frame,
            text="Save your recovery codes",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=TEXT,
        ).pack(anchor="w", pady=(4, 4))
        ctk.CTkLabel(
            frame,
            text=(
                "Write these recovery codes down. Each code can reset the master password once. "
                "HAVELOCK Vault and a self-hosted server cannot recover the vault without them. "
                "After the vault opens, pair a phone for server approval."
            ),
            wraplength=500,
            justify="left",
            text_color=MUTED,
        ).pack(anchor="w", pady=(0, 8))

        ctk.CTkLabel(
            frame,
            text=self.pending_recovery_key,
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=ACCENT,
            wraplength=500,
            justify="left",
        ).pack(anchor="w", pady=(0, 12))

        ctk.CTkButton(
            frame,
            text="Copy recovery codes",
            command=self._copy_recovery_key,
            fg_color=FIELD,
            hover_color=ACCENT_DIM,
            text_color=TEXT,
        ).pack(anchor="w", pady=(0, 8))
        self.recovery_saved_var.set(False)
        ctk.CTkCheckBox(
            frame,
            text="I saved these recovery codes outside this computer",
            variable=self.recovery_saved_var,
            text_color=TEXT,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            border_color=ACCENT,
            command=self._toggle_recovery_continue,
        ).pack(anchor="w", pady=(0, 12))
        self._recovery_continue = ctk.CTkButton(
            frame,
            text="Open vault",
            command=self._continue_after_recovery,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color=INK,
            state="disabled",
        )
        self._recovery_continue.pack(anchor="w")

    def _toggle_recovery_continue(self) -> None:
        button = getattr(self, "_recovery_continue", None)
        if button is None:
            return
        button.configure(
            state="normal" if self.recovery_saved_var.get() else "disabled"
        )

    def _continue_after_recovery(self) -> None:
        if not self.recovery_saved_var.get():
            self.status_var.set("Save the recovery key before opening the vault.")
            return
        self._show_main_screen()

    def _copy_recovery_key(self) -> None:
        if not self.pending_recovery_key:
            return
        self._clipboard_sensitive(
            self.pending_recovery_key,
            "Recovery codes copied. Clipboard clears in 30 seconds.",
        )

    def _show_recovery_screen(self) -> None:
        self._clear_root()

        frame = ctk.CTkFrame(self._page, fg_color="transparent")
        frame.pack(expand=True, fill="both", padx=12, pady=8)

        ctk.CTkLabel(
            frame,
            text="Recovery codes",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color=ACCENT,
        ).pack(anchor="w", pady=(4, 4))
        ctk.CTkLabel(
            frame,
            text="Enter one unused recovery code from vault setup, then choose a new master password.",
            wraplength=500,
            justify="left",
            text_color=MUTED,
        ).pack(anchor="w", pady=(0, 8))
        ctk.CTkLabel(frame, text="Recovery code", text_color=ACCENT).pack(
            anchor="w", pady=(4, 2)
        )
        self._field(
            frame,
            textvariable=self.recovery_key_var,
            placeholder_text="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
        ).pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(frame, text="New master password", text_color=MUTED).pack(
            anchor="w", pady=(4, 2)
        )
        self._field(
            frame,
            textvariable=self.new_master_password_var,
            show="*",
        ).pack(fill="x", pady=(0, 12))

        self._btn(
            frame, "Reset master password", self._handle_recovery_reset, "primary"
        ).pack(anchor="w", pady=(0, 8))
        ctk.CTkButton(
            frame,
            text="Back to unlock",
            command=self._show_unlock_screen,
            fg_color=FIELD,
            text_color=ACCENT,
        ).pack(anchor="w", pady=(0, 8))

        ctk.CTkLabel(
            frame,
            textvariable=self.status_var,
            text_color=DANGER,
            wraplength=500,
            justify="left",
        ).pack(anchor="w", pady=(0, 8))

    def _handle_recovery_reset(self) -> None:
        recovery_key = self.recovery_key_var.get().strip()
        new_master_password = self.new_master_password_var.get()

        if not recovery_key:
            self.status_var.set("Recovery key is required.")
            return
        if len(new_master_password) < 8:
            self.status_var.set("New master password must be at least 8 characters.")
            return

        try:
            self.store.reset_master_password(recovery_key, new_master_password)
        except (VaultStoreError, VaultCryptoError) as exc:
            self.status_var.set(str(exc))
            return

        self.recovery_key_var.set("")
        self.new_master_password_var.set("")
        self.status_var.set("Master password reset successfully.")
        play_unlock()
        self._open_unlocked_vault()

    def _open_unlocked_vault(self) -> None:
        """Open the vault on this Mac. Unlock 2FA is phone approval, not a vault TOTP."""
        self.store.data.totp_secret = ""
        self._align_sync_email_from_prefs()
        self._last_sync_summary = ""
        self._show_main_screen()

    def _share_with_web(self) -> None:
        """Keep the unlocked vault inside this process. The browser must unlock itself."""
        return

    def _nav_item(
        self,
        parent: ctk.CTkFrame,
        label: str,
        command,
        *,
        active: bool = False,
    ) -> ctk.CTkButton:
        return ctk.CTkButton(
            parent,
            text=label,
            command=command,
            anchor="w",
            height=44,
            corner_radius=CORNER_CONTROL,
            fg_color=ACCENT if active else "transparent",
            font=body_font(14, weight="bold" if active else "normal"),
            hover_color=ACCENT_DIM,
            text_color=TEXT,
        )

    def _build_home_sidebar(self, *, active: str = "passwords") -> None:
        nav = ctk.CTkFrame(self._page, fg_color=PANEL, corner_radius=0, width=NAV_WIDTH)
        nav.grid(row=0, column=0, rowspan=2, sticky="nsew")
        nav.grid_propagate(False)
        inner = ctk.CTkFrame(nav, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=12, pady=16)
        brand = ctk.CTkFrame(inner, fg_color="transparent")
        brand.pack(fill="x", pady=(0, 20))
        ctk.CTkLabel(
            brand,
            image=self._brand_mark("nav-brand", (36, 36)),
            text="",
        ).pack(side="left", padx=(0, 10))
        ctk.CTkLabel(
            brand,
            text="Havelock Vault",
            font=display_font(18),
            text_color=TEXT,
        ).pack(side="left")
        self._nav_item(
            inner,
            "Passwords",
            self._show_main_screen,
            active=active == "passwords",
        ).pack(fill="x", pady=3)
        self._nav_item(
            inner,
            "Family and team",
            self._show_shares,
            active=active == "shares",
        ).pack(fill="x", pady=3)
        self._nav_item(
            inner,
            "My devices",
            self._show_devices,
            active=active == "devices",
        ).pack(fill="x", pady=3)
        self._nav_item(
            inner, "Help", self._show_about, active=active == "help"
        ).pack(fill="x", pady=3)
        footer = ctk.CTkFrame(inner, fg_color="transparent")
        footer.pack(side="bottom", fill="x")
        self._btn(footer, "Sync", self._sync_shared_vault, width=180, height=32).pack(
            fill="x", pady=(0, 8)
        )
        self._sync_footer_label = ctk.CTkLabel(
            footer,
            text=self._sync_footer_text(),
            font=label_font(13),
            text_color=NAV_MUTED,
            wraplength=NAV_WIDTH - 28,
            justify="left",
        )
        self._sync_footer_label.pack(anchor="w")

    def _resolve_sync_email(self) -> str:
        from server_setup import load_sync_email

        return (
            self.store.data.billing_email.strip().lower()
            or self._trust_email()
            or load_sync_email()
        )

    def _align_sync_email_from_prefs(self) -> None:
        from server_setup import load_sync_email

        preferred = load_sync_email()
        if not preferred:
            return
        current = self.store.data.billing_email.strip().lower()
        if current == preferred:
            return
        self.store.data.billing_email = preferred
        self._remember_trust_email(preferred)
        try:
            self.store.save()
        except VaultStoreError as exc:
            self.status_var.set(str(exc))

    def _refresh_sync_footer(self) -> None:
        label = self._sync_footer_label
        if label is None or not label.winfo_exists():
            return
        label.configure(text=self._sync_footer_text())

    def _sync_footer_text(self) -> str:
        email = self._resolve_sync_email()
        if not email:
            return "Pair a phone to back up"
        base = "Backed up and up to date"
        if self._last_sync_summary:
            return f"{base}\n{self._last_sync_summary}"
        return base

    def _modern_nav_host(self, active: str) -> ctk.CTkScrollableFrame:
        """Sidebar plus a scrollable main column for non-vault screens."""
        self._clear_root()
        self._set_chrome_lock_enabled(True)
        self._page.grid_columnconfigure(0, weight=0, minsize=NAV_WIDTH)
        self._page.grid_columnconfigure(1, weight=1)
        self._page.grid_rowconfigure(0, weight=1)
        self._build_home_sidebar(active=active)
        host = ctk.CTkScrollableFrame(self._page, fg_color=BG, corner_radius=0)
        host.grid(row=0, column=1, sticky="nsew")
        host.grid_columnconfigure(0, weight=1)
        return host

    def _modern_section_header(self, parent: ctk.CTkFrame, title: str, subtitle: str) -> None:
        ctk.CTkLabel(
            parent,
            text=title,
            font=ctk.CTkFont(size=26, weight="bold"),
            text_color=TEXT,
        ).pack(anchor="w", pady=(0, 4))
        ctk.CTkLabel(
            parent,
            text=subtitle,
            text_color=MUTED,
            wraplength=720,
            justify="left",
        ).pack(anchor="w", pady=(0, 12))

    def _open_more_menu(self) -> None:
        menu = tk.Menu(
            self,
            tearoff=0,
            bg=PANEL,
            fg=TEXT,
            activebackground=ACCENT_DIM,
            activeforeground=TEXT,
            borderwidth=0,
        )
        for label, command in (
            ("New login", self._open_signup_popup),
            ("Share selected", self._share_selected),
            ("Passkey", self._create_passkey),
            ("Export", self._export_vault),
            ("Import", self._import_vault),
            ("Restore backup", self._restore_vault_export),
            ("Recovery", self._show_recovery_screen),
            ("Pricing", self._show_upgrade_popup),
        ):
            menu.add_command(label=label, command=command)
        try:
            widget = self._more_menu_btn
            menu.tk_popup(
                widget.winfo_rootx(),
                widget.winfo_rooty() + widget.winfo_height(),
            )
        finally:
            menu.grab_release()

    def _show_main_screen(self) -> None:
        play_open()
        self._share_with_web()
        self._set_chrome_lock_enabled(True)
        if not self._auto_sync:
            self._auto_sync = True
            self.after(400, self._sync_after_change)
        self._clear_root()

        self.bind("<Command-f>", self._focus_search)
        self.bind("<Command-n>", self._shortcut_new)
        self.bind("<Command-l>", self._shortcut_lock)
        self.bind("<Command-s>", self._shortcut_save)

        if self._use_lock_shell:
            self._page.grid_columnconfigure(0, weight=1)
            self._page.grid_columnconfigure(1, weight=1)
            self._page.grid_rowconfigure(1, weight=1)
            header = ctk.CTkFrame(self._page, fg_color="transparent")
            header.grid(row=0, column=0, columnspan=2, sticky="ew", padx=12, pady=(8, 4))
            title = ctk.CTkLabel(
                header,
                text="HAVELOCK VAULT",
                font=ctk.CTkFont(size=16, weight="bold"),
                text_color=ACCENT,
            )
            title.pack(anchor="w", padx=4, pady=(0, 6))
            self._bind_drag(title)
            actions = ctk.CTkFrame(header, fg_color="transparent")
            actions.pack(fill="x")
            for label, command, width in (
                ("Sync", self._sync_shared_vault, 72),
                ("Pair phone", self._start_phone_pair, 96),
                ("Devices", self._show_devices, 82),
                ("Shares", self._show_shares, 76),
                ("About", self._show_about, 72),
            ):
                self._btn(actions, label, command, width=width, height=30).pack(
                    side="left", padx=3
                )
            self._more_menu_btn = self._btn(
                actions, "More", self._open_more_menu, width=72, height=30
            )
            self._more_menu_btn.pack(side="left", padx=3)
            self._btn(actions, "Lock", self._lock_vault, width=72, height=30).pack(
                side="right", padx=3
            )
            summary = ctk.CTkLabel(
                header,
                text=self._security_summary(),
                text_color=MUTED,
                wraplength=860,
                justify="left",
            )
            summary.pack(anchor="w", padx=4, pady=(6, 0))
            self._bind_drag(summary)
            list_parent = self._page
            list_row, list_col = 1, 0
            list_padx = (8, 4)
            detail_col = 1
        else:
            self._page.grid_columnconfigure(0, weight=0, minsize=NAV_WIDTH)
            self._page.grid_columnconfigure(1, weight=3)
            self._page.grid_columnconfigure(2, weight=2, minsize=DETAIL_MIN_WIDTH)
            self._page.grid_rowconfigure(0, weight=1)
            self._build_home_sidebar()
            main = ctk.CTkFrame(self._page, fg_color=BG, corner_radius=0)
            main.grid(row=0, column=1, rowspan=2, sticky="nsew", padx=0, pady=0)
            main.grid_columnconfigure(0, weight=1)
            main.grid_rowconfigure(2, weight=1)
            ctk.CTkLabel(
                main,
                text="Passwords",
                font=display_font(26),
                text_color=TEXT,
            ).grid(row=0, column=0, sticky="w", padx=20, pady=(16, 8))
            self.search_entry = self._field(
                main,
                textvariable=self.search_var,
                height=44,
                placeholder_text="Search passwords  ·  ⌘F",
                fg_color=INPUT_BG,
            )
            self.search_entry.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 8))
            list_parent = main
            list_row, list_col = 2, 0
            list_padx = (16, 16)
            add_row = ctk.CTkFrame(main, fg_color="transparent")
            add_row.grid(row=3, column=0, sticky="ew", padx=20, pady=(6, 16))
            self._btn(
                add_row,
                "Add a password",
                self._shortcut_new,
                role="primary",
                height=44,
            ).pack(fill="x")
            aside = ctk.CTkFrame(self._page, fg_color=DETAIL_PANEL, corner_radius=0)
            aside.grid(row=0, column=2, rowspan=2, sticky="nsew")
            aside.grid_columnconfigure(0, weight=1)
            aside.grid_rowconfigure(0, weight=1)
            self.form_frame = ctk.CTkScrollableFrame(
                aside, fg_color=DETAIL_PANEL, corner_radius=0
            )
            self.form_frame.grid(row=0, column=0, sticky="nsew", padx=16, pady=16)
            self.form_frame.grid_columnconfigure(1, weight=1)
            detail_col = None

        self.account_list = ctk.CTkScrollableFrame(
            list_parent,
            fg_color=BG if not self._use_lock_shell else PANEL,
            label_text="" if not self._use_lock_shell else "Saved logins",
            label_fg_color=BG,
            label_text_color=MUTED,
        )
        if self._use_lock_shell:
            self.account_list.grid(
                row=list_row, column=list_col, sticky="nsew", padx=list_padx, pady=(0, 8)
            )
        else:
            self.account_list.grid(
                row=list_row, column=list_col, sticky="nsew", padx=list_padx, pady=(0, 8)
            )

        if self._use_lock_shell:
            right = ctk.CTkFrame(self._page, fg_color="transparent")
            right.grid(row=1, column=detail_col, sticky="nsew", padx=(4, 8), pady=(0, 8))
            right.grid_columnconfigure(0, weight=1)
            right.grid_rowconfigure(1, weight=1)
            self.search_entry = self._field(
                right,
                textvariable=self.search_var,
                height=32,
                placeholder_text="Search  ·  ⌘F",
            )
            self.search_entry.grid(row=0, column=0, sticky="ew", pady=(0, 6))
            self.form_frame = ctk.CTkFrame(right, fg_color="transparent")
            self.form_frame.grid(row=1, column=0, sticky="nsew")
            self.form_frame.grid_columnconfigure(1, weight=1)

        self._build_account_form()
        self._refresh_account_list()
        self._capture_ready = True
        if not self._idle_bindings:
            for sequence in ("<Key>", "<Button-1>", "<Motion>"):
                self.bind_all(sequence, self._touch_activity)
            self._idle_bindings = True
        self._reset_idle_lock()
        self._schedule_totp_tick()
        self._refresh_sync_footer()
        if self._resolve_sync_email():
            self.after(900, self._sync_shared_vault)

    def _build_account_form(self) -> None:
        if self.form_frame is None:
            return

        compact = not self._use_lock_shell
        label_pad = (12, 4) if compact else (20, 8)
        field_pad = (8, 4) if compact else (8, 8)
        side_pad = (12, 4) if compact else (8, 20)

        ctk.CTkLabel(
            self.form_frame,
            textvariable=self.form_title_var,
            font=ctk.CTkFont(size=20 if compact else 22, weight="bold"),
            text_color=TEXT,
        ).grid(row=0, column=0, columnspan=3, sticky="w", padx=8, pady=(0, 4))

        self._add_labeled_entry("Application", self.service_var, row=1)
        self._add_labeled_entry("Username", self.username_var, row=2)
        self._add_labeled_entry("URL", self.url_var, row=3)
        self._add_labeled_entry("More URIs", self.uris_var, row=5)
        ctk.CTkLabel(self.form_frame, text="My account", text_color=MUTED).grid(
            row=6,
            column=0,
            sticky="w",
            padx=label_pad[0],
            pady=label_pad[1],
        )
        open_row = ctk.CTkFrame(self.form_frame, fg_color="transparent")
        open_row.grid(
            row=6, column=1, columnspan=2, sticky="ew", padx=side_pad, pady=field_pad[1]
        )
        open_row.grid_columnconfigure(0, weight=1)
        self.open_menu = ctk.CTkOptionMenu(
            open_row,
            variable=self.open_choice,
            values=["Add a URL first"],
            fg_color=FIELD,
            button_color=ACCENT_DIM,
            button_hover_color=ACCENT,
            dropdown_fg_color=PANEL,
            dropdown_hover_color=ACCENT_DIM,
            text_color=TEXT,
            dropdown_text_color=TEXT,
        )
        self.open_menu.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self._btn(open_row, "Open", self._open_chosen, role="primary", width=72).grid(
            row=0, column=1
        )

        ctk.CTkLabel(self.form_frame, text="Password", text_color=MUTED).grid(
            row=4,
            column=0,
            sticky="w",
            padx=label_pad[0],
            pady=label_pad[1],
        )
        self.password_entry = self._field(
            self.form_frame,
            textvariable=self.password_var,
            show="*",
            height=36 if compact else 28,
        )
        self.password_entry.grid(row=4, column=1, sticky="ew", padx=field_pad[0], pady=field_pad[1])
        self._show_button = self._btn(
            self.form_frame,
            "Show",
            self._toggle_password_visibility,
            width=72,
        )
        self._show_button.grid(row=4, column=2, padx=(0, side_pad[1]), pady=field_pad[1])

        meter = ctk.CTkFrame(self.form_frame, fg_color="transparent")
        meter.grid(row=7, column=1, columnspan=2, sticky="ew", padx=8, pady=(0, 8))
        meter.grid_columnconfigure((0, 1, 2), weight=1)
        self._strength_bars = []
        for column in range(3):
            bar = ctk.CTkFrame(meter, height=4, fg_color=TRACK, corner_radius=99)
            bar.grid(row=0, column=column, sticky="ew", padx=2)
            self._strength_bars.append(bar)
        ctk.CTkLabel(
            meter,
            textvariable=self.strength_var,
            text_color=MUTED,
        ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(4, 0))

        factor_label = ctk.CTkFrame(self.form_frame, fg_color="transparent")
        factor_label.grid(row=8, column=0, sticky="w", padx=20, pady=8)
        self._totp_mark = ctk.CTkLabel(
            factor_label,
            text="",
            image=self._account_mark("", "HAVELOCK", 28),
        )
        self._totp_mark.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(
            factor_label, text="Item authenticator", text_color=MUTED
        ).pack(side="left")
        totp_row = ctk.CTkFrame(self.form_frame, fg_color="transparent")
        totp_row.grid(row=8, column=1, sticky="ew", padx=8, pady=8)
        totp_row.grid_columnconfigure(0, weight=1)
        self._item_totp_entry = self._field(
            totp_row,
            textvariable=self.item_totp_var,
            show="*",
            placeholder_text="Setup key or otpauth:// link",
        )
        self._item_totp_entry.grid(row=0, column=0, sticky="ew")
        self._item_totp_entry.bind("<FocusOut>", self._normalize_item_totp_secret)
        ctk.CTkLabel(
            totp_row,
            textvariable=self.item_totp_live_var,
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=ACCENT,
        ).grid(row=1, column=0, sticky="w", pady=(6, 0))
        totp_actions = ctk.CTkFrame(self.form_frame, fg_color="transparent")
        totp_actions.grid(row=8, column=2, padx=(0, 12), pady=8, sticky="n")
        self._btn(totp_actions, "Code", self._copy_item_code, width=72).pack(
            fill="x", pady=(0, 4)
        )
        self._btn(
            totp_actions, "New", self._generate_item_totp_secret, width=72
        ).pack(fill="x", pady=(0, 4))
        self._btn(totp_actions, "QR", self._show_item_totp_qr, width=72).pack(fill="x")

        ctk.CTkLabel(self.form_frame, text="Notes", text_color=MUTED).grid(
            row=9,
            column=0,
            sticky="nw",
            padx=20,
            pady=8,
        )
        self.notes_text = ctk.CTkTextbox(
            self.form_frame,
            height=40 if compact else 48,
            fg_color=FIELD,
            border_color=FIELD_BORDER,
            text_color=TEXT,
        )
        self.notes_text.grid(
            row=9,
            column=1,
            columnspan=2,
            sticky="nsew",
            padx=side_pad,
            pady=field_pad[1],
        )

        button_frame = ctk.CTkFrame(self.form_frame, fg_color="transparent")
        button_frame.grid(
            row=10, column=1, columnspan=2, sticky="ew", padx=(8, 12), pady=(4, 4)
        )
        button_frame.grid_columnconfigure((0, 1, 2), weight=1)

        ctk.CTkButton(
            button_frame,
            text="Generate",
            command=self._generate_password,
            fg_color=FIELD,
            hover_color=ACCENT_DIM,
            text_color=TEXT,
        ).grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ctk.CTkButton(
            button_frame,
            text="Copy",
            command=self._copy_password,
            fg_color=FIELD,
            hover_color=ACCENT_DIM,
            text_color=TEXT,
        ).grid(row=0, column=1, sticky="ew", padx=8)
        ctk.CTkButton(
            button_frame,
            text="Save",
            command=self._save_account,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color=INK,
        ).grid(row=0, column=2, sticky="ew", padx=(8, 0))

        secondary_frame = ctk.CTkFrame(self.form_frame, fg_color="transparent")
        secondary_frame.grid(
            row=11,
            column=1,
            columnspan=2,
            sticky="ew",
            padx=(8, 20),
            pady=(0, 8),
        )
        secondary_frame.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkButton(
            secondary_frame,
            text="New",
            command=self._clear_form,
            fg_color=FIELD,
            text_color=ACCENT,
        ).grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ctk.CTkButton(
            secondary_frame,
            text="Delete",
            command=self._delete_selected_account,
            fg_color="#3a1020",
            hover_color=DANGER,
            text_color=DANGER,
        ).grid(row=0, column=1, sticky="ew", padx=(8, 0))

        status_row = 12
        if compact:
            ctk.CTkButton(
                self.form_frame,
                text="Share this password",
                command=self._share_selected,
                height=44,
                fg_color=ACCENT_DIM,
                hover_color=ACCENT,
                text_color=INK,
                corner_radius=12,
            ).grid(
                row=12,
                column=0,
                columnspan=3,
                sticky="ew",
                padx=8,
                pady=(6, 4),
            )
            status_row = 13

        ctk.CTkLabel(
            self.form_frame,
            textvariable=self.status_var,
            wraplength=360,
            justify="left",
        ).grid(
            row=status_row,
            column=0,
            columnspan=3,
            sticky="w",
            padx=8,
            pady=(0, 8),
        )

    def _add_labeled_entry(self, label: str, variable: tk.StringVar, row: int) -> None:
        compact = not self._use_lock_shell
        label_pad = (12, 4) if compact else (20, 8)
        side_pad = (12, 4) if compact else (8, 20)
        field_pad = (8, 4) if compact else (8, 8)
        ctk.CTkLabel(self.form_frame, text=label, text_color=MUTED).grid(
            row=row,
            column=0,
            sticky="w",
            padx=label_pad[0],
            pady=label_pad[1],
        )
        self._field(
            self.form_frame,
            textvariable=variable,
            height=36 if compact else 28,
        ).grid(
            row=row,
            column=1,
            columnspan=2,
            sticky="ew",
            padx=side_pad,
            pady=field_pad[1],
        )

    def _focus_search(self, _event: object = None) -> str:
        entry = getattr(self, "search_entry", None)
        if entry is not None and entry.winfo_exists():
            entry.focus()
        return "break"

    def _shortcut_new(self, _event: object = None) -> str:
        if self.form_frame is not None and self.form_frame.winfo_exists():
            self._clear_form()
        return "break"

    def _shortcut_lock(self, _event: object = None) -> str:
        if self.store._master_password:
            self._lock_vault()
        return "break"

    def _shortcut_save(self, _event: object = None) -> str:
        if self.form_frame is not None and self.form_frame.winfo_exists():
            self._save_account()
        return "break"

    def _active_plan(self) -> str:
        return current_plan(self.store.data.billing_email)

    def _security_summary(self) -> str:
        count = len(self.store.data.accounts)
        plan = self._active_plan()
        limit = capacity_for(plan)
        if limit is None:
            room = "unlimited logins"
        else:
            room = f"{max(limit - count, 0)} of {limit} logins left"
        factor = "phone approval"
        due = len(self._due_accounts())
        interval = self.store.data.rotation_days
        reset = (
            "reset off"
            if interval <= 0
            else f"{due} due for reset · every {interval} days"
        )
        return f"Encrypted on this computer  ·  {factor}  ·  {room}  ·  {reset}"

    def _refresh_account_list(self) -> None:
        if self.account_list is None:
            return

        for child in self.account_list.winfo_children():
            child.destroy()

        query = self.search_var.get().strip().lower()
        accounts = [
            account
            for account in self.store.data.sorted_accounts()
            if not query
            or query in account.service.lower()
            or query in account.username.lower()
            or any(query in uri.lower() for uri in account.uris)
        ]
        if not accounts:
            empty = (
                "No matches. Try another service or username."
                if query
                else "Nothing saved yet. Add the first login on the right."
            )
            ctk.CTkLabel(
                self.account_list,
                text=empty,
                text_color=MUTED,
                wraplength=240,
                justify="left",
            ).pack(fill="x", padx=12, pady=12)
            return

        modern_list = not self._use_lock_shell
        for account in accounts:
            selected = account.id == self.selected_account_id
            row = ctk.CTkFrame(
                self.account_list,
                fg_color=FIELD,
                corner_radius=12,
                border_width=2 if selected else 0,
                border_color=ACCENT_HOVER if selected else FIELD,
            )
            row.pack(fill="x", padx=8, pady=6)
            marks = ctk.CTkFrame(row, fg_color="transparent")
            marks.pack(side="left", padx=(8, 4), pady=10)
            ctk.CTkLabel(
                marks,
                image=self._account_mark(account.url, account.service, 36),
                text="",
            ).pack(side="left")
            if not modern_list:
                seen_hosts = {host_for(account.url)}
                for uri in account.uris:
                    host = host_for(uri)
                    if not host or host in seen_hosts:
                        continue
                    seen_hosts.add(host)
                    if len(seen_hosts) > 4:
                        break
                    ctk.CTkLabel(
                        marks,
                        image=self._account_mark(uri, account.service, 18),
                        text="",
                    ).pack(side="left", padx=(3, 0))
            text_col = ctk.CTkFrame(row, fg_color="transparent")
            text_col.pack(side="left", fill="x", expand=True, padx=4, pady=10)
            subtitle = account.username or "No username"
            if self._account_due(account):
                subtitle = f"{subtitle}  ·  Reset due"
            ctk.CTkLabel(
                text_col,
                text=account.service or "Login",
                anchor="w",
                justify="left",
                font=ctk.CTkFont(size=17, weight="bold"),
                text_color=TEXT,
            ).pack(anchor="w")
            ctk.CTkLabel(
                text_col,
                text=subtitle,
                anchor="w",
                justify="left",
                font=ctk.CTkFont(size=14),
                text_color=MUTED,
                wraplength=280,
            ).pack(anchor="w", pady=(2, 0))

            def bind_select(widget: tk.Misc, account_id: str = account.id) -> None:
                widget.bind(
                    "<Button-1>",
                    lambda _event, aid=account_id: self._select_account(aid),
                )

            bind_select(row)
            bind_select(text_col)
            for child in text_col.winfo_children():
                bind_select(child)
            if modern_list:
                continue
            open_button = ctk.CTkButton(
                row,
                text="Open",
                width=56,
                fg_color=FIELD,
                text_color=ACCENT,
            )
            open_button.configure(
                command=lambda account_id=account.id, widget=open_button: (
                    self._open_from_list(account_id, widget)
                )
            )
            open_button.pack(side="right", padx=(0, 4), pady=8)
            ctk.CTkButton(
                row,
                text="Copy",
                width=64,
                fg_color=ACCENT_DIM,
                hover_color=ACCENT_HOVER,
                text_color=ACCENT,
                command=lambda account_id=account.id: self._copy_saved_password(
                    account_id
                ),
            ).pack(side="right", padx=8, pady=8)

    def _account_mark(self, url: str, service: str, size: int) -> ctk.CTkImage:
        host = host_for(url)
        image = account_logo(url, service, size)
        if host and host not in self._logo_fetches and not has_logo(host):
            self._logo_fetches.add(host)
            threading.Thread(
                target=self._load_logo,
                args=(url, host),
                daemon=True,
            ).start()
        key = f"logo-{host or service[:1].lower()}-{size}"
        self._icons.pop(key, None)
        return self._mark(key, image, (size, size))

    def _load_logo(self, url: str, host: str) -> None:
        fetched = fetch_favicon(url)
        if fetched is None:
            return
        self.after(0, self._refresh_account_list)

    def _show_policy(self, title: str, filename: str) -> None:
        root = self._app_root()
        path = next(
            (candidate for candidate in (root / "docs" / filename, root / filename) if candidate.exists()),
            root / "docs" / filename,
        )
        body = (
            path.read_text(encoding="utf-8")
            if path.exists()
            else "This document is missing."
        )
        if self._use_lock_shell:
            self._clear_root()
            parent = self._page
            frame = ctk.CTkFrame(parent, fg_color="transparent")
            frame.pack(expand=True, fill="both", padx=16, pady=8)
        else:
            parent = self._modern_nav_host("help")
            frame = ctk.CTkFrame(parent, fg_color="transparent")
            frame.pack(fill="both", expand=True, padx=20, pady=16)
        ctk.CTkLabel(
            frame,
            text=title,
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=ACCENT,
        ).pack(anchor="w", pady=(4, 8))
        text = ctk.CTkTextbox(frame, fg_color=FIELD, text_color=TEXT, wrap="word")
        text.pack(fill="both", expand=True, pady=8)
        text.insert("1.0", body)
        text.configure(state="disabled")
        if self._use_lock_shell:
            ctk.CTkButton(
                frame,
                text="Back to About",
                command=self._show_about,
                fg_color=ACCENT_DIM,
                text_color=ACCENT,
            ).pack(anchor="w", pady=8)

    def _select_account(self, account_id: str) -> None:
        account = self.store.get(account_id)
        if account is None:
            self.status_var.set("Selected account no longer exists.")
            self._refresh_account_list()
            return

        self.selected_account_id = account.id
        self.form_title_var.set(account.service or "Saved login")
        self.service_var.set(account.service)
        self.username_var.set(account.username)
        self.password_var.set(account.password)
        self.url_var.set(account.url)
        self.uris_var.set(", ".join(account.uris))
        self.item_totp_var.set(account.totp_secret)
        self._schedule_totp_tick()
        if getattr(self, "_totp_mark", None) is not None:
            self._totp_mark.configure(
                image=self._account_mark(account.url, account.service, 28)
            )
        self.notes_text.delete("1.0", "end")
        self.notes_text.insert("1.0", account.notes)
        self.status_var.set(f"Editing {account.service}.")

    def _save_account(self) -> None:
        if self.notes_text is None:
            return

        notes = self.notes_text.get("1.0", "end").strip()
        alias = ""
        if self.store.data.billing_email:
            try:
                alias = plus_alias(
                    self.store.data.billing_email, self.service_var.get()
                )
            except ValueError:
                alias = ""
        try:
            if self.selected_account_id:
                existing = self.store.get(self.selected_account_id)
                if existing is None:
                    raise ValueError("Selected account no longer exists.")
                account = self._with_password_stamp(
                    existing,
                    service=self.service_var.get(),
                    username=self.username_var.get(),
                    password=self.password_var.get(),
                    url=self._normalize_url(self.url_var.get()),
                    uris=self._parse_uris(self.uris_var.get()),
                    totp_secret=secret_from_input(self.item_totp_var.get()),
                    email_alias=alias,
                    notes=notes,
                )
            else:
                if not self._can_add_application():
                    return
                account = AccountEntry(
                    service=self.service_var.get(),
                    username=self.username_var.get(),
                    password=self.password_var.get(),
                    url=self._normalize_url(self.url_var.get()),
                    uris=self._parse_uris(self.uris_var.get()),
                    totp_secret=secret_from_input(self.item_totp_var.get()),
                    email_alias=alias,
                    notes=notes,
                    password_set_at=utc_now(),
                )
            self.store.add_or_update(account)
        except (ValidationError, ValueError, VaultStoreError) as exc:
            self.status_var.set(f"Could not save account: {exc}")
            return

        self.selected_account_id = account.id
        self.form_title_var.set(account.service or "Saved login")
        self.status_var.set("Saved and encrypted on this computer.")
        self._refresh_account_list()
        self._sync_after_change()

    def _delete_selected_account(self) -> None:
        if not self.selected_account_id:
            self.status_var.set("Select an account before deleting.")
            return

        should_delete = messagebox.askyesno(
            "Delete Account",
            "Delete this saved account?",
        )
        if not should_delete:
            return

        try:
            self.store.delete(self.selected_account_id)
        except VaultStoreError as exc:
            self.status_var.set(f"Could not delete account: {exc}")
            return

        self._clear_form()
        self._refresh_account_list()
        self.status_var.set("Account deleted.")
        self._sync_after_change()

    def _clear_form(self) -> None:
        if self.notes_text is None:
            return

        self.selected_account_id = None
        self.form_title_var.set("Add an account")
        self.service_var.set("")
        self.username_var.set("")
        self.password_var.set("")
        self.url_var.set("")
        self.uris_var.set("")
        self.item_totp_var.set("")
        self._cancel_totp_tick()
        if getattr(self, "_totp_mark", None) is not None:
            self._totp_mark.configure(image=self._account_mark("", "HAVELOCK", 28))
        self.notes_text.delete("1.0", "end")
        self.status_var.set("Ready for a new account.")

    def _generate_password(self) -> None:
        self.password_var.set(generate_password())
        self.status_var.set("Generated a level 2 password.")

    def _copy_password(self) -> None:
        password = self.password_var.get()
        if not password:
            self.status_var.set("No password to copy.")
            return

        self._clipboard_sensitive(
            password,
            "Password copied. Clipboard clears in 30 seconds.",
        )

    def _copy_saved_password(self, account_id: str) -> None:
        account = self.store.get(account_id)
        if account is None:
            self.status_var.set("That login is no longer in the vault.")
            return
        self._clipboard_sensitive(
            account.password,
            f"Copied the password for {account.service}. Clipboard clears in 30 seconds.",
        )

    def _toggle_password_visibility(self) -> None:
        if self.password_entry is None:
            return

        self.password_visible = not self.password_visible
        self.password_entry.configure(show="" if self.password_visible else "*")
        if getattr(self, "_show_button", None) is not None:
            self._show_button.configure(
                text="Hide" if self.password_visible else "Show"
            )

    def _update_strength_label(self, *_args: object) -> None:
        level = self.policy.get_level(self.password_var.get())
        descriptions = {0: "Weak", 1: "Good", 2: "Strong"}
        self.strength_var.set(descriptions[level])
        colors = {0: DANGER, 1: "#e6b325", 2: ACCENT}
        for index, bar in enumerate(getattr(self, "_strength_bars", [])):
            bar.configure(
                fg_color=colors[level]
                if index <= level and self.password_var.get()
                else TRACK
            )

    def _parse_uris(self, value: str) -> list[str]:
        """Split extra match URIs. The primary URL stays in its own field."""
        parts = value.replace("\n", ",").split(",")
        return [self._normalize_url(part) for part in parts if part.strip()]

    def _normalize_item_totp_secret(self, _event: tk.Event | None = None) -> None:
        parsed = secret_from_input(self.item_totp_var.get())
        if parsed != self.item_totp_var.get().strip():
            self.item_totp_var.set(parsed)
        self._schedule_totp_tick()

    def _generate_item_totp_secret(self) -> None:
        self.item_totp_var.set(new_totp_secret())
        self._schedule_totp_tick()
        self.status_var.set("New item authenticator secret created. Save the login.")

    def _show_item_totp_qr(self) -> None:
        secret = secret_from_input(self.item_totp_var.get())
        if not secret:
            self.status_var.set("Add an item authenticator secret first.")
            return
        label = self.service_var.get().strip() or "Login"
        uri = provisioning_uri(secret, label)
        popup = ctk.CTkToplevel(self)
        popup.title("Item authenticator QR")
        popup.geometry("360x420")
        self._style_popup(popup, "Authenticator")
        ctk.CTkLabel(
            popup,
            text="Scan with your authenticator app.",
            text_color=MUTED,
        ).pack(padx=16, pady=(16, 8))
        image = ctk.CTkImage(
            light_image=Image.open(io.BytesIO(qr_png(uri))),
            size=(240, 240),
        )
        popup._totp_qr = image
        ctk.CTkLabel(popup, image=image, text="").pack(pady=8)

    def _copy_item_code(self) -> None:
        """Copy the current TOTP code for this item. The secret stays in the vault."""
        code = current_code(secret_from_input(self.item_totp_var.get()))
        if not code:
            self.status_var.set("Add an item authenticator secret first.")
            return
        self._clipboard_sensitive(code, "Authenticator code copied. Clipboard clears in 30 seconds.")

    def _normalize_url(self, value: str) -> str:
        text = value.strip()
        if not text:
            return ""
        if text.startswith(("http://", "https://")):
            return text
        return f"https://{text}"

    def _current_targets(self):
        return open_targets(
            self.url_var.get(),
            self._parse_uris(self.uris_var.get()),
            self.service_var.get() or "This account",
        )

    def _sync_open_menu(self) -> None:
        menu = self.open_menu
        if menu is None or not menu.winfo_exists():
            return
        targets = self._current_targets()
        self._open_targets = {
            f"{target.label} · {target.host}": target.url for target in targets
        }
        labels = list(self._open_targets) or ["Add a URL first"]
        menu.configure(values=labels)
        chosen = preferred_target(targets)
        self.open_choice.set(
            f"{chosen.label} · {chosen.host}" if chosen is not None else labels[0]
        )

    def _open_chosen(self) -> None:
        url = self._open_targets.get(self.open_choice.get(), "")
        if self.selected_account_id:
            self._open_login(self.selected_account_id, url)
            return
        if not url:
            self.status_var.set("Add a URL, then open it from My account.")
            return
        password = self.password_var.get()
        if password:
            self._clipboard_sensitive(
                password,
                "Opening that page. Clipboard clears in 30 seconds.",
            )
        webbrowser.open(url)
        if not password:
            self.status_var.set(
                "Opening that page. Save the login so HAVELOCK Vault can fill it next time."
            )

    def _open_from_list(self, account_id: str, widget) -> None:
        account = self.store.get(account_id)
        if account is None:
            self.status_var.set("That login is no longer in the vault.")
            return
        targets = open_targets(account.url, account.uris, account.service)
        if len(targets) <= 1:
            self._open_login(account_id, targets[0].url if targets else "")
            return
        menu = tk.Menu(
            self,
            tearoff=0,
            bg=PANEL,
            fg=TEXT,
            activebackground=ACCENT_DIM,
            activeforeground=TEXT,
            borderwidth=0,
        )
        for target in targets:
            menu.add_command(
                label=f"{target.label}   {target.host}",
                command=lambda account_id=account_id, url=target.url: self._open_login(
                    account_id, url
                ),
            )
        try:
            menu.tk_popup(
                widget.winfo_rootx(), widget.winfo_rooty() + widget.winfo_height()
            )
        finally:
            menu.grab_release()

    def _open_login(self, account_id: str, url: str = "") -> None:
        account = self.store.get(account_id)
        if account is None:
            self.status_var.set("That login is no longer in the vault.")
            return
        targets = open_targets(account.url, account.uris, account.service)
        page = http_url(url)
        chosen = next((target for target in targets if target.url == page), None)
        if page and chosen is None:
            typed = next(
                (target for target in self._current_targets() if target.url == page),
                None,
            )
            label = typed.label if typed is not None else "this page"
            opened = account.with_updates(last_opened=utc_now())
            self.store.add_or_update(opened)
            webbrowser.open(page)
            self._clipboard_sensitive(
                opened.password,
                f"Opening {opened.service} · {label}. Clipboard clears in 30 seconds. Use the browser extension to fill it.",
            )
            self._refresh_account_list()
            return
        if chosen is None:
            chosen = preferred_target(targets)
        if chosen is None:
            self.status_var.set(f"Add a URL for {account.service} before opening it.")
            self._select_account(account_id)
            return
        opened = account.with_updates(last_opened=utc_now())
        self.store.add_or_update(opened)
        webbrowser.open(chosen.url)
        self._clipboard_sensitive(
            opened.password,
            f"Opening {opened.service} · {chosen.label}. Clipboard clears in 30 seconds. Use the browser extension to fill it.",
        )
        self._refresh_account_list()

    def _can_add_application(self) -> bool:
        count = len(self.store.data.accounts)
        plan = self._active_plan()
        limit = capacity_for(plan)
        if limit is None or count < limit:
            return True
        self._show_upgrade_popup(next_plan(plan))
        return False

    def _with_password_stamp(
        self, existing: AccountEntry, **changes: object
    ) -> AccountEntry:
        if changes.get("password") != existing.password:
            changes["password_set_at"] = utc_now()
        return existing.with_updates(**changes)

    def _account_due(self, account: AccountEntry) -> bool:
        started = account.password_set_at or account.updated_at
        return password_is_due(started, self.store.data.rotation_days, utc_now())

    def _due_accounts(self) -> list[AccountEntry]:
        return [
            account
            for account in self.store.data.accounts
            if self._account_due(account)
        ]

    def _set_rotation_days(self, days: int) -> None:
        self.store.data.rotation_days = days
        try:
            self.store.save()
        except VaultStoreError as exc:
            self.status_var.set(str(exc))
            return
        self.status_var.set(
            "Password reset is off."
            if days <= 0
            else f"Passwords reset every {days} days."
        )
        self._show_about()

    def _sync_after_change(self) -> None:
        """Push the encrypted vault when this Mac already shares it with other devices."""
        email = self.store.data.billing_email.strip().lower()
        master = self.store._master_password or ""
        if not email or not master:
            if self._auto_sync and master:
                self.after(12000, self._sync_after_change)
            return

        def work() -> None:
            if not self._sync_lock.acquire(blocking=False):
                if self._auto_sync:
                    self.after(12000, self._sync_after_change)
                return
            try:
                message = sync_desktop_vault(self.store, email, master)
            except (VaultSyncError, VaultStoreError, OSError):
                message = ""
            finally:
                self._sync_lock.release()

            def done(status: str = message) -> None:
                if status and "already matches" not in status:
                    self.status_var.set(status)
                    if (
                        self.account_list is not None
                        and self.account_list.winfo_exists()
                    ):
                        self._refresh_account_list()
                if self._auto_sync and self.store._master_password:
                    self.after(12000, self._sync_after_change)

            self.after(0, done)

        threading.Thread(target=work, daemon=True).start()

    def _sync_shared_vault(self) -> None:
        """Merge this Mac vault with the envelope the browser uses."""
        if not self.store._master_password:
            self.status_var.set("Unlock the vault before syncing.")
            return
        email = self._resolve_sync_email()
        if not email:
            self._ask_sync_email()
            return
        self._run_shared_sync(email)

    def _ask_sync_email(self) -> None:
        popup = ctk.CTkToplevel(self)
        popup.title("Sync HAVELOCK")
        popup.geometry("420x220")
        popup.configure(fg_color=PANEL)
        ctk.CTkLabel(
            popup,
            text="Use the same email on this computer and in the browser.",
            wraplength=360,
            text_color=TEXT,
        ).pack(padx=20, pady=(20, 8))
        email_var = tk.StringVar(value=self._resolve_sync_email())
        entry = ctk.CTkEntry(popup, textvariable=email_var, width=320, fg_color=FIELD)
        entry.pack(pady=8)
        entry.focus()

        def start() -> None:
            email = email_var.get().strip().lower()
            popup.destroy()
            if not email:
                self.status_var.set("Enter the email this vault uses in the browser.")
                return
            self._run_shared_sync(email)

        self._btn(popup, "Sync", start, role="primary", width=120).pack(pady=12)

    def _run_shared_sync(self, email: str) -> None:
        email = email.strip().lower()
        self.store.data.billing_email = email
        self._remember_trust_email(email)
        try:
            self.store.save()
        except VaultStoreError as exc:
            self.status_var.set(str(exc))
            return
        master = self.store._master_password or ""
        self.status_var.set("Syncing the encrypted vault…")
        self._last_sync_summary = "Syncing…"
        self._refresh_sync_footer()

        def work() -> None:
            try:
                message = sync_desktop_vault(self.store, email, master)
            except (VaultSyncError, VaultStoreError, OSError) as exc:
                self.after(0, lambda exc=exc: self.status_var.set(str(exc)))
                return
            self.after(0, lambda message=message: self._finish_shared_sync(message))

        threading.Thread(target=work, daemon=True).start()

    def _finish_shared_sync(self, message: str) -> None:
        self.status_var.set(message)
        short = message.split(".")[0].strip()
        self._last_sync_summary = short[:80] if short else ""
        self._refresh_sync_footer()
        if self.account_list is not None and self.account_list.winfo_exists():
            self._refresh_account_list()

    def _install_mac_about(self) -> None:
        """Point the macOS application menu About item at HAVELOCK's version panel."""
        if sys.platform != "darwin":
            return
        for command in ("tkAboutDialog", "::tk::mac::ShowAbout"):
            try:
                self.createcommand(command, self._macos_about)
            except tk.TclError:
                continue

    def _macos_about(self) -> None:
        """Show version and product information from the Mac menu bar."""
        popup = ctk.CTkToplevel(self)
        popup.title("About HAVELOCK Vault")
        popup.geometry("440x420")
        popup.resizable(False, False)
        popup.configure(fg_color="#09090b")
        popup.attributes("-topmost", True)
        ctk.CTkLabel(
            popup, image=self._mark("about-menu", app_icon(128), (72, 72)), text=""
        ).pack(pady=(28, 8))
        ctk.CTkLabel(
            popup,
            text="HAVELOCK Vault",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color="#fafafa",
        ).pack()
        ctk.CTkLabel(
            popup,
            text=f"Version {APP_VERSION}",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#7c6cf5",
        ).pack(pady=(4, 12))
        ctk.CTkLabel(
            popup,
            text=(
                f"{PRODUCT_SITE_NOTE}\n\n"
                "Mac, Linux, and Windows. Download only from https://gethavelock.com.\n"
                "Zero-knowledge, self-hosted."
            ),
            wraplength=380,
            justify="left",
            text_color="#a1a1aa",
        ).pack(padx=28)
        ctk.CTkButton(
            popup,
            text="Close",
            width=120,
            fg_color=ACCENT_DIM,
            hover_color=ACCENT_HOVER,
            text_color="#7c6cf5",
            command=popup.destroy,
        ).pack(pady=18)

    def _show_about(self) -> None:
        if self._use_lock_shell:
            self._clear_root()
            parent = self._page
            frame = ctk.CTkFrame(parent, fg_color="transparent")
            frame.pack(expand=True, fill="both", padx=16, pady=8)
        else:
            parent = self._modern_nav_host("help")
            frame = ctk.CTkFrame(parent, fg_color="transparent")
            frame.pack(fill="both", expand=True, padx=20, pady=16)
        ctk.CTkLabel(
            frame,
            text=f"About HAVELOCK Vault  ·  Version {APP_VERSION}",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=ACCENT,
        ).pack(anchor="w", pady=(4, 8))
        ctk.CTkLabel(
            frame,
            text=(
                "HAVELOCK Vault remembers logins so you do not have to. "
                "Open a saved site, then fill the login with the browser extension or paste the copied password.\n\n"
                "HAVELOCK Vault runs on Mac, Linux, and Windows. "
                "The master password, recovery key, and saved logins stay encrypted on this computer. "
                "A self-hosted server stores only that encrypted vault.\n\n"
                f"{PRODUCT_SITE_NOTE}\n"
                "Community: unlimited logins on this device. "
                "Personal: $2/month billed annually. "
                "Families: $4.50/month billed annually, up to 6 people. "
                "Teams: $4.50 per user each month. "
                "Enterprise: $8 per user each month.\n\n"
                "Download the desktop app for Mac, Linux, or Windows only from https://gethavelock.com. "
                "Use Lock vault in the header when you step away.\n\n"
                "Data on this computer: application name, username, password, URL, related pages, notes, and site logos. "
                "Each logo is that site's own icon. Passwords stay encrypted. "
                "Cloud sync, if you subscribe, uploads only the encrypted vault plus the billing email."
            ),
            wraplength=820,
            justify="left",
            text_color=TEXT,
        ).pack(anchor="w", pady=(0, 12))
        ctk.CTkLabel(
            frame,
            text="Recurring password reset",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=ACCENT,
        ).pack(anchor="w", pady=(4, 4))
        due = self._due_accounts()
        due_text = (
            "No passwords are due."
            if not due
            else "Due now: " + ", ".join(account.service for account in due)
        )
        ctk.CTkLabel(
            frame, text=due_text, text_color=MUTED, wraplength=820, justify="left"
        ).pack(anchor="w")
        ctk.CTkLabel(
            frame,
            text="HAVELOCK Vault prepares a new password on this schedule. You confirm it on the site, so a reset never locks you out.",
            text_color=MUTED,
            wraplength=820,
            justify="left",
        ).pack(anchor="w", pady=(4, 8))
        choices = ctk.CTkFrame(frame, fg_color="transparent")
        choices.pack(anchor="w", pady=4)
        for label, days in (
            ("30 days", 30),
            ("60 days", 60),
            ("90 days", 90),
            ("180 days", 180),
            ("Off", 0),
        ):
            selected = self.store.data.rotation_days == days
            ctk.CTkButton(
                choices,
                text=label,
                width=90,
                fg_color=ACCENT_DIM if selected else FIELD,
                text_color=ACCENT,
                command=lambda days=days: self._set_rotation_days(days),
            ).pack(side="left", padx=4)
        docs = ctk.CTkFrame(frame, fg_color="transparent")
        docs.pack(anchor="w", pady=(8, 0))
        ctk.CTkButton(
            docs,
            text="Privacy policy",
            command=lambda: self._show_policy("Privacy policy", "privacy-policy.md"),
            fg_color=FIELD,
            text_color=ACCENT,
        ).pack(side="left", padx=(0, 8))
        ctk.CTkButton(
            docs,
            text="Terms and conditions",
            command=lambda: self._show_policy("Terms and conditions", "terms.md"),
            fg_color=FIELD,
            text_color=ACCENT,
        ).pack(side="left", padx=(0, 8))
        ctk.CTkButton(
            docs,
            text="EULA",
            command=lambda: self._show_policy("End user license", "EULA.md"),
            fg_color=FIELD,
            text_color=ACCENT,
        ).pack(side="left", padx=(0, 8))
        ctk.CTkButton(
            docs,
            text="Software license",
            command=lambda: self._show_policy("HAVELOCK Vault license", "LICENSE"),
            fg_color=FIELD,
            text_color=ACCENT,
        ).pack(side="left")
        if self._use_lock_shell:
            ctk.CTkButton(
                frame,
                text="Back to vault",
                command=self._show_main_screen,
                fg_color=ACCENT_DIM,
                text_color=ACCENT,
            ).pack(anchor="w", pady=16)

    def _show_upgrade_popup(self, focus: str | None = None) -> None:
        popup = ctk.CTkToplevel(self)
        popup.title("HAVELOCK Vault pricing")
        popup.geometry("640x720")
        self._style_popup(popup, "Pricing")
        popup.grab_set()
        offer = next(
            (plan for plan in PLAN_CATALOG if plan["code"] == focus),
            None,
        )
        headline = (
            f"Move to {offer['name']} · {offer['label']}"
            if offer
            else "Subscription pricing"
        )
        ctk.CTkLabel(
            popup,
            text=headline,
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=TEXT,
        ).pack(padx=24, pady=(24, 4))
        ctk.CTkLabel(
            popup,
            text="HAVELOCK Vault is zero-knowledge and self-hosted. Stripe bills the paid plans.",
            wraplength=500,
            text_color=MUTED,
        ).pack(padx=24, pady=(0, 12))

        email_var = tk.StringVar(value=self.store.data.billing_email)
        ctk.CTkEntry(
            popup,
            textvariable=email_var,
            width=360,
            fg_color=FIELD,
            placeholder_text="Billing email",
        ).pack(pady=(0, 12))

        def remember_email() -> str:
            email = email_var.get().strip().lower()
            self.store.data.billing_email = email
            try:
                self.store.save()
            except VaultStoreError as exc:
                self.status_var.set(str(exc))
                return ""
            return email

        seat_var = tk.StringVar(value="1")
        ctk.CTkEntry(
            popup,
            textvariable=seat_var,
            width=120,
            fg_color=FIELD,
            placeholder_text="Seats",
        ).pack(pady=(0, 8))

        def subscribe(plan_code: str, interval: str, per_seat: bool) -> None:
            email = remember_email()
            if not email:
                self.status_var.set("Enter the email Stripe should bill.")
                return
            try:
                quantity = int(seat_var.get().strip() or "1") if per_seat else 1
            except ValueError:
                self.status_var.set("Enter a seat count.")
                return
            try:
                webbrowser.open(
                    start_checkout(email, plan_code, interval or "year", quantity)
                )
            except RuntimeError as exc:
                self.status_var.set(str(exc))
                return
            self.status_var.set(
                "Stripe Checkout is open. Access updates after the webhook."
            )

        plans = ctk.CTkScrollableFrame(popup, fg_color="transparent")
        plans.pack(fill="both", expand=True, padx=12, pady=4)

        for plan in PLAN_CATALOG:
            row = ctk.CTkFrame(
                plans, fg_color=PANEL, border_width=1, border_color=ACCENT_DIM
            )
            row.pack(fill="x", padx=24, pady=6)
            ctk.CTkLabel(
                row,
                text=f"{plan['name']}  ·  {plan['label']}",
                text_color=TEXT,
                font=ctk.CTkFont(size=15, weight="bold"),
            ).pack(anchor="w", padx=14, pady=(10, 0))
            ctk.CTkLabel(row, text=plan["detail"], text_color=MUTED).pack(
                anchor="w", padx=14, pady=(0, 8)
            )
            if plan["code"] == "local":
                ctk.CTkButton(
                    row,
                    text="Check subscription",
                    command=lambda: self._refresh_subscription(remember_email, popup),
                    fg_color=FIELD,
                    text_color=TEXT,
                ).pack(anchor="w", padx=14, pady=(0, 12))
            else:
                ctk.CTkButton(
                    row,
                    text=f"Subscribe · {plan['label']}",
                    command=lambda code=plan["code"], interval=plan.get("interval") or "year", per_seat=bool(plan.get("perSeat")): (
                        subscribe(code, interval, per_seat)
                    ),
                    fg_color=ACCENT_DIM,
                    hover_color=ACCENT_HOVER,
                    text_color=ACCENT,
                ).pack(anchor="w", padx=14, pady=(0, 12))

        ctk.CTkLabel(
            popup,
            text="Personal and Families are billed annually. Teams and Enterprise use the seat count. Stripe Tax is off until a tax registration is active.",
            text_color=MUTED,
        ).pack(pady=(8, 12))

    def _refresh_subscription(self, remember_email, popup) -> None:
        email = remember_email()
        if email and subscription_unlocks_more_apps(email):
            popup.destroy()
            self.status_var.set(
                "Subscription is active. You can save more applications."
            )
            return
        self.status_var.set("No active Stripe subscription found for that email.")

    def _open_signup_popup(
        self,
        application: str = "",
        existing: AccountEntry | None = None,
        site_url: str = "",
    ) -> None:
        """Offer to save a new login or reset the password for the front application."""
        if self._companion_popup is not None and self._companion_popup.winfo_exists():
            return
        popup = ctk.CTkToplevel(self)
        self._companion_popup = popup
        popup.title("HAVELOCK Vault")
        popup.geometry("480x560")
        self._style_popup(popup, "New login")
        popup.protocol("WM_DELETE_WINDOW", lambda: self._close_companion(popup))

        service = tk.StringVar(value=application)
        username = tk.StringVar(value=existing.username if existing else "")
        password = tk.StringVar(value=generate_password())
        url = tk.StringVar(value=existing.url if existing else site_url)
        heading = "Update this login?" if existing else "Save this login?"
        detail = (
            f"{application} is already in your vault. Save a new password or dismiss this."
            if existing
            else "A new app or site came forward. Save the login now. It stays encrypted on this computer."
        )
        ctk.CTkLabel(
            popup,
            text=heading,
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=ACCENT,
        ).pack(anchor="w", padx=28, pady=(18, 2))
        ctk.CTkLabel(
            popup, text=detail, wraplength=400, text_color=MUTED, justify="left"
        ).pack(anchor="w", padx=28, pady=(0, 4))
        self._labeled_field(popup, "Application", service)
        self._labeled_field(popup, "Username", username)
        self._labeled_field(popup, "URL", url)
        self._labeled_field(popup, "Password", password, secret=True)

        def regenerate() -> None:
            password.set(generate_password())

        def save_login() -> None:
            if existing is None and not self._can_add_application():
                return
            try:
                if existing is None:
                    account = AccountEntry(
                        service=service.get(),
                        username=username.get(),
                        password=password.get(),
                        url=self._normalize_url(url.get()),
                        password_set_at=utc_now(),
                    )
                else:
                    account = self._with_password_stamp(
                        existing,
                        service=service.get(),
                        username=username.get(),
                        password=password.get(),
                        url=self._normalize_url(url.get()),
                    )
                self.store.add_or_update(account)
            except (ValidationError, ValueError, VaultStoreError) as exc:
                self.status_var.set(f"Could not save login: {exc}")
                return
            verb = "Reset" if existing else "Saved"
            self._clipboard_sensitive(
                password.get(),
                f"{verb} {account.service}. Clipboard clears in 30 seconds.",
            )
            self._refresh_account_list()
            self._close_companion(popup)

        actions = ctk.CTkFrame(popup, fg_color="transparent")
        actions.pack(pady=14)
        ctk.CTkButton(
            actions,
            text="Generate",
            command=regenerate,
            fg_color=FIELD,
            text_color=ACCENT,
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            actions,
            text="Reset password" if existing else "Save with HAVELOCK",
            command=save_login,
            fg_color=ACCENT_DIM,
            text_color=ACCENT,
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            actions,
            text="Not now",
            command=lambda: self._close_companion(popup),
            fg_color=FIELD,
            text_color=MUTED,
        ).pack(side="left", padx=4)

    def _close_companion(self, popup: ctk.CTkToplevel) -> None:
        if self._companion_popup is popup:
            self._companion_popup = None
        if popup.winfo_exists():
            popup.destroy()

    def _export_vault(self) -> None:
        """Write the already encrypted vault file to a path the user chooses."""
        if not self.store.exists:
            self.status_var.set("Create or unlock a vault before exporting.")
            return
        target = filedialog.asksaveasfilename(
            title="Export encrypted vault",
            defaultextension=".enc",
            filetypes=[("Encrypted vault", "*.enc"), ("All files", "*.*")],
        )
        if not target:
            return
        try:
            Path(target).write_bytes(self.store.vault_path.read_bytes())
            Path(target).chmod(0o600)
        except OSError as exc:
            self.status_var.set(f"Could not export the vault: {exc}")
            return
        self.status_var.set("Encrypted vault exported. The file stays ciphertext.")

    def _restore_vault_export(self) -> None:
        """Replace the local vault with an encrypted export after confirmation."""
        source = filedialog.askopenfilename(
            title="Restore encrypted vault",
            filetypes=[("Encrypted vault", "*.enc"), ("All files", "*.*")],
        )
        if not source:
            return
        if not messagebox.askyesno(
            "Restore vault",
            "Replace the vault on this computer with the selected encrypted export?",
        ):
            return
        try:
            payload = Path(source).read_bytes()
            if self.store.exists:
                backup = self.store.vault_path.with_suffix(".enc.bak")
                backup.write_bytes(self.store.vault_path.read_bytes())
                backup.chmod(0o600)
            self.store.vault_path.write_bytes(payload)
            self.store.vault_path.chmod(0o600)
        except OSError as exc:
            self.status_var.set(f"Could not restore the vault: {exc}")
            return
        self._lock_vault(broadcast=False)
        self.status_var.set(
            "Encrypted vault restored. Unlock it with the master password."
        )

    def _import_vault(self) -> None:
        """Import logins from a local export file. Plaintext stays on this computer."""
        if not self.store._master_password:
            self.status_var.set("Unlock the vault before importing.")
            return
        source = filedialog.askopenfilename(
            title="Import passwords",
            filetypes=[
                ("Password exports", "*.csv *.json *.1pux"),
                ("All files", "*.*"),
            ],
        )
        if not source:
            return
        if not messagebox.askyesno(
            "Import passwords",
            "This file is plaintext. HAVELOCK will read it only on this computer. "
            "Delete the export file after the import finishes.",
        ):
            return
        from vault_import import ImportError, import_export

        try:
            report = import_export(Path(source))
        except ImportError as exc:
            self.status_var.set(str(exc))
            return
        for entry in report.imported:
            self.store.data.upsert_account(entry)
        try:
            self.store.save()
        except VaultStoreError as exc:
            self.status_var.set(str(exc))
            return
        self._refresh_account_list()
        popup = ctk.CTkToplevel(self)
        popup.title("Import report")
        popup.geometry("560x420")
        self._style_popup(popup, "Import")
        box = ctk.CTkTextbox(popup, width=520, height=340)
        box.pack(padx=16, pady=16)
        box.insert("1.0", report.summary())
        box.configure(state="disabled")
        self.status_var.set(
            f"Imported {len(report.imported)} login(s). Delete the export file."
        )

    def _create_passkey(self) -> None:
        """Create a Havelock-held passkey for the selected login."""
        if not self.selected_account_id:
            self.status_var.set("Select a login before creating a passkey.")
            return
        account = self.store.get(self.selected_account_id)
        if account is None:
            self.status_var.set("Select a login before creating a passkey.")
            return
        from account_links import host_for
        from passkey_service import PasskeyError, assert_passkey, create_passkey

        rp_id = host_for(account.url) or account.service
        try:
            credential = create_passkey(rp_id, account.username)
            assertion = assert_passkey(credential, b"havelock-self-check", rp_id)
        except PasskeyError as exc:
            self.status_var.set(str(exc))
            return
        account.webauthn = [*account.webauthn, credential]
        try:
            self.store.add_or_update(account)
        except VaultStoreError as exc:
            self.status_var.set(str(exc))
            return
        self.status_var.set(
            f"Passkey created for {rp_id}. Counter {assertion['signCount']}. "
            "OS passkey fill still needs a native provider."
        )

    def _share_selected(self) -> None:
        """Share the selected login with another person after fingerprint check."""
        if not self.selected_account_id:
            self.status_var.set("Select a login before sharing.")
            return
        account = self.store.get(self.selected_account_id)
        if account is None:
            self.status_var.set("Select a login before sharing.")
            return
        owner_email = self._pair_email()
        if not owner_email:
            self.status_var.set("An email is required before sharing.")
            return
        popup = ctk.CTkInputDialog(
            text="Enter the email of the person who should receive this login.",
            title="Share login",
        )
        member_email = (popup.get_input() or "").strip().lower()
        if not member_email:
            return
        from device_store import load_or_create_device
        from share_crypto import (
            new_collection_key,
            new_item_key,
            seal_item,
            sign_membership,
            sign_write,
            wrap_collection_key,
            wrap_item_key,
        )
        from vault_sync import (
            add_share_member,
            create_share,
            lookup_share_keys,
            put_share_item,
        )

        try:
            directory = lookup_share_keys(owner_email, member_email)
        except VaultSyncError as exc:
            self.status_var.set(str(exc))
            return
        fingerprint = directory["fingerprint"]
        if not messagebox.askyesno(
            "Verify fingerprint",
            f"Confirm this safety number with {member_email} on a trusted channel:\n\n"
            f"{fingerprint}\n\n"
            "A viewer who can use a secret can also copy it.",
        ):
            return
        device = load_or_create_device()
        share_id = f"shr_{account.id[:12]}"
        collection_key = new_collection_key()
        owner_membership = {
            "shareId": share_id,
            "memberEmail": owner_email,
            "role": "owner",
            "hpkePublicKey": device["hpkePublicKey"],
            "signPublicKey": device["signPublicKey"],
            "revision": 1,
        }
        try:
            create_share(
                owner_email,
                {
                    "id": share_id,
                    "name": account.service,
                    "wrappedKey": wrap_collection_key(
                        collection_key, device["hpkePublicKey"]
                    ),
                    "membershipSignature": sign_membership(
                        device["signPrivateKey"], owner_membership
                    ),
                    "hpkePublicKey": device["hpkePublicKey"],
                    "signPublicKey": device["signPublicKey"],
                },
            )
            member_membership = {
                "shareId": share_id,
                "memberEmail": member_email,
                "role": "viewer",
                "hpkePublicKey": directory["hpkePublicKey"],
                "signPublicKey": directory["signPublicKey"],
                "revision": 2,
            }
            add_share_member(
                owner_email,
                share_id,
                {
                    "email": member_email,
                    "role": "viewer",
                    "wrappedKey": wrap_collection_key(
                        collection_key, directory["hpkePublicKey"]
                    ),
                    "membershipSignature": sign_membership(
                        device["signPrivateKey"], member_membership
                    ),
                    "hpkePublicKey": directory["hpkePublicKey"],
                    "signPublicKey": directory["signPublicKey"],
                    "revision": 2,
                },
            )
            item_key = new_item_key()
            sealed = seal_item(
                item_key,
                {
                    "service": account.service,
                    "username": account.username,
                    "password": account.password,
                    "url": account.url,
                },
                account.id,
                1,
            )
            put_share_item(
                owner_email,
                share_id,
                {
                    "id": account.id,
                    "revision": 1,
                    "ciphertext": sealed["ciphertext"],
                    "nonce": sealed["nonce"],
                    "wrappedItemKey": json.dumps(
                        wrap_item_key(item_key, collection_key)
                    ),
                    "signature": sign_write(
                        device["signPrivateKey"],
                        {
                            "shareId": share_id,
                            "itemId": account.id,
                            "revision": 1,
                            "ciphertext": sealed["ciphertext"],
                        },
                    ),
                },
            )
            from vault_sync import remember_share

            remember_share(share_id, collection_key, [account.id], account.service)
        except VaultSyncError as exc:
            self.status_var.set(str(exc))
            return
        self.status_var.set(
            f"Shared {account.service} with {member_email}. They can copy what they can use."
        )

    def _show_shares(self) -> None:
        """List shares, remove a member, and rotate keys after removal."""
        email = self._pair_email()
        if not email:
            self.status_var.set("An email is required before shares can be listed.")
            return
        from vault_sync import (
            get_share,
            list_shares,
            remove_share_member,
            rotate_owned_share,
        )

        dialog_parent = self
        if self._use_lock_shell:
            popup = ctk.CTkToplevel(self)
            popup.title("Shared logins")
            popup.geometry("560x560")
            self._style_popup(popup, "Shares")
            dialog_parent = popup
            container = popup
        else:
            host = self._modern_nav_host("shares")
            shell = ctk.CTkFrame(host, fg_color="transparent")
            shell.pack(fill="both", expand=True, padx=20, pady=16)
            self._modern_section_header(
                shell,
                "Family and team",
                "Shared logins you own or joined. Select a login on Passwords and use Share this password to invite someone.",
            )
            container = ctk.CTkFrame(shell, fg_color="transparent")
            container.pack(fill="both", expand=True)

        status = ctk.CTkLabel(container, text="Loading shares…", text_color=MUTED)
        status.pack(padx=20, pady=(16, 8))
        listing = ctk.CTkFrame(container, fg_color="transparent")
        listing.pack(fill="both", expand=True, padx=16, pady=8)

        def refresh() -> None:
            for child in listing.winfo_children():
                child.destroy()
            try:
                shares = list_shares(email)
            except VaultSyncError as exc:
                status.configure(text=str(exc))
                return
            status.configure(text=f"{len(shares)} share(s).")
            if not shares:
                ctk.CTkLabel(
                    listing,
                    text="No shared logins yet. Select a login and use Share.",
                    text_color=MUTED,
                    wraplength=500,
                ).pack(pady=12)
                return
            for share in shares:
                row = ctk.CTkFrame(listing, fg_color=FIELD, corner_radius=12)
                row.pack(fill="x", pady=4)
                note = " · rotate keys" if share.get("needsRotation") else ""
                ctk.CTkLabel(
                    row,
                    text=(
                        f"{share.get('name')} · {share.get('role')}\n"
                        f"{share.get('id')}{note}"
                    ),
                    text_color=TEXT,
                    justify="left",
                ).pack(side="left", padx=10, pady=8)
                if share.get("role") == "owner":
                    ctk.CTkButton(
                        row,
                        text="Manage",
                        width=80,
                        command=lambda share_id=share["id"]: manage(share_id),
                        fg_color=ACCENT_DIM,
                        text_color=ACCENT,
                    ).pack(side="right", padx=8)

        def manage(share_id: str) -> None:
            try:
                detail = get_share(email, share_id)
            except VaultSyncError as exc:
                status.configure(text=str(exc))
                return
            members = [
                member
                for member in detail.get("members") or []
                if member.get("email") != email
            ]
            if not members and not detail.get("needsRotation"):
                status.configure(text="This share has no other members.")
                return

            def remove_member(member_email: str) -> None:
                if not messagebox.askyesno(
                    "Remove member",
                    f"Remove {member_email} from this share and rotate the keys?",
                ):
                    return
                try:
                    remove_share_member(email, share_id, member_email)
                    rotate_owned_share(self.store, email, share_id)
                except VaultSyncError as exc:
                    status.configure(text=str(exc))
                    return
                picker.destroy()
                self.status_var.set(
                    f"Removed {member_email} and rotated the share keys."
                )
                refresh()

            if members:
                picker = ctk.CTkToplevel(dialog_parent)
                picker.title("Remove member")
                picker.geometry("420x320")
                self._style_popup(picker, "Members")
                ctk.CTkLabel(
                    picker,
                    text="Choose a member to remove. Keys rotate afterward.",
                    text_color=MUTED,
                    wraplength=360,
                ).pack(padx=20, pady=(16, 8))
                for member in members:
                    member_email = str(member.get("email") or "")
                    ctk.CTkButton(
                        picker,
                        text=member_email,
                        command=lambda address=member_email: remove_member(address),
                        fg_color=FIELD,
                        text_color=TEXT,
                    ).pack(fill="x", padx=20, pady=4)
                return
            if detail.get("needsRotation") and messagebox.askyesno(
                "Rotate keys",
                "A member was removed. Rotate the share keys now?",
            ):
                try:
                    rotate_owned_share(self.store, email, share_id)
                except VaultSyncError as exc:
                    status.configure(text=str(exc))
                    return
                self.status_var.set("Share keys rotated.")
                refresh()

        refresh()

    def _build_server_bootstrap_card(
        self,
        parent: ctk.CTkFrame,
        email: str,
        *,
        on_ready: callable,
    ) -> None:
        from device_store import load_or_create_device
        from server_setup import (
            discover_server_data_dir,
            remember_server_data_dir,
            remember_setup_token,
            setup_token_marker,
        )
        from vault_sync import register_desktop_device

        device = load_or_create_device()
        needs_bootstrap = not device.get("deviceId") or device.get("email") != email
        server_dir = discover_server_data_dir()
        if not needs_bootstrap and server_dir is not None:
            ctk.CTkLabel(
                parent,
                text=f"Sync server data: {server_dir}",
                text_color=NAV_MUTED,
                wraplength=640,
                justify="left",
            ).pack(anchor="w", padx=12, pady=4)
            return

        card = ctk.CTkFrame(parent, fg_color=FIELD, corner_radius=12)
        card.pack(fill="x", padx=12, pady=8)
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=16, pady=16)
        ctk.CTkLabel(
            inner,
            text="First device setup",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=TEXT,
        ).pack(anchor="w")
        ctk.CTkLabel(
            inner,
            text=(
                "This desktop must register with your self-hosted server using the setup token "
                "from data/server-secrets.json (created by ./up.sh)."
            ),
            text_color=MUTED,
            wraplength=640,
            justify="left",
        ).pack(anchor="w", pady=(6, 12))

        token_var = tk.StringVar()
        if setup_token_marker().is_file():
            try:
                token_var.set(setup_token_marker().read_text(encoding="utf-8").strip())
            except OSError:
                pass

        path_row = ctk.CTkFrame(inner, fg_color="transparent")
        path_row.pack(fill="x", pady=(0, 8))
        path_label = ctk.CTkLabel(
            path_row,
            text=(
                f"Server data: {server_dir}"
                if server_dir
                else "Server data: not linked yet"
            ),
            text_color=MUTED,
            wraplength=420,
            justify="left",
        )
        path_label.pack(side="left", fill="x", expand=True)

        def pick_server_data() -> None:
            chosen = filedialog.askopenfilename(
                title="Select server-secrets.json",
                filetypes=[("Server secrets", "server-secrets.json"), ("JSON", "*.json")],
            )
            if not chosen:
                return
            try:
                directory = remember_server_data_dir(Path(chosen))
            except ValueError as exc:
                messagebox.showerror("Server data", str(exc))
                return
            path_label.configure(text=f"Server data: {directory}")
            token = ""
            try:
                import json

                payload = json.loads((directory / "server-secrets.json").read_text())
                token = str(payload.get("setupToken") or "")
            except (OSError, json.JSONDecodeError, ValueError):
                token = ""
            if token:
                token_var.set(token)
                remember_setup_token(token)

        self._btn(path_row, "Browse…", pick_server_data, width=96, height=32).pack(
            side="right"
        )

        token_row = ctk.CTkFrame(inner, fg_color="transparent")
        token_row.pack(fill="x", pady=(0, 8))
        token_row.grid_columnconfigure(0, weight=1)
        self._field(
            token_row,
            textvariable=token_var,
            placeholder_text="Setup token",
        ).grid(row=0, column=0, sticky="ew", padx=(0, 8))
        bootstrap_status = ctk.CTkLabel(inner, text="", text_color=MUTED, wraplength=640)
        bootstrap_status.pack(anchor="w", pady=(4, 0))

        def register_desktop() -> None:
            try:
                remember_setup_token(token_var.get())
            except ValueError as exc:
                bootstrap_status.configure(text=str(exc))
                return
            try:
                register_desktop_device(email)
            except VaultSyncError as exc:
                bootstrap_status.configure(text=str(exc))
                return
            bootstrap_status.configure(text="This desktop is registered with the server.")
            on_ready()

        self._btn(
            inner,
            "Register this desktop",
            register_desktop,
            role="primary",
            height=40,
        ).pack(anchor="w", pady=(8, 0))

    def _pair_email(self) -> str:
        from server_setup import load_sync_email

        email = (
            self.store.data.billing_email.strip().lower()
            or self._trust_email()
            or load_sync_email()
        )
        if email:
            return email
        popup = ctk.CTkInputDialog(
            text="Enter the email this vault uses for sync and phone pairing.",
            title="Pair a phone",
        )
        entered = (popup.get_input() or "").strip().lower()
        if entered:
            self.store.data.billing_email = entered
            self._remember_trust_email(entered)
            try:
                self.store.save()
            except VaultStoreError as exc:
                self.status_var.set(str(exc))
                return ""
        return entered

    def _show_devices(self) -> None:
        """Show this desktop and any trusted phones."""
        email = self._pair_email()
        if not email:
            self.status_var.set("An email is required before devices can be listed.")
            return
        from device_store import load_or_create_device
        from vault_sync import list_trusted_devices, revoke_trusted_device

        local = load_or_create_device()
        if self._use_lock_shell:
            popup = ctk.CTkToplevel(self)
            popup.title("Trusted devices")
            popup.geometry("520x520")
            self._style_popup(popup, "Devices")
            container = popup
        else:
            host = self._modern_nav_host("devices")
            shell = ctk.CTkFrame(host, fg_color="transparent")
            shell.pack(fill="both", expand=True, padx=20, pady=16)
            self._modern_section_header(
                shell,
                "My devices",
                "Trusted phones and laptops that can unlock and sync this vault.",
            )
            container = ctk.CTkFrame(shell, fg_color="transparent")
            container.pack(fill="both", expand=True)

        bootstrap_slot = ctk.CTkFrame(container, fg_color="transparent")
        bootstrap_slot.pack(fill="x", padx=8, pady=(0, 4))

        ctk.CTkLabel(
            container,
            text=f"This desktop fingerprint: {local.get('fingerprint', '')}",
            text_color=ACCENT,
            wraplength=460,
        ).pack(padx=20, pady=(16, 8))
        status = ctk.CTkLabel(
            container, text="Loading trusted devices…", text_color=MUTED
        )
        status.pack(padx=20, pady=(0, 8))
        listing = ctk.CTkFrame(container, fg_color="transparent")
        listing.pack(fill="both", expand=True, padx=16, pady=8)

        def refresh() -> None:
            for child in listing.winfo_children():
                child.destroy()
            try:
                devices = list_trusted_devices(email)
            except VaultSyncError as exc:
                status.configure(text=str(exc))
                return
            status.configure(text=f"{len(devices)} trusted device(s).")
            for device in devices:
                row = ctk.CTkFrame(listing, fg_color=FIELD, corner_radius=12)
                row.pack(fill="x", pady=4)
                ctk.CTkLabel(
                    row,
                    text=(
                        f"{device.get('deviceName')} · {device.get('platform')}\n"
                        f"{device.get('fingerprint')}"
                    ),
                    text_color=TEXT,
                    justify="left",
                ).pack(side="left", padx=10, pady=8)
                if device.get("deviceId") != local.get("deviceId"):
                    ctk.CTkButton(
                        row,
                        text="Revoke",
                        width=80,
                        command=lambda device_id=device["deviceId"]: revoke_and_refresh(
                            device_id
                        ),
                        fg_color=ACCENT_DIM,
                        text_color=ACCENT,
                    ).pack(side="right", padx=8)

        def revoke_and_refresh(device_id: str) -> None:
            try:
                revoke_trusted_device(email, device_id)
            except VaultSyncError as exc:
                status.configure(text=str(exc))
                return
            refresh()

        def rebuild_bootstrap() -> None:
            for child in bootstrap_slot.winfo_children():
                child.destroy()
            self._build_server_bootstrap_card(
                bootstrap_slot, email, on_ready=lambda: (rebuild_bootstrap(), refresh())
            )

        rebuild_bootstrap()

        if self._use_lock_shell:
            ctk.CTkButton(
                popup,
                text="Pair a phone",
                command=lambda: (popup.destroy(), self._start_phone_pair()),
                fg_color=ACCENT_DIM,
                text_color=ACCENT,
                height=44,
            ).pack(pady=(0, 16))
        else:
            pair_slot = ctk.CTkFrame(container, fg_color="transparent")
            pair_slot.pack(fill="x", padx=8, pady=(0, 8))
            self._embed_phone_pairing(pair_slot, on_trusted=refresh)
        refresh()

    def _embed_phone_pairing(
        self,
        parent: ctk.CTkFrame,
        *,
        on_trusted: callable | None = None,
    ) -> None:
        """Render a short-lived pairing QR and poll until the phone is trusted."""
        email = self._pair_email()
        if not email:
            ctk.CTkLabel(
                parent,
                text="Set a sync email before pairing a phone.",
                text_color=MUTED,
            ).pack(anchor="w", padx=12, pady=8)
            return
        try:
            from vault_sync import start_pairing

            ticket = start_pairing(email)
        except VaultSyncError as exc:
            ctk.CTkLabel(parent, text=str(exc), text_color=DANGER, wraplength=520).pack(
                anchor="w", padx=12, pady=8
            )
            return

        card = ctk.CTkFrame(parent, fg_color=FIELD, corner_radius=12)
        card.pack(fill="x", padx=12, pady=4)
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=16, pady=16)

        ctk.CTkLabel(
            inner,
            text="Pair a phone",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=TEXT,
        ).pack(anchor="w")
        ctk.CTkLabel(
            inner,
            text="Scan with Havelock Vault on your phone, then approve when the match code lines up.",
            text_color=MUTED,
            wraplength=520,
            justify="left",
        ).pack(anchor="w", pady=(4, 12))

        row = ctk.CTkFrame(inner, fg_color="transparent")
        row.pack(fill="x")
        qr_payload = json.dumps(
            {
                "api": ticket.get("api"),
                "email": email,
                "ticketId": ticket["ticketId"],
                "secret": ticket["secret"],
                "matchCode": ticket["matchCode"],
                "fingerprint": ticket["approverFingerprint"],
                "expiresAt": ticket["expiresAt"],
            }
        )
        qr_image = ctk.CTkImage(
            light_image=Image.open(io.BytesIO(qr_png(qr_payload))),
            size=(200, 200),
        )
        card.qr_image = qr_image
        ctk.CTkLabel(row, image=qr_image, text="").pack(side="left", padx=(0, 16))

        meta = ctk.CTkFrame(row, fg_color="transparent")
        meta.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(
            meta,
            text=f"Match code {ticket['matchCode']}",
            font=ctk.CTkFont(size=28, weight="bold"),
            text_color=ACCENT,
        ).pack(anchor="w")
        ctk.CTkLabel(
            meta,
            text=f"Desktop fingerprint {ticket['approverFingerprint']}",
            text_color=MUTED,
            wraplength=300,
            justify="left",
        ).pack(anchor="w", pady=(8, 0))
        status = ctk.CTkLabel(meta, text="Waiting for the phone…", text_color=MUTED)
        status.pack(anchor="w", pady=(12, 0))
        approve_button = ctk.CTkButton(
            meta,
            text="Approve this phone",
            fg_color=ACCENT_DIM,
            text_color=ACCENT,
        )

        def alive() -> bool:
            try:
                return card.winfo_exists()
            except tk.TclError:
                return False

        def poll() -> None:
            from vault_sync import approve_pairing, pairing_status

            if not alive():
                return
            try:
                state = pairing_status(ticket["ticketId"], ticket["secret"])
            except VaultSyncError as exc:
                status.configure(text=str(exc))
                return
            claimed = state.get("claimed")
            if claimed and not state.get("trusted"):
                status.configure(
                    text=(
                        f"Phone fingerprint {claimed['fingerprint']}. "
                        f"Approve only if the phone shows match code {ticket['matchCode']}."
                    )
                )

                def approve() -> None:
                    try:
                        approve_pairing(email, ticket, claimed["deviceId"])
                    except VaultSyncError as exc:
                        status.configure(text=str(exc))
                        return
                    status.configure(text="Phone is trusted.")
                    approve_button.pack_forget()
                    if on_trusted is not None:
                        on_trusted()

                approve_button.configure(command=approve)
                if not approve_button.winfo_ismapped():
                    approve_button.pack(anchor="w", pady=(10, 0))
                self.after(1500, poll)
                return
            if state.get("trusted"):
                status.configure(text="Phone is trusted.")
                if on_trusted is not None:
                    on_trusted()
                return
            self.after(1500, poll)

        refresh_row = ctk.CTkFrame(inner, fg_color="transparent")
        refresh_row.pack(fill="x", pady=(12, 0))
        ctk.CTkButton(
            refresh_row,
            text="New pairing code",
            command=lambda: (card.destroy(), self._embed_phone_pairing(parent, on_trusted=on_trusted)),
            fg_color=PANEL,
            hover_color=ACCENT_DIM,
            text_color=ACCENT,
            height=36,
        ).pack(anchor="w")

        self.after(800, poll)

    def _start_phone_pair(self) -> None:
        """Show pairing UI in the modern Devices screen or a lock-shell popup."""
        if not self._use_lock_shell:
            self._show_devices()
            return
        email = self._pair_email()
        if not email:
            self.status_var.set("An email is required before pairing a phone.")
            return
        popup = ctk.CTkToplevel(self)
        popup.title("Pair a phone")
        popup.geometry("520x680")
        self._style_popup(popup, "Pair phone")
        body = ctk.CTkFrame(popup, fg_color="transparent")
        body.pack(fill="both", expand=True)
        self._embed_phone_pairing(body, on_trusted=popup.destroy)

    def _remember_trust_email(self, email: str) -> None:
        cleaned = email.strip().lower()
        if cleaned:
            self._account_email = cleaned
            try:
                from server_setup import remember_sync_email

                remember_sync_email(cleaned)
            except ValueError:
                pass

    def _trust_email(self) -> str:
        """Return the account email used to lock or close every device."""
        current = self.store.data.billing_email.strip().lower()
        if current:
            self._account_email = current
        return self._account_email

    def _watch_trust(self) -> None:
        """Poll for a lock or close started on another HAVELOCK app."""
        if self._closing:
            return
        if not self._session_poll:
            email = self._trust_email()
            if email:
                self._session_poll = True
                threading.Thread(
                    target=self._poll_trust, args=(email,), daemon=True
                ).start()
        self.after(2000, self._watch_trust)

    def _poll_trust(self, email: str) -> None:
        state = None
        try:
            state = fetch_session_command(email)
        except Exception:
            state = None
        finally:
            self._session_poll = False
        if state and not self._closing:
            self.after(0, lambda state=state: self._apply_remote_trust(state))

    def _note_trust_revision(self, revision: int) -> None:
        if self._session_revision is None or revision > self._session_revision:
            self._session_revision = revision

    def _broadcast_trust(self, email: str, action: str) -> None:
        def work() -> None:
            state = publish_session_command(email, action)
            revision = int(state.get("revision") or 0) if state else 0
            if revision and not self._closing:
                self.after(0, lambda: self._note_trust_revision(revision))

        threading.Thread(target=work, daemon=True).start()

    def _apply_remote_trust(self, state: dict) -> None:
        if self._closing:
            return
        revision = int(state.get("revision") or 0)
        updated = float(state.get("updatedAt") or 0)
        if self._session_revision is None:
            self._session_revision = revision
            if updated < self._trust_started:
                return
        elif revision <= self._session_revision:
            return
        else:
            self._session_revision = revision
        action = state.get("action")
        if action == "close":
            self._close_app(broadcast=False)
        elif action == "lock" and self.store._master_password:
            self._lock_vault(broadcast=False)

    def _close_app(self, broadcast: bool = True) -> None:
        if self._closing:
            return
        self._closing = True
        email = self._trust_email()
        play_close()
        clear_session()
        if broadcast and email:
            threading.Thread(
                target=publish_session_command,
                args=(email, "close"),
                daemon=False,
            ).start()
        self.after(180, self.destroy)

    def _lock_vault(self, broadcast: bool = True) -> None:
        if self._closing:
            return
        email = self._trust_email()
        unlocked = bool(self.store._master_password)
        if not unlocked:
            return
        if broadcast and email:
            self._broadcast_trust(email, "lock")
        play_close()
        clear_session()
        self.selected_account_id = None
        self.store = VaultStore()
        self.status_var.set("")
        self._show_unlock_screen()


def main() -> None:
    """Launch the HAVELOCK Vault desktop app."""
    app = PasswordManagerApp()
    app.mainloop()


if __name__ == "__main__":
    main()
